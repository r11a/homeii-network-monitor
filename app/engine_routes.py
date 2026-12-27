"""Authenticated HOMEii product API for the independent local Zabbix engine."""
import csv
from contextlib import closing
import hashlib
import io
import ipaddress
import hmac
import json
import os
from pathlib import Path
import secrets
import time

from fastapi import Query, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .config import APP_VERSION
from .local_host import local_host
from .device_identity import discovery_identity, display_identity, mac_address, neighbors, targets, default_group, equipment_links
from .device_metrics import metrics, setup_metrics
from .network_identity import brand
from .network_monitor import local_address, network_overview
from . import alta_rf, network_replay, switch_control
from .incident_desk import IncidentDesk
from .video_inventory import compare_inventory, complete_video, enrich_video, inventory, load, reference_rows
from .zabbix import Engine, EngineError

_engines = {}


def preview_csv(data, snapshot, observed=None, matches=None):
    if snapshot.get('stale'): raise EngineError(snapshot.get('error') or 'engine_unavailable')
    if not isinstance(data, str) or len(data)>512000: raise EngineError('invalid_csv')
    seen = {d['ip'] for d in snapshot['devices']}
    rows, rejected, updates, unchanged = [], [], [], 0
    file_ips = set()
    by_ip = {}
    for device in matches or []:
        ip = device['ip']
        by_ip[ip] = None if ip in by_ip else device
    aliases = {'שם התקן':'name', 'שם ההתקן':'name', 'שם':'name', 'device name':'name',
               'כתובת התקן':'ip', 'כתובת ההתקן':'ip', 'כתובת ip':'ip', 'כתובת':'ip',
               'ip address':'ip', 'address':'ip', 'קטגוריה':'category', 'קבוצה':'group', 'כתובת mac':'mac'}
    observed = observed or {}
    known = {mac_address(d.get('registered_mac')) for d in snapshot['devices']}
    known.update(mac_address((d.get('equipment') or {}).get('macaddress_a')) for d in snapshot['devices'])
    live = {d['mac']:ip for ip, d in observed.items()}
    def truth(value):
        return value.casefold() in ('true','1','yes','כן')
    def field(entry, key):
        value = entry.get(key,'')
        return value[1:] if len(value)>1 and value[0]=="'" and value[1] in '=+-@' else value
    try:
        text = data.lstrip('\ufeff')
        first = text.partition('\n')[0]
        delimiter = max((',', ';', '\t'), key=first.count)
        reader = csv.DictReader(io.StringIO(text), strict=True, delimiter=delimiter)
        keys = [f.strip().lower() for f in reader.fieldnames or []]
        keys = [aliases.get(k,k) for k in keys]
        if 'ip' not in keys or len(keys)!=len(set(keys)):
            raise EngineError('invalid_csv')
        reader.fieldnames = keys
        for index, raw in enumerate(reader, 2):
            if index > 501: raise EngineError('invalid_csv')
            if None in raw:
                rejected.append({'line':index, 'reason':'invalid_csv'})
                continue
            entry = {k: (v or '').strip() for k, v in raw.items() if k}
            if (entry.get('approved') and not truth(entry['approved'])) or any(
                    truth(entry.get(k,'')) for k in ('ignored','quarantined')):
                rejected.append({'line': index, 'reason':'inactive_device'})
                continue
            try: address = str(ipaddress.ip_address(entry['ip']))
            except ValueError:
                rejected.append({'line': index, 'reason': 'invalid_ip'})
                continue
            name = (field(entry,'name') or field(entry,'display_name') or field(entry,'hostname'))[:128]
            group = (field(entry,'group') or field(entry,'category') or field(entry,'groups').split(', ')[0])[:128]
            device = by_ip.get(address)
            if device and address not in file_ips:
                file_ips.add(address)
                expected = mac_address(entry.get('mac'))
                if (device.get('identity_changed') or device.get('video_conflict') or
                    live.get(device.get('mac'), address) != address or
                    (entry.get('mac') and (not expected or expected != device.get('mac') or live.get(expected,address)!=address))):
                    rejected.append({'line':index, 'reason':'identity_changed'})
                    continue
                changes = {}
                if name and name != device['name']:
                    changes['name'] = name
                if group and group not in device['groups']:
                    changes['category'] = group
                if not changes:
                    unchanged += 1
                    continue
                updates.append({'id':device['id'], 'ip':address, 'name':name or device['name'], 'group':group,
                                'changes': changes, 'expected':{k:device[k] for k in ('ip','mac','name','groups')}})
                continue
            if address in seen or address in file_ips:
                rejected.append({'line': index, 'reason':'duplicate_address'})
                continue
            file_ips.add(address)
            # A file is evidence for comparison only. Registration uses the local identity.
            expected = mac_address(entry.get('mac'))
            actual = observed.get(address, {}).get('mac')
            if ((expected and (expected in known or live.get(expected, address) != address))
                    or (actual and (actual in known or (expected and actual != expected)))):
                rejected.append({'line':index, 'reason':'identity_changed'})
                continue
            from .zabbix import device_labels
            extra = {key:field(entry,key) for key in ('notes','icon','manufacturer','model','labels') if entry.get(key)}
            if truth(entry.get('pinned','')):
                extra['pinned'] = True
            if any(truth(entry.get(k,'')) for k in ('paused','maintenance','mute_alerts')):
                extra['paused'] = True
            try:
                device_labels(extra)
            except EngineError:
                rejected.append({'line':index, 'reason':'invalid_request'})
                continue
            seen.add(address)
            known.update((expected, actual))
            rows.append({'ip':address, 'name':name,
                         'location':field(entry,'location')[:255],
                         'group':group,
                         'critical':truth(entry.get('critical','')), **extra})
    except csv.Error:
        raise EngineError('invalid_csv') from None
    result = {'rows':rows, 'rejected':rejected}
    if matches is not None:
        result.update(updates=updates, unchanged=unchanged)
    return result


IDENTITY_PREFIX = 'hii.identity.'


def engine(directory):
    key = str(directory)
    if key not in _engines: _engines[key] = Engine(Path(directory))
    return _engines[key]


def valid_ha_token(header, directory, identity=False):
    if not header.startswith('Bearer '): return False
    if identity and not header[7:].startswith(IDENTITY_PREFIX): return False
    try: digest = (Path(directory) / 'home-assistant-token.sha256').read_text().strip()
    except OSError: return False
    return hmac.compare_digest(digest, hashlib.sha256(header[7:].encode()).hexdigest())


def desk_for(core):
    current = engine(core.BASE_DIR)
    if not hasattr(current, 'desk'):
        current.desk = IncidentDesk(core, current)
    return current.desk


def ha_dashboard(directory, core=None, identity_sync=False, *, paired=False):
    from .guard_catalog import SOURCES
    snapshot = engine(directory).snapshot()
    if snapshot['stale']:
        return JSONResponse({'error': 'monitoring_unavailable'}, status_code=503)
    delivery = {}
    if core is not None:
        desk = desk_for(core)
        delivery = {'notifications': desk.enrich(snapshot, for_ha=True)['notifications'], 'source': desk.source}
        if paired:
            from .guard_routes import guard_for
            delivery['rf_5ghz'] = guard_for(core).rf_5ghz(snapshot['devices'],int(time.time()))
            desk.cycle('ha')
        if identity_sync:
            delivery['identity_targets'] = targets(neighbors(core))
    for d in snapshot['devices']:
        d.pop('equipment', None)
        d.pop('registered_mac', None)
        d.pop('saved_video', None)
        d.pop('confirmed_port', None)
        d.pop('snmp_interface', None)
    return {**delivery, 'service_fields': SOURCES['ha'], 'status': {**snapshot['counts'], 'version': APP_VERSION, 'monitoring_stale': False, 'engine': 'zabbix',
                       'last_update': snapshot['updated_at'], 'open_alerts': len(snapshot['events'])},
            'devices': [{**d, 'device_id': 'zabbix-' + d['id'], 'display_name': d['name'],
                         'category': ', '.join(d['groups']), 'last_seen': d['last_check'], 'approved': True,
                         'mac': '', 'pinned': False, 'manual': True} for d in snapshot['devices']],
            'alerts': [{**event, 'status': 'open', 'message': event['name'],
                        'created_at': event['since']} for event in snapshot['events']], 'availability': {}}


def analytics_dashboard(directory, core=None):
    snapshot = engine(directory).snapshot()
    if snapshot['stale'] or snapshot.get('events_truncated'):
        return JSONResponse({'error':'monitoring_unavailable'}, status_code=503)
    devices = [{**{k:d.get(k) for k in ('id','ip','name','critical','status','latency_ms','loss_percent')},
                'category':', '.join(d['groups']), 'last_seen':d['last_check']} for d in snapshot['devices']]
    alerts = [{**{k:e.get(k) for k in ('id','hostids','name','severity','acknowledged','since')},
               'status':'open','created_at':e['since']} for e in snapshot['events']]
    extra = {}
    if core is not None:
        from .guard_routes import guard_for
        guard = guard_for(core)
        health = guard.dashboard(snapshot,details=False)
        services = {d['id']:d for d in health['devices']}
        for d in devices:
            service = services[d['id']]
            d.update(parent=service['parent'], kind=service['kind'],
                     checks={key:{k:v[k] for k in ('value','stamp','passed','origin','limit')} for key,v
                             in service['checks'].items() if v['stamp']})
        extra = {'schema':'homeii-analytics/2','scores':{key:value for key,value in health['scores'].items()
                 if key != 'policy'},'units':{k:health['fields'][k]['unit'] for d in devices for k in d['checks']}}
        for alert,event in zip(alerts,snapshot['events']):
            alert.update(related_to=event.get('related_to'),affected=len(event.get('impact',[])))
    return JSONResponse({**extra,'status':{'engine':'zabbix','monitoring_stale':False,
        'last_update':snapshot['updated_at'],'version':APP_VERSION}, 'devices':devices,'alerts':alerts},
        headers={'Cache-Control':'no-store'})


def register_engine_routes(app, core, require_role):
    def current(): return engine(core.BASE_DIR)
    desk = desk_for(core)

    @app.exception_handler(EngineError)
    async def engine_error(_request, exc):
        return JSONResponse({'error': str(exc)}, status_code=502 if str(exc).startswith('engine_') else 400)

    async def body(request):
        try:
            value = await request.json()
            if not isinstance(value, dict): raise ValueError()
            return value
        except (ValueError, TypeError): raise EngineError('invalid_request') from None

    @app.post('/api/engine/transfer/{action}')
    async def transfer(action: str, request: Request):
        require_role(request, 'admin')
        from .transfer import dispatch, MAX_BYTES
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > MAX_BYTES:
                raise EngineError('invalid_backup')
            raw.extend(chunk)
        try:
            data = json.loads(raw or b'{}')
        except (ValueError, RecursionError):
            raise EngineError('invalid_backup') from None
        result = await run_in_threadpool(dispatch, core, action, data)
        return JSONResponse(result, headers={'Cache-Control':'no-store'})

    @app.get('/api/engine/config')
    def config():
        return {**current().public_config(), 'active': core.zabbix_enabled(), 'version_label': APP_VERSION,
                'ha_paired': (Path(core.BASE_DIR)/'home-assistant-token.sha256').is_file()}

    @app.post('/api/engine/connect')
    async def connect(request: Request):
        payload = await body(request)
        # Backup before the first switch; the old inventory is never migrated destructively.
        if not core.zabbix_enabled():
            await run_in_threadpool(core.create_database_backup, 'homeii-before-zabbix')
        result = await run_in_threadpool(current().connect, payload)
        core.set_setting('monitoring_engine', 'zabbix')
        core.start_background_workers()
        return {**result, 'active': True}

    @app.get('/api/engine/devices')
    def devices(request: Request, search: str = '', state: str = '', page: int = Query(1, ge=1), limit: int = Query(50, ge=1, le=100),
                group: str | None = None, focus: str = ''):
        from .guard_routes import guard_for, can_review
        actor=require_role(request,'admin','user','viewer','control')
        guard = guard_for(core) if can_review(actor) else None
        def overview(snapshot):
            result = enrich(snapshot)
            desk.prioritize(result['events'], result['devices'], desk.rules())
            # The header covers the whole site, independent of the current inventory filter or page.
            offline = (d for d in result['devices'] if d['status'] == 'offline')
            result['offline_preview'] = [
                {k: d.get(k) for k in ('id', 'name', 'ip', 'last_check')}
                for d in sorted(offline, key=lambda d: (not d.get('critical'), d['name'].casefold(), d['id']))[:4]
            ]
            if guard:
                guard.triage(result)
                result['monitor_health'] = guard.monitor_health(result, admin=actor['role']=='admin')
            return result
        result=desk.enrich(current().inventory(search[:200], state, page, limit, group, focus, enrich=overview))
        result['categories'] = desk.categories()
        if actor['role']!='admin':
            for item in [*result['devices'],result.get('focused')]:
                if item:
                    item.pop('serial',None)
        if guard:
            result['moves']=guard.pending_moves()
        else:
            result['browser_feed']=[e for e in result['browser_feed'] if not e['id'].startswith('guard-')]
        return result

    def enrich(snapshot, signals=None, *, check_alta=False, focus=''):
        from .guard_routes import guard_for
        learned = guard_for(core).learned_addresses() if any('id' in d for d in snapshot['devices']) else {}
        result = discovery_identity(snapshot, core, current().identities.current(), learned)
        catalog = load(current(), desk.source)
        if signals is None:
            signals = current().video.snapshot()[0]
        network = current().network
        devices = [enrich_video(d,catalog,signals) for d in result['devices']]
        if check_alta and not snapshot.get('stale'):
            network.check_alta(devices, core, focus)
        result['devices'] = [display_identity(network.enrich(d, snapshot.get('stale'))) for d in devices]
        return result

    @app.get('/api/engine/network-overview')
    def overview(request: Request):
        from .guard_routes import guard_for
        require_role(request, 'admin')
        engine = current()
        snapshot = engine.snapshot()
        if snapshot.get('stale'):
            raise EngineError('engine_unavailable')
        devices = enrich(snapshot)['devices']
        labels = {row['mac']:row for row in neighbors(core).values()}
        guard = guard_for(core)
        source, now = guard.source, int(time.time())
        with closing(core.db()) as db:
            known = network_replay.latest(db, source, now)
            # Keep a monitored AP visible during outages without presenting old telemetry as live.
            for d in devices:
                if (d.get('snmp_interface') and d['id'] in known and
                        d.get('device_type') in ('',None,'network') and
                        (d.get('status') == 'offline' or not engine.network.report(d, now))):
                    d['device_type'] = known[d['id']]
            result = network_overview(devices, engine.network, now, labels, core.vendor_from_mac,
                                      guard.network_limits())
            result['changes'] = network_replay.events(db, source, {d['id'] for d in result['equipment']}, now)
        alta_rf.overview(engine,source,devices,result['equipment'],now)
        switch_control.annotate(engine,source,devices,result['equipment'],now,snapshot)
        return JSONResponse(result, headers={'Cache-Control':'no-store'})

    @app.get('/api/engine/network-replay')
    def replay(request: Request, host: str = Query(..., min_length=1, max_length=64),
               hours: int = Query(6, ge=1, le=24), port: str = Query('', max_length=128)):
        from .guard_routes import guard_for
        require_role(request, 'admin')
        guard = guard_for(core)
        if not any(d['id']==host and d.get('managed') for d in current().snapshot()['devices']):
            raise EngineError('host_not_found')
        with closing(core.db()) as db:
            data = network_replay.history(db, guard.source, host, int(time.time()), hours, port)
        return JSONResponse(data, headers={'Cache-Control':'no-store'})

    @app.post('/api/engine/video-inventory')
    async def video_inventory(request: Request):
        require_role(request,'admin')
        return await run_in_threadpool(inventory,current(),desk.source,await body(request))

    @app.get('/api/engine/identity')
    def identify(request: Request, ip: str = Query(..., max_length=64)):
        try:
            address = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            raise EngineError('invalid_ip') from None
        item = current().network.enrich(enrich_video(current().identities.lookup([address], core)[0],
                                        load(current(),desk.source),current().video.snapshot()[0]))
        if require_role(request,'admin','user','viewer','control')['role'] != 'admin':
            item.pop('serial', None)
        return item

    def review_devices(focus='', refresh=False):
        engine = current()
        snapshot = engine.snapshot(force=True)
        if snapshot['stale']:
            raise EngineError('engine_unavailable')
        try:
            found = engine.discoveries(include_known=True)['devices']
        except EngineError:
            found = []
        names = {d['ip']:d['name'] for d in found if d['name'] != d['ip']}
        fresh = {}
        if refresh:
            from .device_identity import refresh_names
            fresh = refresh_names(snapshot['devices'], core, focus)
        devices = [{**d, 'hostname': fresh.get(d['ip']) or d.get('hostname') or names.get(d['ip'], '')}
                   for d in snapshot['devices']]
        return enrich({'devices':devices}, check_alta=refresh, focus=focus)['devices']

    @app.post('/api/engine/identity-review/check')
    async def check_identities(request: Request):
        require_role(request,'admin')
        reference = reference_rows((await body(request)).get('text'))
        result = await run_in_threadpool(lambda: compare_inventory(review_devices(), reference))
        return JSONResponse(result,headers={'Cache-Control':'no-store'})

    @app.get('/api/engine/identity-review')
    def review_identities(request: Request, focus: str = '', refresh: bool = False):
        from .device_identity import proposal
        require_role(request, 'admin')
        devices = review_devices(focus, refresh)
        links = equipment_links(devices)
        rows = []
        for device in devices:
            if focus and device['id'] != focus:
                continue
            row = proposal(device)
            switch = links.get(device['id'], {}).get('switch')
            if switch and device.get('managed') and not device.get('parent'):
                row['link'] = switch
            rows.append(row)
        hints = current().identities
        return JSONResponse({'rows':rows, 'registry':bool(hints.current()), 'registry_state':hints.sync_state()},
                            headers={'Cache-Control':'no-store'})

    @app.get('/api/engine/rules')
    def rules():
        from .guard_routes import guard_for
        return {**desk_for(core).rules(), 'follow_ip':guard_for(core).follow_ip() is not None}

    @app.post('/api/engine/rules')
    async def change_rules(request: Request):
        from .guard_routes import guard_for
        data = await body(request)
        if 'follow_ip' in data and type(data['follow_ip']) is not bool:
            raise EngineError('invalid_request')
        follow = data.pop('follow_ip', None)
        def save():
            # Never enable local address updates through a portable alert policy import.
            result = desk_for(core).rules(data)
            return {**result, 'follow_ip':guard_for(core).follow_ip(follow) is not None}
        return await run_in_threadpool(save)

    @app.get('/api/engine/service-metrics')
    def service_metrics(request: Request):
        from .guard_routes import can_review
        if not can_review(require_role(request,'admin','user','control','viewer')):
            return JSONResponse({'error':'permission_denied'},status_code=403)
        return desk.service_metrics()

    @app.get('/api/engine/journal')
    def journal(request: Request, eventid: str = '', page: int = Query(1, ge=1, le=1000000)):
        actor = require_role(request, 'admin', 'user', 'control', 'viewer')
        if actor['role'] != 'admin' and not (actor['role'] == 'user' and actor.get('can_manage_alerts')):
            return JSONResponse({'error': 'permission_denied'}, status_code=403)
        return {**desk.journal(eventid, page), 'people': desk.people(actor['username'])}

    @app.get('/api/engine/trends')
    def trends(ids: str = Query(..., max_length=260, pattern=r'^[0-9]+(,[0-9]+){0,11}$')):
        return current().recent_latency(set(ids.split(',')))

    @app.get('/api/engine/hosts/{hostid}/history')
    def history(hostid: str, days: int = Query(1, ge=1, le=30), minutes: int = 0,
                month: str = Query('', max_length=7), previous: bool = False, summary: bool = False):
        if minutes not in (0, 15, 60) or (minutes and (days != 1 or month or previous)) or (month and days != 1):
            raise EngineError('invalid_history_window')
        return current().history(hostid, days, minutes, month, previous, summary)

    @app.get('/api/engine/topology')
    def topology(request: Request):
        from .guard_routes import guard_for, can_review
        actor = require_role(request,'admin','user','viewer','control')
        snapshot = current().snapshot()
        if snapshot['stale']: raise EngineError(snapshot['error'])
        return guard_for(core).topology(enrich(snapshot) if can_review(actor) else snapshot, can_review(actor))

    @app.post('/api/engine/import-preview')
    async def preview(request: Request):
        data = await body(request)
        snapshot = await run_in_threadpool(current().snapshot)
        matches = None
        if data.get('match_existing') is True and 'csv' in data and 'kuma' not in data:
            matches = (await run_in_threadpool(enrich,snapshot))['devices']
        snapshot = {**snapshot,'devices':[*snapshot['devices'], *current().archived.values()]}
        if 'kuma' in data:
            from .api import uptime_kuma_import_plan
            try:
                if not isinstance(data['kuma'],str) or len(data['kuma']) > 2_000_000:
                    raise ValueError
                plan = uptime_kuma_import_plan(json.loads(data['kuma'].lstrip('\ufeff')), snapshot['devices'])
                if len(plan['devices']) > 500 or snapshot.get('stale'):
                    raise ValueError
            except (ValueError, OverflowError, TypeError, RecursionError):
                raise EngineError('invalid_csv') from None
            result = {'rows':[{'ip':d['ip'], 'name':d['name'], 'group':d['category'], 'critical':False,
                               'location':'', 'notes':', '.join(d['tags'])[:255]}
                              for d in plan['devices'] if not d['existing']],
                      'rejected':[], 'summary':plan['summary']}
        else:
            result = preview_csv(data.get('csv'), snapshot, await run_in_threadpool(neighbors, core), matches)
            if matches is not None and result['rows']:
                try:
                    detected = {d['ip'] for d in (await run_in_threadpool(current().discoveries))['devices']}
                except EngineError:
                    detected = set()
                for row in result['rows']:
                    row['detected'] = row['ip'] in detected
        found = await run_in_threadpool(current().identities.lookup, [r['ip'] for r in result['rows']], core)
        catalog = await run_in_threadpool(load,current(),desk.source)
        signals = current().video.snapshot()[0]
        found = [enrich_video(d,catalog,signals) for d in found]
        result['rows'] = [{**row, 'suggested_name': d['suggested_name'], 'suggested_group':d['suggested_group'], 'model': row.get('model') or d['model'],
                           'manufacturer': row.get('manufacturer') or d['manufacturer'], 'mac': d['mac'],
                           'labels': {k:row[k] for k in ('icon','notes','manufacturer','model','paused','pinned','labels') if row.get(k)}} for row, d in zip(result['rows'], found)]
        return result

    @app.get('/api/engine/hosts/{hostid}/metrics')
    def read_metrics(hostid: str): return metrics(current(), hostid)

    @app.get('/api/engine/hosts/{hostid}/alta-rf/history')
    def radio_history(hostid: str, request: Request):
        require_role(request, 'admin')
        target = current()
        snapshot = target.snapshot()
        if snapshot.get('stale'):
            raise EngineError('engine_unavailable')
        host = next((d for d in snapshot['devices'] if d['id']==hostid),None)
        if not host:
            raise EngineError('host_not_found')
        device = enrich({'devices':[host]})['devices'][0]
        result = alta_rf.history(target,desk_for(core).source,device,int(time.time()))
        return JSONResponse(result,headers={'Cache-Control':'no-store'})

    @app.post('/api/engine/hosts/{hostid}/alta-rf')
    async def alta_radio(hostid: str, request: Request):
        require_role(request, 'admin')
        data = await body(request)

        def setup():
            target = current()
            snapshot = target.snapshot()
            if snapshot.get('stale'):
                raise EngineError('engine_unavailable')
            devices = enrich(snapshot)['devices']
            result = alta_rf.configure(target,desk_for(core).source,devices,hostid,data)
            return JSONResponse(result,headers={'Cache-Control':'no-store'})
        return await run_in_threadpool(setup)

    @app.post('/api/engine/hosts/{hostid}/switch-control')
    async def control_port(hostid: str, request: Request):
        from .guard_routes import guard_for
        actor = require_role(request,'admin')
        if request.headers.get('x-hnm-control')!='1':
            raise EngineError('invalid_request')
        result = await run_in_threadpool(switch_control.execute,core,current(),guard_for(core).source,
            enrich,actor,request.client.host if request.client else '',hostid,await body(request))
        return JSONResponse(result,headers={'Cache-Control':'no-store'})

    @app.post('/api/engine/hosts/{hostid}/alta-poe')
    async def alta_power(hostid: str, request: Request):
        from . import alta_poe
        require_role(request, 'admin')
        data = await body(request)

        def setup():
            target = current()
            snapshot = target.snapshot()
            if snapshot.get('stale'):
                raise EngineError('engine_unavailable')
            host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
            if not host:
                raise EngineError('host_not_found')
            device = enrich({'devices':[host]})['devices'][0]
            network = target.network
            report = network.report(device, int(time.time()))
            model = report.get('poe_model')
            result = alta_poe.configure(target, desk_for(core).source, device, model, data)
            if 'reading' in result or (data.get('action') == 'disable' and 'error' not in result):
                with target.lock:
                    fresh = network.report(device, int(time.time()))
                    if network is target.network and fresh.get('poe_model') == model:
                        network.generation += 1
                        updated = {**fresh, 'ports':[dict(p) for p in fresh['ports']]}
                        alta_poe.merge(updated, result.get('reading'))
                        network.reports[hostid, device['ip']] = updated
            return JSONResponse(result, headers={'Cache-Control':'no-store'})
        return await run_in_threadpool(setup)

    @app.post('/api/engine/hosts/{hostid}/metrics')
    async def add_metrics(hostid: str, request: Request):
        data = await body(request)
        def setup():
            target = current()
            if 'network' not in data:
                return setup_metrics(target, hostid, data)
            with target.lock:
                snapshot = target.snapshot(force=True)
                if snapshot['stale']:
                    raise EngineError('engine_unavailable')
                host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
                if not host:
                    raise EngineError('host_not_found')
                device = enrich({'devices':[host]})['devices'][0]
                result = setup_metrics(target, hostid, data, network_device=device)
                if data['network'] is False:
                    from .guard_routes import guard_for
                    guard_for(core).stop_network(hostid)
                return result
        return await run_in_threadpool(setup)

    @app.post('/api/engine/hosts/{hostid}/delete')
    async def remove_host(hostid: str, request: Request):
        return await run_in_threadpool(current().remove_host, hostid, await body(request))

    @app.post('/api/engine/hosts')
    async def create_host(request: Request):
        data = await body(request)
        identity = await run_in_threadpool(identify, request, data.get('ip', ''))
        if 'expected_video' in data and (
            not identity.get('video_protocol') or identity.get('video_conflict') or
            data['expected_video'] != {k: identity.get(k, '') for k in ('model','manufacturer','device_type')}
        ):
            raise EngineError('identity_changed')
        if data.get('observed_mac') and identity['mac'] != data['observed_mac']:
            raise EngineError('identity_changed')
        return await run_in_threadpool(current().add_host, data, identity)

    @app.post('/api/engine/hosts/{hostid}/update')
    async def update_host(hostid: str, request: Request):
        data = await body(request)
        engine = current()
        if 'expected' not in data:
            if 'import_match' in data:
                raise EngineError('invalid_request')
            return await run_in_threadpool(engine.update_host, hostid, data)

        def apply_review():
            with engine.lock:
                snapshot = engine.snapshot(force=True)
                if snapshot['stale']:
                    raise EngineError('engine_unavailable')
                host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
                if host and data.get('import_match') is True:
                    current_host = enrich({'devices':[host]})['devices'][0]
                    if (current_host['identity_changed'] or current_host.get('video_conflict') or
                            any(other['id'] != hostid and other['ip'] == host['ip'] for other in snapshot['devices']) or
                            (current_host['mac'] and any(ip != host['ip'] and row['mac'] == current_host['mac']
                                                         for ip,row in neighbors(core).items())) or
                            data['expected'] != {k:current_host[k] for k in ('ip','mac','name','groups')}):
                        raise EngineError('identity_changed')
                    changes = {k:data[k] for k in ('name','category') if k in data}
                    if (not changes or set(data)-{'expected','import_match','name','category'} or
                            any(not isinstance(v,str) or not v.strip() or len(v)>128 for v in changes.values())):
                        raise EngineError('invalid_request')
                    return engine.update_host(hostid, changes)
                if not host or not host['managed']:
                    raise EngineError('host_not_found')
                if 'parent' in data:
                    devices = enrich(snapshot)['devices']
                    d = next(item for item in devices if item['id']==hostid)
                    target = equipment_links(devices).get(hostid, {}).get('switch')
                    if (not target or host.get('parent') or data['parent'] != target['id'] or not isinstance(data.get('link'),dict) or
                            any(target[k] != data.get('link',{}).get(k) for k in ('id','ip','name','port'))):
                        raise EngineError('identity_changed')
                else:
                    d = enrich({'devices':[host]})['devices'][0]
                if (d['identity_changed'] or d.get('video_conflict') or data['expected'] != {k:d[k] for k in ('ip','mac','name','groups')}
                        or ('name' in data and d['name'] != d['ip'])
                        or ('group' in data and not default_group(d['groups']))):
                    raise EngineError('identity_changed')
                if 'parent' in data and d['field_sources'].get('port') in ('LLDP','FDB'):
                    return engine.update_host(hostid, {'parent':data['parent']}, verified_port=target['port'])
                return engine.update_host(hostid, {k:data[k] for k in ('name','group','parent') if k in data})
        return await run_in_threadpool(apply_review)

    @app.post('/api/engine/categories')
    async def categories(request: Request):
        require_role(request,'admin')
        payload = await body(request)
        def save():
            with current().lock:
                if payload.get('previous') != desk.categories():
                    raise EngineError('backup_changed')
                desk.validate_categories(payload.get('items'))
                return {'items':desk.categories(payload['items'])}
        return await run_in_threadpool(save)

    @app.get('/api/engine/recycle-bin')
    def recycle_bin(request: Request):
        require_role(request,'admin')
        engine = current()
        with engine.lock:
            if engine.snapshot(force=True)['stale']:
                raise EngineError('engine_unavailable')
            return {'rows':[{k:d[k] for k in ('id','name','ip','paused','stamp')} for d in
                            sorted(engine.archived.values(),key=lambda d:d['stamp'],reverse=True)]}

    @app.post('/api/engine/recycle-bin/{hostid}')
    async def recycle(hostid: str, request: Request):
        require_role(request,'admin')
        payload = await body(request)
        return await run_in_threadpool(lambda: current().recycle(hostid, payload, neighbors(core)))

    @app.get('/api/engine/timeline')
    def timeline(request: Request, host: str = '', page: int = Query(1,ge=1,le=100000), addresses: bool = False):
        from .guard_routes import guard_for, can_review
        if not can_review(require_role(request, 'admin','user')):
            raise PermissionError('permission_denied')
        guard_for(core)
        return JSONResponse(desk.timeline(host, page, addresses), headers={'Cache-Control':'no-store'})

    @app.post('/api/engine/categories/check')
    async def check_group(request: Request):
        require_role(request, 'admin')
        return await run_in_threadpool(current().check_group, (await body(request)).get('group'))

    @app.post('/api/engine/hosts/{hostid}/check')
    def check(hostid: str): return current().check_now(hostid)

    @app.post('/api/engine/events/{eventid}/acknowledge')
    async def acknowledge(eventid: str, request: Request):
        actor = require_role(request, 'admin', 'user')
        if actor['role'] != 'admin' and not actor.get('can_manage_alerts'):
            return JSONResponse({'error': 'permission_denied'}, status_code=403)
        data = await body(request) if await request.body() else {}
        if not data:
            data = {'accept': True, 'owner': actor['username']}
        return await run_in_threadpool(desk.change, eventid, actor['username'], data)

    @app.post('/api/engine/discovery/video')
    def discover_video(request: Request, focus: str = ''):
        require_role(request, 'admin')
        engine = current()
        source = desk.source
        if not core.zabbix_enabled():
            raise EngineError('engine_unavailable')
        initial = engine.snapshot()
        if initial['stale']:
            raise EngineError('engine_unavailable')
        if focus and not any(d['id'] == focus for d in initial['devices']):
            raise EngineError('host_not_found')
        # Do not block monitoring, editing or the passive listeners during the response window.
        result = engine.video.discover()
        if result is None:
            return JSONResponse({'error':'video_discovery_busy'}, status_code=429)
        replies, sent = result
        if not any(sent.values()):
            raise EngineError('video_discovery_unavailable')
        with engine.lock:
            if desk.source != source:
                raise EngineError('identity_changed')
            snapshot = engine.snapshot(force=True)
            if snapshot['stale']:
                raise EngineError('engine_unavailable')
            devices = discovery_identity(snapshot,core,engine.identities.current())['devices']
            report = complete_video(engine,source,devices,replies,focus=focus)
        return JSONResponse({**report,'sent':sent}, headers={'Cache-Control':'no-store'})

    @app.get('/api/engine/discovery')
    def discoveries(request: Request, summary: bool = False, video: bool = False):
        admin = not summary and require_role(request,'admin','user','viewer','control')['role'] == 'admin'
        signals, state = current().video.snapshot()
        try:
            found = current().discoveries()
        except EngineError:
            if not signals and not video:
                raise
            found = {'devices':[], 'rules':[], 'network_discovery_unavailable':True}
        found = {**found, 'video_listeners':state}
        catalog=load(current(),desk.source)
        local = local_host()
        nearby = neighbors(core)
        links = current().network.links
        now = int(time.time())
        network_ips = {ip for ip,row in nearby.items() if local_address(ip) and
                       (brand(row.get('vendor', '')) or links.get(row['mac'], {}).get('expires', 0) >= now)}
        if catalog or signals or local or network_ips:
            active=current().snapshot()
            if active.get('stale') and (signals or local):
                raise EngineError('engine_unavailable')
            existing={d['ip'] for d in [*active['devices'],*found['devices']]}
            if not active.get('stale'):
                candidates = network_ips | {ip for ip,row in nearby.items() if row['mac'] in catalog}
                candidates.update(ip for ip,row in signals.items() if not row.get('conflict'))
                if local and mac_address(local.get('mac')):
                    candidates.add(local['ip'])
                extra=[{'ip':ip,'name':ip,'last_seen':signals.get(ip,{}).get('stamp',0)}
                       for ip in sorted(candidates - existing)]
                found={**found,'devices':[*found['devices'],*extra]}
        if not summary or catalog or signals or local or network_ips or any(d['name'] != d['ip'] for d in found['devices']):
            check_alta = admin and not video and bool(network_ips) and not active.get('stale')
            found = enrich(found, signals, check_alta=check_alta)
            if signals or local:
                known = {d['ip'] for d in active['devices']}
                found['devices'] = [d for d in found['devices'] if d['ip'] not in known]
            current().identities.remember_names(found['devices'])
        else:
            current().identities.remember_names([])
        reserved = {d['ip'] for d in current().archived.values()}
        found['devices'] = [d for d in found['devices'] if d['ip'] not in reserved]
        if local:
            found['devices'].sort(key=lambda d: not d.get('local_host'))
        if summary:
            return {'pending':len(found['devices']), 'truncated':found.get('truncated', False),
                    'host_ip': next((d['ip'] for d in found['devices'] if d.get('local_host')), ''),
                    'networks':[r['iprange'] for r in found['rules'] if str(r['status'])=='0']}
        if video and signals and require_role(request,'admin')['role'] == 'admin':
            found['video_monitored'] = [
                {'id': d['id'], 'ip': d['ip'], 'name': d['name'], 'groups':d['groups'],
                 'protocol': signals[d['ip']]['protocol'], 'conflict':bool(signals[d['ip']].get('conflict'))}
                for d in active['devices'] if d['ip'] in signals
            ]
        if not admin:
            for item in found['devices']:
                item.pop('serial', None)
        return found

    @app.post('/api/engine/discovery')
    async def discovery(request: Request):
        return await run_in_threadpool(current().discover, (await body(request)).get('network', ''))

    @app.post('/api/engine/ha-token')
    def ha_token(identities: bool = False):
        token = (IDENTITY_PREFIX if identities else '') + secrets.token_urlsafe(40)
        path = Path(core.BASE_DIR) / 'home-assistant-token.sha256'
        with current().lock:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as handle: handle.write(hashlib.sha256(token.encode()).hexdigest())
            current().identities.clear()
        return {'token': token}

    @app.post('/api/ha/identities')
    async def sync_identities(request: Request):
        content = bytearray()
        async for chunk in request.stream():
            if len(content) + len(chunk) > 2097152:
                return JSONResponse({'error': 'invalid_request'}, status_code=413)
            content.extend(chunk)

        def accept():
            with current().lock:
                if not valid_ha_token(request.headers.get('authorization', ''), core.BASE_DIR, identity=True):
                    raise PermissionError('permission_denied')
                try:
                    return {'matched': current().identities.accept(json.loads(content), neighbors(core))}
                except (ValueError, RecursionError):
                    raise EngineError('invalid_request') from None
        return await run_in_threadpool(accept)

    @app.post('/api/engine/legacy')
    def legacy():
        if os.environ.get('HOMEII_ENGINE') == 'zabbix':
            raise EngineError('bundled_engine_required')
        core.set_setting('monitoring_engine', 'legacy')
        core.ensure_background_workers()
        return {'ok': True}

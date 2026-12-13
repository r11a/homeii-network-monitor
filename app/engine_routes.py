"""Authenticated HOMEii product API for the independent local Zabbix engine."""
import csv
import hashlib
import io
import ipaddress
import hmac
import json
import os
from pathlib import Path
import secrets

from fastapi import Query, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .config import APP_VERSION
from .device_metrics import metrics, setup_metrics
from .incident_desk import IncidentDesk
from .zabbix import Engine, EngineError

_engines = {}


def preview_csv(data, snapshot):
    if snapshot.get('stale'): raise EngineError(snapshot['error'])
    if not isinstance(data, str) or len(data)>512000: raise EngineError('invalid_csv')
    seen = {d['ip'] for d in snapshot['devices']}
    rows, rejected = [], []
    try:
        reader = csv.DictReader(io.StringIO(data.lstrip('\ufeff')), strict=True)
        if not reader.fieldnames or 'ip' not in [f.lower().strip() for f in reader.fieldnames]:
            raise EngineError('invalid_csv')
        for index, raw in enumerate(reader, 2):
            if index > 501: raise EngineError('invalid_csv')
            entry = {k.lower().strip(): (v or '').strip() for k, v in raw.items() if k}
            try: address = str(ipaddress.ip_address(entry['ip']))
            except ValueError:
                rejected.append({'line': index, 'reason': 'invalid_ip'})
                continue
            if address in seen:
                rejected.append({'line': index, 'reason':'duplicate_address'})
                continue
            seen.add(address)
            rows.append({'ip':address, 'name':entry.get('name','')[:128], 'location':entry.get('location','')[:255],
                         'group':entry.get('group',entry.get('groups','')).split(', ')[0][:128],
                         'critical':entry.get('critical','').lower() in ('true','1','yes','כן')})
    except csv.Error:
        raise EngineError('invalid_csv') from None
    return {'rows':rows, 'rejected':rejected}


def discovery_identity(result, core):
    """Enrich proposals using local observations without inventing identities."""
    neighbors = {row['ip']: row for row in core.read_proc_arp()}
    devices = []
    for device in result['devices']:
        neighbor = neighbors.get(device['ip'], {})
        mac = neighbor.get('mac', '')
        hostname = device['name'] if device.get('name') != device['ip'] else ''
        category = core.auto_category(hostname, '') if hostname else ''
        devices.append({**device, 'hostname': hostname, 'mac': mac,
                        'vendor': neighbor.get('vendor', '') if mac else '',
                        'device_type': category, 'type_inferred': bool(category),
                        'identity': 'local_neighbor' if mac else 'address_only',
                        'identity_sources': (['discovery_dns'] if hostname else []) + (['local_arp'] if mac else [])})
    return {**result, 'devices': devices}


def engine(directory):
    key = str(directory)
    if key not in _engines: _engines[key] = Engine(Path(directory))
    return _engines[key]


def valid_ha_token(header, directory):
    if not header.startswith('Bearer '): return False
    try: digest = (Path(directory) / 'home-assistant-token.sha256').read_text().strip()
    except OSError: return False
    return hmac.compare_digest(digest, hashlib.sha256(header[7:].encode()).hexdigest())


def desk_for(core):
    current = engine(core.BASE_DIR)
    if not hasattr(current, 'desk'):
        current.desk = IncidentDesk(core, current)
    return current.desk


def ha_dashboard(directory, core=None):
    snapshot = engine(directory).snapshot()
    if snapshot['stale']:
        return JSONResponse({'error': 'monitoring_unavailable'}, status_code=503)
    delivery = {}
    if core is not None:
        desk = desk_for(core)
        delivery = {'notifications': desk.enrich(snapshot, for_ha=True)['notifications'], 'source': desk.source}
    return {**delivery, 'status': {**snapshot['counts'], 'version': APP_VERSION, 'monitoring_stale': False, 'engine': 'zabbix',
                       'last_update': snapshot['updated_at'], 'open_alerts': len(snapshot['events'])},
            'devices': [{**d, 'device_id': 'zabbix-' + d['id'], 'display_name': d['name'],
                         'category': ', '.join(d['groups']), 'last_seen': d['last_check'], 'approved': True,
                         'mac': '', 'pinned': False, 'manual': True} for d in snapshot['devices']],
            'alerts': [{**event, 'status': 'open', 'message': event['name'],
                        'created_at': event['since']} for event in snapshot['events']], 'availability': {}}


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

    @app.get('/api/engine/config')
    def config():
        return {**current().public_config(), 'active': core.zabbix_enabled(), 'version_label': APP_VERSION}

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
    def devices(search: str = '', state: str = '', page: int = Query(1, ge=1), limit: int = Query(50, ge=1, le=100),
                group: str | None = None, focus: str = ''):
        result = current().inventory(search[:200], state, page, limit, group, focus)
        if result.get('focused'):
            result['focused'] = discovery_identity({'devices': [result['focused']]}, core)['devices'][0]
        return desk.enrich(discovery_identity(result, core))

    @app.get('/api/engine/rules')
    def rules(): return desk.rules()

    @app.post('/api/engine/rules')
    async def change_rules(request: Request):
        return await run_in_threadpool(desk.rules, await body(request))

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
                month: str = Query('', max_length=7), previous: bool = False):
        if minutes not in (0, 15, 60) or (minutes and (days != 1 or month or previous)) or (month and days != 1):
            raise EngineError('invalid_history_window')
        return current().history(hostid, days, minutes, month, previous)

    @app.get('/api/engine/topology')
    def topology():
        snapshot = current().snapshot()
        if snapshot['stale']: raise EngineError(snapshot['error'])
        return {'nodes': [{k: host.get(k) for k in ('id','name','ip','parent','status','groups','managed')}
                          for host in snapshot['devices']]}

    @app.post('/api/engine/import-preview')
    async def preview(request: Request):
        data = await body(request)
        return preview_csv(data.get('csv'), await run_in_threadpool(current().snapshot))

    @app.get('/api/engine/hosts/{hostid}/metrics')
    def read_metrics(hostid: str): return metrics(current(), hostid)

    @app.post('/api/engine/hosts/{hostid}/metrics')
    async def add_metrics(hostid: str, request: Request):
        return await run_in_threadpool(setup_metrics, current(), hostid, await body(request))

    @app.post('/api/engine/hosts/{hostid}/delete')
    async def remove_host(hostid: str, request: Request):
        return await run_in_threadpool(current().remove_host, hostid, await body(request))

    @app.post('/api/engine/hosts')
    async def create_host(request: Request):
        return await run_in_threadpool(current().add_host, await body(request))

    @app.post('/api/engine/hosts/{hostid}/update')
    async def update_host(hostid: str, request: Request):
        return await run_in_threadpool(current().update_host, hostid, await body(request))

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

    @app.get('/api/engine/discovery')
    def discoveries(summary: bool = False):
        found = current().discoveries()
        if summary:
            return {'pending':len(found['devices']), 'truncated':found.get('truncated', False),
                    'networks':[r['iprange'] for r in found['rules'] if str(r['status'])=='0']}
        return discovery_identity(found, core)

    @app.post('/api/engine/discovery')
    async def discovery(request: Request):
        return await run_in_threadpool(current().discover, (await body(request)).get('network', ''))

    @app.post('/api/engine/ha-token')
    def ha_token():
        token = secrets.token_urlsafe(40)
        path = Path(core.BASE_DIR) / 'home-assistant-token.sha256'
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as handle: handle.write(hashlib.sha256(token.encode()).hexdigest())
        return {'token': token}

    @app.post('/api/engine/legacy')
    def legacy():
        if os.environ.get('HOMEII_ENGINE') == 'zabbix':
            raise EngineError('bundled_engine_required')
        core.set_setting('monitoring_engine', 'legacy')
        core.ensure_background_workers()
        return {'ok': True}

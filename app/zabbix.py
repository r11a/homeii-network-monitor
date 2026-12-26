"""Local Zabbix 7.x adapter. Zabbix remains the measurement/event authority."""
from __future__ import annotations

import copy
from datetime import datetime, timezone, timedelta
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler
import uuid

from .device_identity import RegistryHints, mac_address
from .network_monitor import NetworkMonitor, PREFIX, local_address
from .video_signals import VideoSignals


class EngineError(Exception):
    """Public, credential-free error code."""


def rejection_code(method, result):
    # Never return Zabbix error text. It can include credentials or inventory.
    error = result.get('error') if isinstance(result, dict) else None
    detail = str(error.get('data', '')).casefold() if isinstance(error, dict) else ''
    if any(reason in detail for reason in ('not authorized', 'session terminated', 'no permissions', 'permission denied')):
        return 'engine_access_denied'
    if method in ('host.update', 'host.create'):
        if 'already exists' in detail and 'name' in detail:
            return 'duplicate_device_name'
        if '/tags/' in detail or '/tags"' in detail:
            return 'device_tags_rejected'
        if '/groups' in detail:
            return 'device_category_rejected'
    if method == 'hostgroup.create':
        return 'device_category_rejected'
    return 'engine_request_rejected'


def normalize_url(value: str) -> str:
    try:
        parts = urlsplit(value.strip())
        if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError()
        _ = parts.port
        path = parts.path.rstrip('/')
        if not path.endswith('/api_jsonrpc.php'): path += '/api_jsonrpc.php'
        return urlunsplit((parts.scheme, parts.netloc, path, '', ''))
    except (ValueError, AttributeError):
        raise EngineError('invalid_server_url') from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        raise EngineError('server_redirect_not_allowed')


class Client:
    def __init__(self, config: dict):
        self.url = normalize_url(config.get('url', ''))
        self.token = config.get('token', '')
        context = ssl.create_default_context()
        if config.get('verify_tls', True) is not True:
            raise EngineError('tls_verification_required')
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def call(self, method: str, params=None):
        headers = {'Content-Type': 'application/json-rpc'}
        if self.token and method not in ('apiinfo.version', 'user.login'):
            headers['Authorization'] = f'Bearer {self.token}'
        body = {'jsonrpc': '2.0', 'method': method, 'params': params if params is not None else {}, 'id': 1}
        try:
            with self.opener.open(Request(self.url, json.dumps(body).encode(), headers), timeout=15) as response:
                raw = response.read(32 * 1024 * 1024 + 1)
            if len(raw) > 32 * 1024 * 1024: raise EngineError('engine_response_too_large')
            result = json.loads(raw)
            if not isinstance(result, dict) or 'result' not in result:
                raise EngineError(rejection_code(method, result))
            return result['result']
        except HTTPError as exc:
            raise EngineError('engine_access_denied' if exc.code in (401, 403) else 'engine_unreachable') from None
        except (URLError, TimeoutError, OSError):
            raise EngineError('engine_unreachable') from None
        except (ValueError, UnicodeError):
            raise EngineError('invalid_engine_response') from None


def interval_seconds(delay) -> int:
    match = re.fullmatch(r'(\d+)([smhd]?)', str(delay))
    if not match: return 60
    return max(1, int(match[1]) * {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}[match[2]])


LABEL_FIELDS = {'labels': 255, 'icon': 32, 'manufacturer': 128, 'model': 128, 'notes': 255}


def device_labels(payload):
    labels = {}
    for key, limit in LABEL_FIELDS.items():
        if key not in payload:
            continue
        value = payload[key]
        if not isinstance(value, str) or len(value) > limit or '\x00' in value:
            raise EngineError('invalid_request')
        if key == 'icon' and not re.fullmatch(r'[a-z0-9-]*', value):
            raise EngineError('invalid_request')
        labels['homeii.' + key] = value.strip()
    for key in ('pinned', 'paused'):
        if key in payload and not isinstance(payload[key], bool):
            raise EngineError('invalid_request')
    if 'pinned' in payload:
        labels['homeii.pinned'] = '1' if payload['pinned'] else ''
    return labels


def host_key(ip):
    return 'homeii-' + uuid.uuid5(uuid.NAMESPACE_URL, 'homeii:ip:' + ip).hex


def host_group(client, name):
    rows = client.call('hostgroup.get', {'filter': {'name': [name]}, 'output': ['groupid']})
    return rows[0]['groupid'] if rows else client.call('hostgroup.create', {'name': name})['groupids'][0]


def report_rows(client, itemid, kind, start, end):
    # ICMP items have at most one sample per second. Move past the oldest
    # second on each page instead of silently dropping the start of a month.
    while end >= start:
        rows = client.call('history.get', {'itemids': [itemid], 'history': kind,
            'output': ['clock', 'value'], 'time_from': start, 'time_till': end,
            'sortfield': ['clock'], 'sortorder': 'DESC', 'limit': 20000})
        yield from rows
        if len(rows) < 20000:
            break
        oldest = int(rows[-1]['clock'])
        if oldest > end:
            raise EngineError('invalid_engine_response')
        end = oldest - 1


def history_buckets(rows: list, now: int, interval: int = 60, days: int = 1, minutes: int = 0) -> dict:
    duration = minutes * 60 or 86400 * days
    start = now - duration
    size = max(interval, (duration + 95) // 96) if minutes else 900 * days
    buckets = [{'start': t, 'status': 'unknown', 'samples': 0, 'availability': None}
               for t in range(start, now, size)]
    values = {}
    for row in rows:
        stamp = int(row['clock'])
        if start <= stamp <= now and str(row['value']) in ('0', '1'):
            values[stamp] = int(row['value'])
    counts = [[] for _ in buckets]
    covered = 0
    end = start
    for stamp, value in sorted(values.items()):
        counts[min(len(counts) - 1, (stamp - start) // size)].append(value)
        span_end = min(now, stamp + interval)
        covered += max(0, span_end - max(stamp, end))
        end = max(end, span_end)
    for bucket, samples in zip(buckets, counts):
        if samples:
            bucket.update(samples=len(samples), availability=round(sum(samples) / len(samples) * 100, 2),
                          status='online' if all(samples) else 'offline' if not any(samples) else 'unstable')
    return {'series': buckets, 'bucket_seconds': size, 'samples': len(values), 'successes':sum(values.values()), 'coverage': round(covered / duration * 100, 2),
            'availability': round(sum(values.values()) / len(values) * 100, 2) if values else None,
            'method': 'successful_recorded_checks', 'from': start, 'to': now}


class Engine:
    def __init__(self, directory: Path):
        self.directory = directory
        self.lock = threading.RLock()
        self.cached = None
        self.archived = {}
        self.attempted = 0.0
        self.histories = {}
        self.identities = RegistryHints()
        self.video = VideoSignals()
        self.network = NetworkMonitor()

    @property
    def config_path(self): return self.directory / 'zabbix-connection.json'

    def config(self) -> dict:
        try:
            result = json.loads(self.config_path.read_text(encoding='utf-8'))
            return result if isinstance(result, dict) else {}
        except (OSError, ValueError): return {}

    def save_config(self, config: dict):
        config = {**config, 'url': normalize_url(config['url'])}
        with self.lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            temporary = self.config_path.with_suffix('.tmp')
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                json.dump(config, handle)
            os.replace(temporary, self.config_path)
            self.cached = None; self.attempted = 0; self.histories.clear()
            self.identities.clear()
            self.network = NetworkMonitor()
            self.archived.clear()

    def public_config(self):
        config = self.config()
        return {'configured': bool(config.get('token')), 'url': config.get('url', ''),
                'local_engine': config.get('url') == 'http://127.0.0.1:9081/api_jsonrpc.php' and bool(os.environ.get('HOMEII_BUNDLED_ZABBIX')),
                'version': config.get('version', ''), 'local_bundle': bool(os.environ.get('HOMEII_BUNDLED_ZABBIX'))}

    def client(self):
        config = self.config()
        if not config.get('token'): raise EngineError('engine_not_configured')
        return Client(config)

    def connect(self, payload: dict):
        config = {'url': payload.get('url', ''), 'token': payload.get('token', ''), 'verify_tls': True}
        client = Client(config)
        version = str(client.call('apiinfo.version'))
        if not version.startswith('7.'): raise EngineError('unsupported_engine_version')
        # API token is preferred; username/password creates a session without retaining the password.
        if not config['token']:
            if not payload.get('username') or not payload.get('password'): raise EngineError('credentials_required')
            config['token'] = client.call('user.login', {'username': payload['username'], 'password': payload['password']})
            client.token = config['token']
        client.call('host.get', {'countOutput': True})
        config['version'] = version
        self.save_config(config)
        return self.public_config()

    def snapshot(self, force=False) -> dict:
        with self.lock:
            now = int(time.time())
            if not force and self.cached and time.monotonic() - self.attempted < 15:
                return self._aged(copy.deepcopy(self.cached), now)
            self.attempted = time.monotonic()
            try:
                client = self.client()
                hosts = client.call('host.get', {'output': ['hostid', 'host', 'name', 'status', 'maintenance_status'],
                    'selectInventory': ['name', 'type', 'vendor', 'model', 'macaddress_a'],
                    'selectInterfaces': ['interfaceid', 'ip', 'dns', 'useip', 'main', 'type'],
                    'selectHostGroups': ['groupid', 'name'], 'selectTags': 'extend', 'limit': 10001})
                if len(hosts) > 10000: raise EngineError('inventory_limit_exceeded')
                items = []
                for start in range(0, len(hosts), 500):
                    items.extend(client.call('item.get', {'hostids': [h['hostid'] for h in hosts[start:start+500]],
                        'output': ['itemid', 'hostid', 'key_', 'lastvalue', 'lastclock', 'state', 'status', 'value_type', 'delay'],
                        'search': {'key_': 'icmpping'}, 'startSearch': True}))
                by_host = {}
                for item in items:
                    key = item.get('key_', '').split('[')[0]
                    # Prefer enabled/supported items when a host has multiple checks.
                    entries = by_host.setdefault(item['hostid'], {})
                    if key not in entries or (item.get('status') == '0' and item.get('state') == '0'):
                        entries[key] = item
                problems = client.call('problem.get', {'output': ['eventid', 'objectid', 'name', 'severity', 'clock', 'acknowledged', 'suppressed'],
                    'source': 0, 'object': 0, 'sortfield': ['eventid'], 'sortorder': 'DESC', 'limit': 5001})
                truncated = len(problems) > 5000
                problems = problems[:5000]
                trigger_hosts = {}
                for start in range(0, len(problems), 500):
                    triggers = client.call('trigger.get', {'triggerids': list({p['objectid'] for p in problems[start:start+500]}),
                        'output': ['triggerid'], 'selectHosts': ['hostid']})
                    trigger_hosts.update({t['triggerid']: [h['hostid'] for h in t.get('hosts', [])] for t in triggers})
                devices, archived = [], {}
                for host in hosts:
                    probes = by_host.get(host['hostid'], {})
                    ping = probes.get('icmpping', {})
                    interfaces = sorted(host.get('interfaces', []), key=lambda x: (x.get('main') != '1', x.get('type') != '1'))
                    interface = interfaces[0] if interfaces else {}
                    tags = {t['tag']: t['value'] for t in host.get('tags', [])}
                    marker = re.fullmatch(r'(\d{1,12}):([01])', tags.get('homeii.trash',''))
                    if (marker and host.get('status') == '1' and re.fullmatch(r'homeii-[a-f0-9]{32}', host['host'])):
                        archived[host['hostid']] = {
                            'id':host['hostid'], 'name':host.get('name') or host['host'], 'ip':interface.get('ip',''),
                            'stamp':int(marker[1]), 'paused':marker[2]=='1', 'parent':tags.get('homeii.parent',''),
                            'registered_mac':tags.get('homeii.mac','') or (host.get('inventory') or {}).get('macaddress_a','')}
                        continue
                    devices.append({'id': host['hostid'], 'name': host.get('name') or host['host'],
                        'equipment': host.get('inventory') or {},
                        'hostname': interface.get('dns') or tags.get('homeii.hostname', ''),
                        'registered_mac': tags.get('homeii.mac', ''),
                        'snmp_interface': any(i.get('type') == '2' and i.get('main') == '1' for i in interfaces),
                        'confirmed_port': tags.get('homeii.switch.port', ''),
                        'saved_video': {
                            'protocol':tags['homeii.video.source'], 'mac':tags.get('homeii.mac',''),
                            'manufacturer':tags.get('homeii.video.manufacturer',''),
                            'inferred_maker':tags.get('homeii.video.inferred')=='1',
                            'type':tags.get('homeii.video.type',''), 'model':tags.get('homeii.video.model',''),
                            'stamp':0
                        } if tags.get('homeii.video.source') else None,
                        'ip': interface.get('ip', '') if interface.get('useip', '1') == '1' else interface.get('dns', ''),
                        'groups': [tags['homeii.category']] if tags.get('homeii.category') else
                                  [g['name'] for g in host.get('hostgroups', [])],
                        'category_override': bool(tags.get('homeii.category')),
                        'icon': tags.get('homeii.icon', ''),
                        'labels': tags.get('homeii.labels',''),
                        'notes': tags.get('homeii.notes', ''), 'pinned': tags.get('homeii.pinned') == '1',
                        'manual_identity': {k: tags['homeii.' + k] for k in ('manufacturer', 'model')
                                            if tags.get('homeii.' + k)},
                        'managed': bool(re.fullmatch(r'homeii-[a-f0-9]{32}', host.get('host', ''))),
                        'parent': tags.get('homeii.parent', ''),
                        'critical': tags.get('homeii.priority') == 'critical', 'location': tags.get('homeii.location', ''),
                        'status': 'unknown', 'paused': host.get('status') != '0', 'maintenance': host.get('maintenance_status') == '1',
                        'last_check': int(ping.get('lastclock') or 0), 'check_interval': interval_seconds(ping.get('delay', '60')),
                        'probe_ok': ping.get('state') == '0' and ping.get('status') == '0',
                        'probe_value': ping.get('lastvalue'), 'itemid': ping.get('itemid'),
                        'metric_items': {key: probes.get(key, {}).get('itemid') for key in ('icmppingsec', 'icmppingloss')},
                        'latency_ms': self._metric(probes.get('icmppingsec'), now, 1000),
                        'loss_percent': self._metric(probes.get('icmppingloss'), now)})
                events = [{'id': p['eventid'], 'name': p['name'], 'severity': int(p['severity']), 'since': int(p['clock']),
                           'acknowledged': p.get('acknowledged') == '1', 'suppressed': p.get('suppressed') == '1',
                           'hostids': trigger_hosts.get(p['objectid'], [])} for p in problems]
                self.archived = archived
                events = [e for e in events if not e['hostids'] or not all(i in archived for i in e['hostids'])]
                self.cached = {'devices': devices, 'events': events, 'updated_at': now, 'stale': False, 'error': '',
                               'events_truncated': truncated, 'engine': 'zabbix'}
            except EngineError as exc:
                self.cached = {**(self.cached or {'devices': [], 'events': [], 'updated_at': 0, 'engine': 'zabbix'}),
                               'stale': True, 'error': str(exc)}
            return self._aged(copy.deepcopy(self.cached), now)

    @staticmethod
    def _metric(item, now, multiplier=1):
        if not item or item.get('state') != '0' or item.get('status') != '0': return None
        if now - int(item.get('lastclock') or 0) > max(90, 3 * interval_seconds(item.get('delay', '60'))): return None
        try: return round(float(item['lastvalue']) * multiplier, 2)
        except (ValueError, TypeError, KeyError): return None

    @staticmethod
    def _aged(snapshot, now):
        counts = {'online': 0, 'offline': 0, 'unknown': 0, 'paused': 0, 'maintenance': 0}
        for device in snapshot['devices']:
            fresh = 0 <= now - device['last_check'] <= max(90, 3 * device['check_interval'])
            state = 'unknown'
            if device['paused']: state = 'paused'
            elif device['maintenance']: state = 'maintenance'
            elif device['probe_ok'] and fresh and device['probe_value'] in ('0', '1'):
                state = 'online' if device['probe_value'] == '1' else 'offline'
            device['status'] = state
            counts[state] += 1
        snapshot['counts'] = {**counts, 'total': len(snapshot['devices']), 'problems': len(snapshot['events'])}
        from .incident_desk import correlate
        correlate(snapshot)
        return snapshot

    def inventory(self, search='', state='', page=1, limit=50, group=None, focus='', enrich=None):
        snapshot = self.snapshot()
        if enrich:
            snapshot = enrich(snapshot)
        # Count the entire network before paging. A host can belong to several groups.
        groups = {}
        equipment = {}
        affected = {id_ for event in snapshot['events'] for id_ in event.get('hostids', [])}
        affected.update(id_ for event in snapshot.get('service_events', []) for id_ in event['hostids'])
        for device in snapshot['devices']:
            for name in dict.fromkeys(device['groups'] or ['']):
                counts = groups.setdefault(name, {'name': name, 'total': 0, 'affected': 0})
                counts['total'] += 1
                kind = device.get('device_type')
                if kind and not device.get('identity_changed'):
                    kinds = equipment.setdefault(name, {})
                    kinds[kind] = kinds.get(kind, 0) + 1
                counts['affected'] += int(device['id'] in affected)
                status = device['status']
                counts[status] = counts.get(status, 0) + 1
            if focus == device['id']:
                snapshot['focused'] = device
        for name, kinds in equipment.items():
            dominant = max(kinds, key=kinds.get)
            if kinds[dominant] * 2 > groups[name]['total']:
                groups[name]['equipment_type'] = dominant
        snapshot['groups'] = sorted(groups.values(), key=lambda item: item['name'].casefold())
        names = {d['id']: d['name'] for d in snapshot['devices']}
        for event in snapshot['events']:
            event['hosts'] = {key: names[key] for key in event['hostids'] if key in names}
        needle = search.casefold().strip()
        devices = [d for d in snapshot['devices'] if (not state or d['status'] == state or
                   (state == 'affected' and d['id'] in affected)) and
                   (group is None or group in (d['groups'] or [''])) and
                   (not needle or needle in ' '.join([d['name'], d['ip'], d['location'], *d['groups'],
                    'HAOS' if d.get('local_host') and d.get('reported_name')=='Home Assistant OS' else '',
                    *(d.get(key, '') for key in ('hostname','reported_name','manufacturer','model','vendor','mac','notes','labels','machine','platform'))]).casefold())]
        rank = {'offline': 0, 'unknown': 1, 'maintenance': 2, 'paused': 3, 'online': 4}
        devices.sort(key=lambda d: (not d.get('pinned'), not d['critical'], rank[d['status']], d['name'].casefold(), d['id']))
        page = max(1, int(page)); limit = max(1, min(100, int(limit)))
        return {**{k: v for k, v in snapshot.items() if k != 'devices'}, 'devices': devices[(page-1)*limit:page*limit],
                'total': len(devices), 'page': page, 'limit': limit}

    def recent_latency(self, ids):
        """One bounded history read for the visible device tiles."""
        snapshot = self.snapshot()
        if snapshot['stale']:
            raise EngineError(snapshot['error'])
        now = int(time.time())
        items = {}
        series = {}
        for device in snapshot['devices']:
            item = device['metric_items'].get('icmppingsec')
            if item and device['id'] in ids:
                items[item] = device['id']
                series[device['id']] = []
        if items:
            rows = self.client().call('history.get', {'itemids': list(items), 'history': 0,
                'output': ['itemid', 'clock', 'value'], 'time_from': now - 900, 'time_till': now,
                'sortfield': ['clock'], 'sortorder': 'DESC', 'limit': 11000})
            for row in reversed(rows):
                if row['itemid'] in items:
                    series[items[row['itemid']]].append([int(row['clock']), round(float(row['value']) * 1000, 2)])
        return {'from': now - 900, 'to': now, 'series': series}

    def history(self, hostid, days=1, minutes=0, month='', previous=False, summary=False):
        snapshot = self.snapshot()
        if snapshot['stale']: raise EngineError(snapshot['error'])
        host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
        if not host: raise EngineError('host_not_found')
        clock = int(time.time())
        now = clock
        if month:
            try:
                first = datetime.strptime(month, '%Y-%m').replace(tzinfo=timezone.utc)
                if previous:
                    first = (first - timedelta(days=1)).replace(day=1)
                following = (first + timedelta(days=32)).replace(day=1)
                if int(following.timestamp()) > clock:
                    raise ValueError()
                days, now = (following-first).days, int(following.timestamp())
            except (ValueError, OverflowError):
                raise EngineError('invalid_history_window') from None
        elif previous:
            now -= days * 86400
        with self.lock:
            cache_key = (hostid, days, minutes, month, previous, summary)
            cached = self.histories.get(cache_key)
            if cached and clock - cached['generated'] < 30: return cached
            source = self.public_config()['url']
            client = self.client()
        # Long reports must not hold the inventory lock while fetching history.
        start = now - (minutes * 60 or 86400 * days)
        end = now - int(bool(previous or month))
        rows = report_rows(client, host['itemid'], 3, start, end) if host['itemid'] else []
        result = {**history_buckets(rows, now, host['check_interval'], days, minutes), 'hostid': hostid,
                  'generated': clock, 'truncated': False, 'metrics': {}}
        if summary:
            result.pop('series')
            result.pop('metrics')
        for key, itemid in (() if summary else host.get('metric_items', {}).items()):
            if not itemid: continue
            bins = [[0, 0] for _ in result['series']]
            for measurement in report_rows(client, itemid, 0, start, end):
                stamp = int(measurement['clock'])
                if start <= stamp <= end:
                    index = min(len(bins) - 1, (stamp-start)//result['bucket_seconds'])
                    bins[index][0] += float(measurement['value']) * (1000 if key == 'icmppingsec' else 1)
                    bins[index][1] += 1
            result['metrics'][key] = [{'start': bucket['start'], 'value': round(total/n, 3) if n else None}
                                      for (total, n), bucket in zip(bins, result['series'])]
        with self.lock:
            if source != self.public_config()['url']:
                raise EngineError('engine_unreachable')
            if len(self.histories) > 200: self.histories.clear()
            self.histories[cache_key] = result
            return result

    def available(self, hosts, ip, mac='', exclude=''):
        mac = mac_address(mac)
        for d in [*hosts, *self.archived.values()]:
            if d['id'] == exclude:
                continue
            if d['ip'] == ip or (mac and mac in (mac_address(d.get('registered_mac')),
                    mac_address((d.get('equipment') or {}).get('macaddress_a')))):
                if d['id'] in self.archived:
                    raise EngineError('device_in_bin')
                raise EngineError('duplicate_address' if d['ip'] == ip else 'identity_changed')

    def recycle(self, hostid, payload, observed):
        with self.lock:
            snapshot = self.snapshot(force=True)
            if snapshot['stale']:
                raise EngineError('engine_unavailable')
            active = {d['id']:d for d in snapshot['devices']}
            action = payload.get('action')
            if action not in ('trash','restore','purge'):
                raise EngineError('invalid_request')
            d = (active if action=='trash' else self.archived).get(hostid)
            if not d or not d.get('managed', True):
                raise EngineError('host_not_found')
            if not d['ip'] or payload.get('confirm') != d['ip']:
                raise EngineError('confirmation_required')
            if action != 'restore' and any(n.get('parent') == hostid for n in [*active.values(), *self.archived.values()]):
                raise EngineError('linked_host')
            client = self.client()
            if action == 'purge':
                client.call('host.delete', [hostid])
            else:
                if action == 'restore':
                    if d['parent'] and d['parent'] not in active:
                        raise EngineError('invalid_parent')
                    mac = mac_address(d['registered_mac'])
                    live = observed.get(d['ip'],{}).get('mac')
                    if mac and ((live and live != mac) or any(ip != d['ip'] and v['mac']==mac for ip,v in observed.items())):
                        raise EngineError('identity_changed')
                    self.available(active.values(), d['ip'], live or mac, hostid)
                existing = client.call('host.get', {'hostids':[hostid], 'output':['hostid'], 'selectTags':'extend'})
                if not existing:
                    raise EngineError('host_not_found')
                tags = [{'tag':t['tag'], 'value':t['value']} for t in existing[0].get('tags', [])
                        if t['tag'] != 'homeii.trash' and str(t.get('automatic','0'))=='0']
                if action == 'trash':
                    tags.append({'tag':'homeii.trash','value':f"{int(time.time())}:{int(d['paused'])}"})
                client.call('host.update', {'hostid':hostid, 'status':int(action=='trash' or d['paused']), 'tags':tags})
            self.attempted = 0
            self.histories.clear()
            self.track(hostid, action, d['ip'])
            return {'ok':True}

    def track(self, host, action, detail):
        if hasattr(self, 'desk'):
            self.desk.track(host, action, detail)

    def add_host(self, payload, identity=None):
        try: ip = str(ipaddress.ip_address(str(payload.get('ip', '')).strip()))
        except ValueError: raise EngineError('invalid_ip') from None
        identity = identity or {}
        name = (str(payload.get('name') or '').strip() or identity.get('suggested_name') or ip)[:128]
        identity_tags = [{'tag': 'homeii.' + key, 'value': identity[key]} for key in ('mac','hostname') if identity.get(key)]
        identity_tags.extend({'tag':k, 'value':v} for k,v in device_labels(payload).items() if v)
        if identity.get('video_protocol') and identity.get('mac') and not identity.get('video_conflict'):
            metadata = {'source':identity['video_protocol'], 'type':identity.get('device_type'),
                        'model':identity.get('model'), 'manufacturer':identity.get('manufacturer'),
                        'inferred':'1' if identity.get('manufacturer_inferred') else ''}
            identity_tags.extend({'tag':'homeii.video.'+k, 'value':v} for k,v in metadata.items() if v)
        group = str(payload.get('group') or identity.get('suggested_group') or 'HOMEii').strip()[:128]
        with self.lock:
            snapshot = self.snapshot(force=True)
            if snapshot['stale']: raise EngineError(snapshot['error'])
            self.available(snapshot['devices'], ip, identity.get('mac'))
            client = self.client()
            groupid = host_group(client, group)
            templates = client.call('template.get', {'filter': {'host': ['ICMP Ping']}, 'output': ['templateid']})
            if not templates: raise EngineError('icmp_template_missing')
            result = client.call('host.create', {'host': host_key(ip), 'name': name,
                'status': 1 if payload.get('paused') else 0,
                'interfaces': [{'type': 1, 'main': 1, 'useip': 1, 'ip': ip, 'dns': '', 'port': '10050'}],
                'groups': [{'groupid': groupid}], 'templates': [{'templateid': templates[0]['templateid']}],
                'tags': identity_tags + [{'tag': 'homeii.priority', 'value': 'critical' if payload.get('critical') is True else 'normal'},
                         {'tag': 'homeii.location', 'value': str(payload.get('location', ''))[:255]}]})
            self.attempted = 0
            self.track(result['hostids'][0], 'added', ip)
            return {'id': result['hostids'][0], 'name': name, 'ip': ip, 'groups': [group]}

    def update_host(self, hostid, payload, *, verified_mac=None, verified_port=''):
        with self.lock:
            snapshot = self.snapshot(force=True)
            if snapshot['stale']: raise EngineError(snapshot['error'])
            devices = {d['id']: d for d in snapshot['devices']}
            device = devices.get(hostid)
            if not device: raise EngineError('host_not_found')
            if 'category' in payload:
                # Keep imported and multi-group Zabbix memberships (and their permissions) intact.
                if 'group' in payload or not isinstance(payload['category'], str):
                    raise EngineError('invalid_request')
                group = payload['category'].strip()
                if len(group) > 128 or (not group and not device.get('category_override')):
                    raise EngineError('invalid_request')
                if device['managed'] and len(device['groups']) <= 1 and not device.get('category_override'):
                    payload = {**payload, 'group':group}
                    del payload['category']
            labels = device_labels(payload)
            client = self.client()
            hosts = client.call('host.get', {'hostids': [hostid], 'output': ['hostid'], 'selectTags': 'extend',
                'selectInterfaces': ['interfaceid','ip','useip','type']})
            if not hosts: raise EngineError('host_not_found')
            update = {'hostid': hostid}
            if 'name' in payload:
                name = str(payload['name']).strip()[:128]
                if not name: raise EngineError('invalid_request')
                update['name'] = name
            if 'paused' in payload:
                if not isinstance(payload['paused'], bool): raise EngineError('invalid_request')
                update['status'] = '1' if payload['paused'] else '0'
            if 'ip' in payload:
                if not device['managed']: raise EngineError('external_host')
                try: ip = str(ipaddress.ip_address(str(payload['ip']).strip()))
                except ValueError: raise EngineError('invalid_ip') from None
                if device.get('snmp_interface') and ip != device['ip']:
                    if not local_address(ip) and client.call('item.get', {
                        'hostids':[hostid], 'filter':{'key_':PREFIX+'system'}, 'output':['itemid']
                    }):
                        raise EngineError('network_local_only')
                self.available(devices.values(), ip, verified_mac, hostid)
                interfaces = hosts[0].get('interfaces', [])
                if not interfaces or not any(i.get('ip') == device['ip'] and i.get('useip') == '1' for i in interfaces):
                    raise EngineError('invalid_ip')
                update['host'] = host_key(ip)
                # Zabbix can reset the visible name to the new technical host key.
                update.setdefault('name', device['name'])
                update['interfaces'] = [{'interfaceid': i['interfaceid'], **({'ip': ip} if
                    i.get('useip') == '1' and i['ip'] == device['ip'] else {})} for i in interfaces]
            moved = 'ip' in payload and ip != device['ip']
            if moved or labels or any(key in payload for key in ('location','critical','parent','category')):
                edited = {'homeii.location','homeii.priority','homeii.parent','homeii.category', *labels}
                if moved and not verified_mac:
                    edited.update(('homeii.manufacturer','homeii.model'))
                # selectTags=extend includes read-only fields. Leave automatic tags under discovery control.
                original = [{'tag': t['tag'], 'value': t['value']} for t in hosts[0].get('tags', [])
                            if str(t.get('automatic', '0')) == '0']
                if moved:
                    if not verified_mac:
                        original = [t for t in original if not t['tag'].startswith('homeii.video.')]
                    original = [t for t in original if t['tag'] not in ('homeii.mac', 'homeii.hostname')]
                    if verified_mac:
                        original.append({'tag':'homeii.mac','value':verified_mac})
                if 'parent' in payload or (moved and not verified_mac):
                    original = [t for t in original if t['tag'] != 'homeii.switch.port']
                    if verified_port and payload.get('parent'):
                        original.append({'tag':'homeii.switch.port', 'value':verified_port})
                tags = {t['tag']: t['value'] for t in original if t['tag'] in edited}
                if moved and not verified_mac:
                    tags.pop('homeii.manufacturer', None)
                    tags.pop('homeii.model', None)
                tags.update(labels)
                if 'category' in payload: tags['homeii.category'] = group
                if 'location' in payload: tags['homeii.location'] = str(payload['location'])[:255]
                if 'critical' in payload: tags['homeii.priority'] = 'critical' if payload['critical'] is True else 'normal'
                if 'parent' in payload:
                    parent = str(payload['parent'])
                    seen = {hostid}
                    while parent:
                        if parent in seen or parent not in devices: raise EngineError('invalid_parent')
                        seen.add(parent)
                        parent = devices[parent].get('parent')
                    tags['homeii.parent'] = str(payload['parent'])
                update['tags'] = [t for t in original if t['tag'] not in edited] + [{'tag': k, 'value': v} for k, v in tags.items() if v]
            if 'group' in payload:
                group = str(payload['group']).strip()
                if not device['managed'] or len(device['groups']) > 1 or device.get('category_override'): raise EngineError('external_host')
                if not group or len(group) > 128: raise EngineError('invalid_request')
                update['groups'] = [{'groupid': host_group(client, group)}]
            client.call('host.update', update)
            self.attempted = 0
            if moved or payload.get('paused'):
                self.network.forget(hostid, device['ip'])
            if moved:
                self.track(hostid, 'move' if verified_mac else 'address', device['ip']+' → '+ip)
            if 'paused' in payload:
                self.track(hostid, 'pause' if payload['paused'] else 'resume', device['ip'])
            changed = sorted(set(payload) & {'name','location','icon','manufacturer','model','category','group','notes','labels','pinned','critical','parent'})
            if changed:
                self.track(hostid, 'edit', ', '.join(changed))
            self.histories.clear()
            return {'ok': True}

    def remove_host(self, hostid, payload):
        with self.lock:
            snapshot = self.snapshot(force=True)
            if snapshot['stale']: raise EngineError(snapshot['error'])
            device = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
            if not device or not device['managed']: raise EngineError('external_host')
            if not device['ip'] or payload.get('confirm') != device['ip']: raise EngineError('confirmation_required')
            if any(d.get('parent') == hostid for d in [*snapshot['devices'], *self.archived.values()]): raise EngineError('linked_host')
            self.client().call('host.delete', [hostid])
            self.track(hostid, 'purge', device['ip'])
            self.attempted = 0
            self.histories.clear()
            return {'ok': True}

    def acknowledge(self, eventid, actor):
        snapshot = self.snapshot(force=True)
        if snapshot['stale']: raise EngineError(snapshot['error'])
        if not any(e['id'] == eventid for e in snapshot['events']): raise EngineError('event_not_found')
        self.client().call('event.acknowledge', {'eventids': [eventid], 'action': 6, 'message': f'HOMEii: acknowledged by {actor[:128]}'})
        self.attempted = 0
        return {'ok': True}

    def check_now(self, hostid):
        snapshot = self.snapshot()
        if snapshot['stale']: raise EngineError(snapshot['error'])
        host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
        if not host or not host['itemid'] or host['paused']: raise EngineError('check_unavailable')
        self.client().call('task.create', {'type': 6, 'request': {'itemid': host['itemid']}})
        return {'ok': True, 'queued': True}

    def check_group(self, group):
        if not isinstance(group, str):
            raise EngineError('invalid_request')
        snapshot = self.snapshot(force=True)
        if snapshot['stale']:
            raise EngineError(snapshot['error'])
        members = [d for d in snapshot['devices'] if group in (d['groups'] or [''])]
        tasks = [{'type':6, 'request':{'itemid':d['itemid']}} for d in members
                 if d.get('itemid') and not d.get('paused') and not d.get('maintenance')]
        if not tasks:
            raise EngineError('check_unavailable')
        self.client().call('task.create', tasks)
        return {'queued':len(tasks), 'skipped':len(members)-len(tasks)}

    def discover(self, network):
        try:
            net = ipaddress.ip_network(network, strict=False)
            private = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
            if net.version != 4 or net.num_addresses > 4096 or not any(net.subnet_of(p) for p in private): raise ValueError()
        except (ValueError, TypeError): raise EngineError('invalid_local_network') from None
        name = f'HOMEii {net}'
        with self.lock:
            client = self.client()
            rules = client.call('drule.get', {'filter': {'name': [name]}, 'output': ['druleid']})
            if rules: return {'ok': True, 'id': rules[0]['druleid']}
            # Zabbix accepts IPv4 CIDR masks only through /30. Keep /31-/32
            # bounded by listing their actual addresses instead of widening them.
            iprange = ','.join(str(address) for address in net) if net.prefixlen > 30 else str(net)
            result = client.call('drule.create', {'name': name, 'iprange': iprange, 'delay': '10m',
                'dchecks': [{'type': 12}]})
            return {'ok': True, 'id': result['druleids'][0]}

    def discoveries(self, include_known=False):
        client = self.client()
        rules = client.call('drule.get', {'output': ['druleid', 'name', 'iprange', 'status'], 'search': {'name': 'HOMEii '}, 'startSearch': True})
        if not rules: return {'rules': [], 'devices': []}
        found = client.call('dhost.get', {'druleids': [r['druleid'] for r in rules], 'output': ['dhostid', 'status'],
            'selectDServices': ['ip', 'dns', 'status', 'lastup'], 'limit': 10001})
        snapshot = self.snapshot()
        if snapshot['stale']: raise EngineError(snapshot['error'])
        existing = {d['ip'] for d in [*snapshot['devices'], *self.archived.values()]}
        devices = {}
        for host in found:
            for service in host.get('dservices', []):
                ip = service.get('ip')
                if ip and (include_known or ip not in existing) and service.get('status') == '0':
                    devices[ip] = {'ip': ip, 'name': service.get('dns') or ip, 'identity': 'address_only',
                                   'last_seen': int(service.get('lastup') or 0)}
        return {'rules': rules, 'devices': list(devices.values()), 'truncated': len(found) > 10000}

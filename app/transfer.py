"""Portable HOMEii configuration. Full databases and credentials stay in HA cold backups."""
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import time

from .config import APP_VERSION
from .device_identity import mac_address, neighbors
from .guard_routes import guard_for
from .zabbix import EngineError, device_labels

MAX_BYTES = 16 * 1024 * 1024
FORMAT = 'homeii-monitor/1'
FIELDS = ('name', 'location', 'icon', 'critical', 'paused', 'notes', 'pinned', 'labels')
CHOICES = {
    'theme': ('light', 'dark'), 'language': ('he', 'en'), 'layout': ('list', 'tiles'),
    'view': ('tiles', 'map', 'links'), 'first': ('categories', 'events'),
    'metric': ('latency', 'loss'), 'desk': ('auto','installer','operator','simple'),
    'sound': ('off','chime','alarm'),
}


def check(ok):
    if not ok:
        raise EngineError('invalid_backup')


def serialize(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(',', ':')).encode()


def preferences(value):
    check(isinstance(value, dict) and len(value) <= 10010)
    for key, item in value.items():
        if key.startswith('icon.'):
            check(len(key) <= 260 and isinstance(item, str) and re.fullmatch('[a-z0-9-]{0,32}', item))
        else:
            check(key in CHOICES and item in CHOICES[key])
    return value


def policy(value):
    check(isinstance(value, dict) and set(value) == {'enabled','retention'})
    check(isinstance(value['enabled'], bool) and type(value['retention']) is int and 1 <= value['retention'] <= 10)
    return value


def legacy_settings(package):
    settings = package.get('settings')
    check(isinstance(settings, dict) and str(package.get('version','')).startswith('7.'))
    appearance = {k:settings[k] for k in ('language','theme') if k in settings}
    if settings.get('alert_sound_enabled') in ('0','1'):
        appearance['sound'] = ('alarm' if settings.get('alert_sound_name')=='alarm' else 'chime') if settings['alert_sound_enabled']=='1' else 'off'
    view = settings.get('default_view')
    if view in ('table','list','cards','grid','tiles'):
        appearance['layout'] = 'list' if view in ('table','list') else 'tiles'
    result = {'appearance': preferences(appearance)} if appearance else {}
    if 'backup_enabled' in settings and 'backup_retention' in settings:
        check(str(settings['backup_enabled']) in ('1','0'))
        result['daily'] = policy({'enabled': str(settings['backup_enabled']) == '1',
                                  'retention': int(settings['backup_retention'])})
    check(result)
    return result


def device_row(d, by_id, profiles):
    return {
        'ip': d['ip'], 'group': (d['groups'] or ['HOMEii'])[0],
        'mac': mac_address(d.get('registered_mac')) or mac_address((d.get('equipment') or {}).get('macaddress_a')),
        'parent_ip': by_id.get(d.get('parent'), ''),
        **{k: d.get(k, False if k in ('critical','paused','pinned') else '') for k in FIELDS},
        **{k:(d.get('manual_identity') or {}).get(k,'') for k in ('manufacturer','model')},
        **({'profile':profiles[d['id']]} if d['id'] in profiles else {}),
    }


class Transfer:
    def __init__(self, core):
        self.guard = guard_for(core)
        self.desk = self.guard.desk
        self.engine = self.desk.engine
        self.core = core
        self.source = self.desk.source
        self.folder = self.engine.directory / 'portable' / self.source
        self.key = 'portable.daily.' + self.source

    def daily(self):
        return policy(json.loads(self.core.get_setting(self.key, '{"enabled":false,"retention":3}')))

    def snapshot(self):
        snapshot = self.engine.snapshot(force=True)
        if snapshot.get('stale') or self.source != self.desk.source:
            raise EngineError('engine_unavailable')
        return snapshot

    def profiles(self):
        with closing(self.core.db()) as db:
            return {row['host']:json.loads(row['settings']) for row in db.execute(
                'SELECT host,settings FROM guard_profiles WHERE source=?', (self.source,))}

    def export(self, scope, appearance=None, snapshot=None):
        check(scope in ('all','settings','devices'))
        data = {'format': FORMAT, 'version': APP_VERSION, 'created': int(time.time())}
        if scope != 'devices':
            data['settings'] = {'rules': self.desk.rules(), 'daily': self.daily(), 'categories':self.desk.categories()}
            if appearance is not None:
                data['settings']['appearance'] = preferences(appearance)
        if scope != 'settings':
            hosts = (snapshot or self.snapshot())['devices']
            by_id = {d['id']: d['ip'] for d in hosts if d['managed']}
            profiles = self.profiles()
            data['devices'] = [device_row(d, by_id, profiles) for d in hosts if d['managed']]
            data['excluded'] = len(hosts) - len(data['devices'])
        check(len(serialize(data)) < MAX_BYTES - 102400)
        return data

    def paths(self, kind):
        return sorted(self.folder.glob(kind + '-*.json'), reverse=True)

    def save(self, data, kind):
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / f'{kind}-{time.time_ns()}-{secrets.token_hex(4)}.json'
        temp = path.with_suffix('.tmp')
        try:
            with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
                stream.write(serialize(data))
                stream.flush()
                os.fsync(stream.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
        keep = self.daily()['retention'] if kind == 'daily' else 3
        for old in self.paths(kind)[keep:]:
            old.unlink(missing_ok=True)
        return path.name

    def status(self):
        files = []
        for kind in ('daily','before','manual'):
            for path in self.paths(kind):
                if not path.is_symlink():
                    files.append({'id':path.name, 'kind':kind, 'created':int(path.stat().st_mtime)})
        return {'daily':self.daily(), 'files':sorted(files, key=lambda x:x['created'], reverse=True)}

    def read(self, name):
        check(isinstance(name, str) and re.fullmatch(r'(daily|before|manual)-\d{16,22}-[0-9a-f]{8}\.json', name))
        path = self.folder / name
        check(not path.is_symlink() and path.is_file() and path.stat().st_size < MAX_BYTES)
        return json.loads(path.read_bytes())

    def validate(self, package):
        check(isinstance(package, dict))
        if 'format' not in package:
            return [], legacy_settings(package), True
        check(package['format'] == FORMAT and ('devices' in package or 'settings' in package))
        settings = package.get('settings', {})
        check(isinstance(settings, dict) and not set(settings) - {'appearance','rules','daily','categories'})
        if 'categories' in settings:
            self.desk.validate_categories(settings['categories'])
        if 'rules' in settings:
            self.desk.validate_rules(settings['rules'])
        if 'appearance' in settings:
            preferences(settings['appearance'])
        if 'daily' in settings:
            policy(settings['daily'])
        rows = package.get('devices', [])
        check(isinstance(rows, list) and len(rows) <= 10000)
        seen = {}
        for row in rows:
            # Earlier backups omit tags. Leave any existing tags intact on update.
            check(isinstance(row, dict) and (set(row) - {'profile'}) | {'labels'} ==
                  {*FIELDS, 'mac', 'ip', 'group', 'parent_ip', 'manufacturer', 'model'})
            ip = row['ip']
            check(isinstance(ip,str) and ip == str(ipaddress.ip_address(ip)) and ip not in seen)
            for key, limit in (('name',128), ('group',128), ('location',255)):
                check(isinstance(row[key], str) and len(row[key]) <= limit and '\x00' not in row[key])
            check(row['name'].strip() and row['group'].strip() and isinstance(row['critical'],bool))
            check(isinstance(row['parent_ip'],str) and (row['mac'] == '' or mac_address(row['mac']) == row['mac']))
            device_labels(row)
            if 'profile' in row:
                self.guard.validate_profile(row['profile'])
            seen[ip] = row['parent_ip']
        resolved = set()
        for start in seen:
            path = set()
            while start and start not in resolved:
                check(start in seen and start not in path)
                path.add(start)
                start = seen[start]
            resolved.update(path)
        return rows, settings, False

    def restore(self, data, apply):
        rows, settings, legacy = self.validate(data['package'])
        snapshot = self.snapshot()
        hosts = snapshot['devices']
        existing = {d['ip']:d for d in hosts}
        by_id = {d['id']:d['ip'] for d in hosts}
        profiles = self.profiles()
        observed = neighbors(self.core) if rows else {}
        addresses = Counter(d['ip'] for d in hosts)
        registered = defaultdict(set)
        reserved = {d['ip'] for d in self.engine.archived.values()}
        for host in [*hosts, *self.engine.archived.values()]:
            for value in (host.get('registered_mac'), (host.get('equipment') or {}).get('macaddress_a')):
                if mac_address(value):
                    registered[mac_address(value)].add(host['ip'])
        for ip, entry in observed.items():
            registered[entry['mac']].add(ip)
        incoming = Counter(r['mac'] for r in rows if r['mac'])
        update = data.get('update') is True
        actions, ready, links = [], [], {}
        for row in rows:
            ip, mac = row['ip'], row['mac']
            host = existing.get(ip)
            current = device_row(host, by_id, profiles) if host else None
            live = observed.get(ip, {}).get('mac','')
            known = current['mac'] if current else ''
            if (ip in reserved or addresses[ip] > 1 or (mac and (incoming[mac] > 1 or registered[mac] - {ip}))
                    or len({v for v in (mac, live, known) if v}) > 1):
                mode = 'conflict'
            elif host and (not host['managed'] or len(host['groups']) > 1):
                mode = 'external'
            elif not host:
                mode = 'add'
            elif not update:
                mode = 'skip'
            elif any(row[k] != current.get(k) for k in row if k != 'mac'):
                mode = 'update'
            else:
                mode = 'same'
            if mode in ('add','update'):
                ready.append((row, host, current))
            if mode not in ('external','conflict') and host:
                links[ip] = host['id']
            actions.append({'ip':ip, 'name':row['name'], 'group':row['group'], 'mode':mode})
        # Bind confirmation to this engine, file and live editable fields, not fluctuating probe results.
        before = self.export('all', data.get('appearance'), snapshot)
        before['devices'].sort(key=lambda r:r['ip'])
        digest = hashlib.sha256(serialize([self.source, data['package'], update, actions,
                                          before['devices'], before['settings'], sorted(by_id.items())])).hexdigest()
        if not apply:
            return {'token':digest, 'rows':actions, 'settings':settings, 'legacy':legacy,
                    'counts':dict(Counter(a['mode'] for a in actions))}
        if data.get('token') != digest:
            raise EngineError('backup_changed')
        check(ready or settings)
        point = self.save(before, 'before')
        failures, applied = [], []
        for row, host, current in ready:
            ip = row['ip']
            fields = {k:row[k] for k in (*FIELDS, 'manufacturer','model') if k in row}
            try:
                if host:
                    changes = {k:v for k,v in fields.items() if v != current.get(k)}
                    if current['group'] != row['group']:
                        changes['category'] = row['group']
                    if changes:
                        self.engine.update_host(host['id'], changes)
                else:
                    identity = {'mac':observed[ip]['mac']} if ip in observed else {}
                    host = self.engine.add_host(dict(fields, ip=ip, group=row['group']), identity)
                links[ip] = host['id']
                applied.append((row, host, current))
            except EngineError as exc:
                failures.append({'ip':ip,'reason':str(exc)})
        # Restore dependencies by address, never by a host ID copied from a different database.
        for row, host, current in applied:
            try:
                parent = row['parent_ip']
                if parent != (current or {}).get('parent_ip',''):
                    if parent and parent not in links:
                        raise EngineError('invalid_parent')
                    self.engine.update_host(host['id'], {'parent':links.get(parent,'')})
                if 'profile' in row:
                    self.guard.profile(host['id'], row['profile'], {'devices':[host]})
            except EngineError as exc:
                failures.append({'ip':row['ip'], 'reason':str(exc)})
        if 'categories' in settings:
            self.desk.categories(settings['categories'])
        if 'rules' in settings:
            self.desk.rules(settings['rules'])
        if 'daily' in settings:
            self.core.set_setting(self.key, json.dumps(settings['daily']))
        return {'saved':len(ready)-len(failures), 'failed':failures, 'backup':point,
                'appearance':settings.get('appearance')}


def dispatch(core, action, data):
    check(isinstance(data, dict))
    transfer = Transfer(core)
    try:
        with transfer.engine.lock:
            if transfer.desk.source != transfer.source:
                raise EngineError('backup_changed')
            if action == 'status':
                return transfer.status()
            if action == 'schedule':
                core.set_setting(transfer.key, json.dumps(policy(data['daily'])))
                return transfer.status()
            if action == 'export':
                return transfer.export(data['scope'], data.get('appearance'))
            if action == 'save':
                transfer.save(transfer.export('all', data.get('appearance')), 'manual')
                return transfer.status()
            if action == 'read':
                return transfer.read(data['id'])
            if action in ('preview','restore'):
                return transfer.restore(data, action == 'restore')
            raise EngineError('invalid_request')
    except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
        raise EngineError('invalid_backup') from None
    except OSError:
        raise EngineError('backup_storage') from None


def daily_worker(core, stop):
    while not stop.is_set() and core.zabbix_enabled():
        try:
            transfer = Transfer(core)
            with transfer.engine.lock:
                if transfer.engine.public_config()['configured'] and transfer.daily()['enabled']:
                    files = transfer.paths('daily')
                    if not files or time.time() - files[0].stat().st_mtime >= 86400:
                        transfer.save(transfer.export('all'), 'daily')
        except Exception as exc:
            logging.warning('HOMEii portable backup will retry (%s)', type(exc).__name__)
        stop.wait(900)

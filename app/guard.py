"""Service health and defensive findings. Only timestamped, bounded observations are accepted."""

from collections import defaultdict
from contextlib import closing
import json
import logging
import math
import shutil
import statistics
import time

from .device_identity import equipment_links, mac_address, neighbors, resolve
from .incident_desk import reachability_failures
from .video_inventory import enrich_video, load
from .guard_catalog import FIELDS, PROFILES, LEARN, POLICY, SOURCES, classify
from .guard_sites import Sources, init_sites, invalid, short
from .network_monitor import KEYS as NETWORK_KEYS, TTL as NETWORK_TTL, local_address
from . import alta_poe, alta_rf, network_replay
from .zabbix import EngineError


def linked_outage(row, failures):
    if row['origin'] == 'zabbix' and row['code'] in ('missing.latency', 'missing.loss'):
        parent = failures.get(row['host'])
        if parent:
            return parent.get('related_to') or parent['id']


def move_status(row, now, stale):
    state = row['move_state']
    if stale or not row['checked'] or not 0 <= now - row['checked'] <= 180:
        state = 'unseen'
    return dict(move_state=state, last_seen=row['last_seen'], observations=row['observations'] or 0)


def video_status(kind, checks, unavailable):
    """Independent service evidence. A good ping never stands in for a recording."""
    if kind == 'camera':
        groups = {'stream': ('video_ok', 'frozen', 'fps', 'video_quality'), 'recording': ('recording_age',)}
    else:
        groups = {'channels': ('channels_down',), 'recording': ('recording_age',), 'storage': ('disk_ok', 'free_disk')}
    result = {}
    for name, keys in groups.items():
        readings = [checks.get(key, {}) for key in keys]
        if unavailable:
            state = 'unknown'
        elif any(r.get('passed') is False for r in readings):
            state = 'failed'
        elif readings[0].get('passed') is True:
            state = 'ok'
        elif readings[0].get('stamp') and readings[0].get('value') is None:
            state = 'stale'
        else:
            state = 'unknown'
        result[name] = state
    return result


class Guard(Sources):
    def __init__(self, desk):
        self.desk, self.core, self.engine = desk, desk.core, desk.engine
        with closing(self.core.db()) as db:
            init_sites(db)
            network_replay.init(db)
            db.executescript("""
                CREATE TABLE IF NOT EXISTS guard_profiles(
                  source TEXT, host TEXT, settings TEXT, PRIMARY KEY(source,host));
                CREATE TABLE IF NOT EXISTS guard_ports(
                  source TEXT,host TEXT,stamp INTEGER,ports TEXT,PRIMARY KEY(source,host));
                CREATE TABLE IF NOT EXISTS guard_latest(
                  source TEXT, host TEXT, metric TEXT, origin TEXT, stamp INTEGER, reading REAL, hits INTEGER,
                  PRIMARY KEY(source,host,metric));
                CREATE TABLE IF NOT EXISTS guard_history(
                  source TEXT, host TEXT, metric TEXT, hour INTEGER, sum REAL, n INTEGER,
                  PRIMARY KEY(source,host,metric,hour));
                CREATE INDEX IF NOT EXISTS guard_expiry ON guard_history(hour);
                CREATE TABLE IF NOT EXISTS guard_cases(
                  id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, host TEXT, name TEXT, code TEXT,
                  origin TEXT, opened INTEGER, updated INTEGER, value REAL, threshold REAL, baseline REAL,
                  severity INTEGER, owner TEXT DEFAULT '', closed INTEGER, escalated INTEGER DEFAULT 0);
                CREATE UNIQUE INDEX IF NOT EXISTS guard_active ON guard_cases(source,host,code,origin) WHERE closed IS NULL;
                CREATE INDEX IF NOT EXISTS guard_archive ON guard_cases(source,closed);
                CREATE TABLE IF NOT EXISTS guard_versions(
                  source TEXT,host TEXT,mac TEXT,version TEXT,PRIMARY KEY(source,host,mac));
                CREATE TABLE IF NOT EXISTS guard_bindings(
                  source TEXT, host TEXT, ip TEXT, mac TEXT, destination TEXT, PRIMARY KEY(source,host));
                CREATE TABLE IF NOT EXISTS guard_moves(
                  case_id INTEGER PRIMARY KEY, old_ip TEXT, new_ip TEXT, mac TEXT);
                CREATE TABLE IF NOT EXISTS guard_move_checks(
                  move_id INTEGER PRIMARY KEY, move_state TEXT, checked INTEGER,
                  first_seen INTEGER, last_seen INTEGER, observations INTEGER);
                CREATE TABLE IF NOT EXISTS guard_seen(
                  source TEXT, ip TEXT, stamp INTEGER, PRIMARY KEY(source,ip));
                CREATE TABLE IF NOT EXISTS guard_rf_advice(
                  source TEXT, host TEXT, band TEXT, choice TEXT, stamp INTEGER, PRIMARY KEY(source,host,band));
                CREATE TABLE IF NOT EXISTS guard_rf_5ghz(
                  source TEXT, host TEXT, observed INTEGER, stamp INTEGER, details TEXT, PRIMARY KEY(source,host));
            """)

    @property
    def source(self):
        return self.desk.source

    def profile(self, host, data, snapshot):
        if snapshot.get('stale') or not any(d['id'] == host for d in snapshot['devices']):
            raise EngineError('host_not_found')
        settings = self.validate_profile(data)
        with closing(self.core.db()) as db, db:
            previous = self._profiles(db, self.source).get(host, {})
            db.execute(
                'INSERT OR REPLACE INTO guard_profiles VALUES(?,?,?)',
                (self.source, host, json.dumps(settings)),
            )
        if previous.get('required_ports') and not settings.get('required_ports'):
            self.stop_network(host, 'ports_down')
        return settings

    @staticmethod
    def validate_profile(data):
        if not isinstance(data, dict):
            invalid()
        kind = short(data.get('kind'))
        limits = data.get('limits', {})
        if kind not in PROFILES or not isinstance(limits, dict):
            invalid()
        for key, value in limits.items():
            if key not in FIELDS or FIELDS[key]['rule'] == 'event' or FIELDS[key]['unit'] == 'bool':
                invalid()
            validate(key, value)
        settings = {'kind': kind, 'limits': limits, 'firmware': short(data.get('firmware', ''))}
        ports = data.get('required_ports', [])
        if not isinstance(ports, list) or len(ports) > 256 or any(
                not isinstance(p, str) or not p.strip() or len(p) > 128 for p in ports):
            invalid()
        if kind == 'switch' and ports:
            settings['required_ports'] = list(dict.fromkeys(p.strip() for p in ports))
        return settings

    def follow_ip(self, enabled=None):
        """The local opt-in applies only to cases created after activation."""
        key = 'follow_ip.' + self.source
        with self.engine.lock:
            after = self.core.get_setting(key, '')
            if enabled is not None and enabled != bool(after):
                with closing(self.core.db()) as db:
                    after = str(db.execute('SELECT COALESCE(MAX(id),0) FROM guard_cases').fetchone()[0]) if enabled else ''
                self.core.set_setting(key, after)
            return int(after) if after else None

    def pending_moves(self):
        with closing(self.core.db()) as db:
            rows = db.execute(
                """SELECT name FROM guard_cases WHERE source=? AND code='ip_changed'
                AND closed IS NULL ORDER BY opened DESC""",
                (self.source,),
            ).fetchall()
            recent = [dict(r) for r in db.execute(
                """SELECT g.id,g.host,g.name,m.old_ip,m.new_ip,g.closed AS stamp,COUNT(*) OVER () AS total FROM guard_cases g
                JOIN guard_moves m ON m.case_id=g.id
                JOIN engine_log l ON l.source=g.source AND l.id='guard-'||g.id
                WHERE g.source=? AND g.closed>=? AND l.action='recovered' AND l.actor='HNM'
                ORDER BY g.closed DESC LIMIT 4""", (self.source, int(time.time()) - 86400))]
        for event in recent:
            event['name'] = event['name'].removesuffix(' · ' + event['old_ip'] + ' → ' + event['new_ip'])
        return {'count': len(rows), 'name': rows[0]['name'] if rows else '', 'recent':recent}

    def count(self):
        with closing(self.core.db()) as db:
            return db.execute(
                'SELECT COUNT(*) FROM guard_cases WHERE source=? AND closed IS NULL', (self.source,)
            ).fetchone()[0]

    def linked_alerts(self, db, source, snapshot, feed):
        """The delivery poll may run before the collector has recorded a new outage."""
        if 'service_events' in snapshot:
            return {e['id'] for e in snapshot['service_events'] if e.get('symptom')}
        failures = reachability_failures(snapshot)
        ids = [r['id'][6:] for r in feed if r['id'].startswith('guard-')]
        if not failures or not ids:
            return set()
        params = ','.join('?' for _ in ids)
        return {'guard-'+str(row['id']) for row in db.execute(
            f"""SELECT id,host,origin,code FROM guard_cases WHERE source=? AND closed IS NULL
                AND id IN ({params})""", (source,*ids)) if linked_outage(row, failures)}

    def triage(self, snapshot, now=None):
        """Operator-only. Attach service cases without changing Zabbix IDs, recovery or notifications."""
        now = now or int(time.time())
        source = self.source
        with closing(self.core.db()) as db:
            cases = db.execute(
                """SELECT c.id,c.host,c.name,c.code,c.origin,c.opened,c.updated,c.severity,c.owner,c.escalated,
                   c.value,c.threshold,c.baseline,m.old_ip,m.new_ip,v.move_state,v.checked,v.last_seen,v.observations,
                   COUNT(*) OVER () AS total FROM guard_cases c LEFT JOIN guard_moves m ON c.id=m.case_id
                   LEFT JOIN guard_move_checks v ON c.id=v.move_id
                   WHERE c.source=? AND c.closed IS NULL
                   ORDER BY severity DESC, escalated DESC, opened, id LIMIT 500""",
                (source,),
            ).fetchall()
            ports = {}
            if not snapshot.get('stale') and (cases or snapshot.get('events')):
                for row in db.execute(
                    'SELECT host,stamp,ports FROM guard_ports WHERE source=? AND stamp BETWEEN ? AND ?',
                    (source, now - 600, now),
                ):
                    for p in json.loads(row['ports']):
                        ports[row['host'], p['port'].strip()] = {
                            'up': bool(p['up']),
                            'watts': p['watts'],
                            'errors': p['errors'],
                            'stamp': row['stamp'],
                        }
        snapshot['guard_count'] = cases[0]['total'] if cases else 0
        snapshot['services_truncated'] = snapshot['guard_count'] > len(cases)
        snapshot['grouped_count'] = 0
        failures = reachability_failures(snapshot)
        alerts = snapshot['service_events'] = []
        if not cases and not ports and not snapshot.get('events'):
            return
        hosts = {d['id']: d for d in snapshot['devices']}
        links = equipment_links(snapshot['devices']) if not snapshot.get('stale') else {}
        moves = {}
        storage = {c['host'] for c in cases if c['code'] in ('disk_ok', 'free_disk')
                   and 0 <= now - c['updated'] <= FIELDS[c['code']]['ttl']}
        for row in cases:
            host = hosts.get(row['host'])
            field = FIELDS.get(row['code'].split('.')[-1])
            event = {
                'id': 'guard-' + str(row['id']),
                'case_id': row['id'],
                'service': row['code'],
                'label': field['label'] if field else [row['code'], row['code']],
                'name': row['name'],
                'origin': row['origin'],
                'since': row['opened'],
                'severity': row['severity'],
                'owner': row['owner'],
                'acknowledged': bool(row['owner']),
                'escalated': row['escalated'],
                'hostids': [row['host']] if host else [],
                'hosts': {row['host']: host['name']} if host else {},
            }
            if row['code'] == 'ip_changed':
                event.update(old_ip=row['old_ip'], new_ip=row['new_ip'],
                             **move_status(row, now, snapshot.get('stale')))
                if event['move_state'] in ('seen', 'verified', 'learned') and row['new_ip']:
                    moves[row['host']] = row['new_ip']
            parent = linked_outage(row, failures)
            if parent:
                event.update(related_to=parent, symptom=True)
                snapshot['grouped_count'] += 1
            if field and field['rule'] != 'event' and not row['code'].startswith('missing.'):
                ttl = NETWORK_TTL if row['origin'] == 'network' else field['ttl']
                event['reading_stale'] = not 0 <= now - row['updated'] <= ttl
                if not snapshot.get('stale') and not event['reading_stale']:
                    event['reading'] = {'value':row['value'], 'limit':row['threshold'],
                                        'unit':field['unit'], 'stamp':row['updated']}
                    event['advice'] = field['help']
            if host and not snapshot.get('stale'):
                event['network_status'] = host['status']
                recorder = links.get(host['id'], {}).get('recorder')
                if recorder and row['code'] in PROFILES['camera']:
                    event['recorder'] = recorder
                    if row['code'] == 'recording_age' and recorder['status'] == 'online' and recorder['id'] in storage:
                        event['recorder_storage'] = True
            alerts.append(event)
        for event in [*snapshot.get('events', []), *alerts]:
            if len(event.get('hostids', [])) != 1 or event.get('suppressed'):
                continue
            d = hosts.get(event['hostids'][0])
            if not d or d['status'] in ('maintenance', 'paused'):  # No diagnosis during maintenance.
                continue
            if event.get('diagnosis') and d['status'] == 'offline':
                if d.get('identity_changed'):
                    event['identity_conflict'] = True
                if d['id'] in moves:
                    event['possible_address'] = moves[d['id']]
            switch = links.get(d['id'], {}).get('switch')
            parent = hosts.get(d.get('parent'))
            if parent and parent['status']=='offline' and d['status']=='offline':
                event['upstream_failure']={'id':parent['id'], 'name':parent['name']}
            if not switch or switch['status'] != 'online' or d.get('parent') != switch['id']:
                continue
            port = ports.get((switch['id'], switch['port']))
            if not port:
                reading = self.engine.network.report(hosts[switch['id']], now)
                for item in reading.get('ports', []):
                    if item['port'] == switch['port']:
                        port = {'up': bool(item['up']), 'watts': item['watts'], 'errors': item['errors'],
                                'stamp': reading['port_stamp']}
                        break
            if port:
                event['uplink'] = {**switch, **port}

    def topology(self, snapshot, details):
        devices = snapshot['devices']
        references = equipment_links(devices) if details else {}
        hosts = {d['id']:d for d in devices}
        parents = {d['id']:d.get('parent','') for d in devices}
        nodes = []
        for d in devices:
            host = d['id']
            node = {k:d.get(k) for k in ('id','name','ip','parent','status','groups','managed','critical')}
            switch = references.get(host,{}).get('switch')
            if switch:
                node['port'] = switch['port']
                if not parents[host]:
                    parents[host] = switch['id']
                    node['suggested'] = switch['id']
            if details and references.get(host,{}).get('recorder'):
                node['recorder'] = references[host]['recorder']
            nodes.append(node)
        # Discard ambiguous inferred edges, never change the configured dependencies.
        done = set()
        for host in hosts:
            chain = {}
            while host in hosts and host not in done and host not in chain:
                chain[host] = len(chain)
                host = parents[host]
            if host in chain:
                for key in list(chain)[chain[host]:]:
                    parents[key] = ''
            done.update(chain)
        for node in nodes:
            parent = parents[node['id']]
            if not parent:
                node.pop('suggested',None)
            actual = hosts.get(node['parent'])
            node['blocked'] = bool(actual and actual['status']=='offline' and node['status']=='offline')
        return {'nodes':nodes}

    def review(self, key, actor, data):
        action = data.get('action')
        note = short(data.get('note', ''), 500)
        if action not in ('accept', 'close', 'note') or (action != 'accept' and not note):
            invalid()
        now, source, rules = int(time.time()), self.source, self.desk.rules()
        with closing(self.core.db()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT * FROM guard_cases WHERE source=? AND id=? AND closed IS NULL', (source, key)
            ).fetchone()
            if not row:
                raise EngineError('event_not_found')
            if action == 'accept':
                db.execute('UPDATE guard_cases SET owner=? WHERE id=?', (actor, key))
                self.desk.record(db, source, 'guard-' + str(key), now, 'accepted', actor)
            if note:
                self.desk.record(db, source, 'guard-' + str(key), now, 'note', actor, note)
            if action == 'close':
                if row['code'] not in FIELDS or FIELDS[row['code']]['rule'] != 'event':
                    raise EngineError('measurement_required')
                self._close(db, row, now, rules)
        return {'ok': True}

    def _close(self, db, row, stamp, rules, *, automatic=False):
        if db.execute(
            'UPDATE guard_cases SET closed=? WHERE id=? AND closed IS NULL', (stamp, row['id'])
        ).rowcount:
            self.desk.record(
                db,
                row['source'],
                'guard-' + str(row['id']),
                stamp,
                'recovered',
                actor='HNM' if automatic else '',
                detail=('Monitoring updated automatically · ' + row['name'] if automatic
                        else message(row['code'], row['name'])),
                notify=rules['enabled'] and rules['recovery'] and row['severity'] >= rules['severity'],
            )
            # Keep the recovery in the journal, with one outward notification for the outage.
            if row['origin'] == 'zabbix' and row['code'] in ('missing.latency', 'missing.loss'):
                db.execute("""UPDATE engine_grouped SET through_seq=last_insert_rowid()
                              WHERE source=? AND id=? AND stamp BETWEEN ? AND ?""",
                           (row['source'], 'guard-' + str(row['id']), stamp-180, stamp))

    def _flag(
        self,
        db,
        source,
        rules,
        host,
        name,
        code,
        origin,
        stamp,
        failed,
        value=None,
        limit=None,
        baseline=None,
    ):
        existing = db.execute(
            """SELECT * FROM guard_cases WHERE source=? AND host=? AND code=?
                            AND origin=? AND closed IS NULL""",
            (source, host, code, origin),
        ).fetchone()
        if existing and existing['updated'] > stamp:
            return
        if not failed:
            if existing:
                self._close(db, existing, stamp, rules)
            return
        if existing:
            db.execute(
                'UPDATE guard_cases SET updated=?,value=?,threshold=?,baseline=? WHERE id=?',
                (stamp, value, limit, baseline, existing['id']),
            )
            return
        severity = FIELDS[code]['severity'] if code in FIELDS else 3
        key = db.execute(
            """INSERT INTO guard_cases(source,host,name,code,origin,opened,updated,value,threshold,baseline,severity)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (source, host, name, code, origin, stamp, stamp, value, limit, baseline, severity),
        ).lastrowid
        self.desk.record(
            db,
            source,
            'guard-' + str(key),
            stamp,
            'open',
            detail=message(code, name),
            notify=rules['enabled'] and severity >= rules['severity'],
        )

    def ingest(self, origin, rows, snapshot, now=None, key=None):
        if snapshot.get('stale'):
            raise EngineError('engine_unavailable')
        now, source, rules = now or int(time.time()), self.source, self.desk.rules()
        allowed = FIELDS if origin in ('zabbix', 'network') and not key else SOURCES.get(origin, [])
        if not allowed or not isinstance(rows, list) or not 1 <= len(rows) <= 500:
            invalid()
        by_ip = {}
        by_id = {d['id']: d for d in snapshot['devices']}
        for d in snapshot['devices']:
            by_ip[d['ip']] = d if d['ip'] not in by_ip else None
        checked = []
        port_sets = []
        for row in rows:
            if not isinstance(row, dict) or set(row) - {'ip', 'id', 'stamp', 'values', 'ports'}:
                invalid()
            stamp, values = row.get('stamp'), row.get('values', {})
            if (
                type(stamp) is not int
                or not -30 <= now - stamp <= 300
                or not isinstance(values, dict)
                or not (values or row.get('ports'))
            ):
                invalid()
            device = by_id.get(short(row['id'])) if 'id' in row else by_ip.get(short(row.get('ip')))
            if not device or ('ip' in row and device['ip'] != row['ip']):
                invalid()
            if 'ports' in row:
                ports = row['ports']
                if origin != 'switch' or not isinstance(ports, list) or not 1 <= len(ports) <= 256:
                    invalid()
                seen = set()
                canonical = []
                counters = {'in_bps','out_bps','speed_bps'}
                required = {'port','required','up','watts','errors'}
                for p in ports:
                    if not isinstance(p, dict) or (set(p)!=required and set(p)!=required | counters):
                        invalid()
                    name = short(p['port'], 32)
                    if not name or name in seen or type(p['required']) is not bool:
                        invalid()
                    seen.add(name)
                    p = {**p, 'port':name}
                    if counters.issubset(p):
                        for key_name in counters:
                            validate('in', p[key_name])
                        if not p['speed_bps'] or max(p['in_bps'],p['out_bps']) > p['speed_bps']:
                            invalid()
                        p['load'] = round(100*max(p['in_bps'],p['out_bps'])/p['speed_bps'], 2)
                    canonical.append(p)
                    for field, attr in [('video_ok', 'up'), ('poe_w', 'watts'), ('port_errors', 'errors')]:
                        validate(field, p[attr])
                ports = canonical
                port_sets.append((source, device['id'], stamp, json.dumps(ports)))
                if all('load' in p for p in ports):
                    values = {'load':max(p['load'] for p in ports), **values}
                values = {
                    **values,
                    'ports_down': sum(1 for p in ports if p['required'] and not p['up']),
                    'poe_w': sum(p['watts'] for p in ports),
                    'port_errors': sum(p['errors'] for p in ports),
                }
            for metric, value in values.items():
                if metric not in allowed:
                    invalid()
                validate(metric, value)
                checked.append((stamp, device, metric, value))
        if len(checked) > 4000:
            invalid()
        accepted = 0
        with closing(self.core.db()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if (
                key
                and not db.execute(
                    'UPDATE guard_keys SET updated=? WHERE id=? AND kind=? AND source=? AND revoked=0',
                    (now, key, origin, source),
                ).rowcount
            ):
                raise PermissionError('permission_denied')
            profiles = self._profiles(db, source)
            db.executemany(
                """INSERT INTO guard_ports VALUES(?,?,?,?) ON CONFLICT(source,host)
                DO UPDATE SET ports=excluded.ports,stamp=excluded.stamp WHERE excluded.stamp>guard_ports.stamp""",
                port_sets,
            )
            for stamp, device, metric, value in sorted(checked, key=lambda r: r[0]):
                if device['status'] in ('maintenance', 'paused'):
                    continue
                host = device['id']
                old = db.execute(
                    'SELECT * FROM guard_latest WHERE source=? AND host=? AND metric=?',
                    (source, host, metric),
                ).fetchone()
                if old and stamp <= old['stamp']:
                    continue
                field = FIELDS[metric]
                if (
                    old
                    and old['origin'] != origin
                    and old['origin'] != 'network'
                    and now - old['stamp'] < field['ttl']
                    and field['rule'] != 'event'
                ):
                    if origin in ('zabbix', 'network'):
                        continue
                    raise EngineError('source_conflict')
                if old and old['origin'] != origin and field['rule'] != 'event':
                    db.execute(
                        """UPDATE guard_cases SET origin=? WHERE source=? AND host=? AND origin=?
                        AND closed IS NULL AND code IN (?,?,?)""",
                        (
                            origin,
                            source,
                            host,
                            old['origin'],
                            metric,
                            'missing.' + metric,
                            'anomaly.' + metric,
                        ),
                    )
                limit = profiles.get(host, {}).get('limits', {}).get(metric, field['limit'])

                def flag(code, fail, threshold=None, base=None):
                    self._flag(
                        db,
                        source,
                        rules,
                        host,
                        device['name'],
                        code,
                        origin,
                        max(now, stamp) if code.startswith('missing.') else stamp,
                        fail,
                        value,
                        threshold,
                        base,
                    )

                if field['rule'] == 'event':
                    if value >= limit:
                        flag(metric, True, limit)
                else:
                    flag('missing.' + metric, False)
                    if limit is not None:
                        failed = value < limit if field['rule'] == 'min' else value > limit
                        # A single late or lost ICMP sample is not a sustained incident.
                        # Never delay video, storage, device-down or critical equipment events.
                        debounce = (origin == 'zabbix' and metric in ('latency', 'loss')
                                    and not device.get('critical'))
                        confirmed = (old and old['origin'] == origin and old['reading'] > limit
                                     and 0 < stamp - old['stamp'] <= 180)
                        if not failed or not debounce or confirmed:
                            flag(metric, failed, limit)
                hits = 0
                if metric in LEARN:
                    today = stamp // 86400 * 24
                    days = [
                        r[0]
                        for r in db.execute(
                            """SELECT SUM(sum)/SUM(n) FROM guard_history
                        WHERE source=? AND host=? AND metric=? AND hour>=? AND hour<? GROUP BY hour/24""",
                            (source, host, metric, today - 720, today),
                        )
                    ]
                    if len(days) >= 14:
                        base = statistics.median(days)
                        mad = statistics.median(abs(x - base) for x in days)
                        threshold = deviation_limit(metric,base,mad)
                        if value > threshold:
                            hits = 1 + (
                                old['hits']
                                if old and old['origin'] == origin and stamp - old['stamp'] <= 600
                                else 0
                            )
                        # One alert when a fixed limit and an anomaly flag the same reading.
                        over_limit = limit is not None and field['rule']=='max' and value > limit
                        if not hits or (hits >= 2 and not over_limit):
                            flag('anomaly.' + metric, hits >= 2, threshold, base)
                db.execute(
                    'INSERT OR REPLACE INTO guard_latest VALUES(?,?,?,?,?,?,?)',
                    (source, host, metric, origin, stamp, value, hits),
                )
                if field['rule'] != 'event':
                    db.execute(
                        """INSERT INTO guard_history VALUES(?,?,?,?,?,1)
                        ON CONFLICT(source,host,metric,hour) DO UPDATE SET sum=sum+excluded.sum,n=n+1""",
                        (source, host, metric, stamp // 3600, value),
                    )
                accepted += 1
        return {'accepted': accepted}

    @staticmethod
    def _profiles(db, source):
        return {
            r['host']: json.loads(r['settings'])
            for r in db.execute('SELECT host,settings FROM guard_profiles WHERE source=?', (source,))
        }

    def history(self, host, metric):
        if metric not in FIELDS:
            invalid()
        with closing(self.core.db()) as db:
            rows = db.execute(
                """SELECT hour*3600, sum/n FROM guard_history WHERE source=? AND host=? AND metric=?
                  AND hour>=? ORDER BY hour""",
                (self.source, host, metric, int(time.time()) // 3600 - 720),
            )
            return {'points': [list(r) for r in rows]}

    def learned_addresses(self):
        with closing(self.core.db()) as db:
            return {(row['host'], row['ip']): row['mac'] for row in db.execute(
                'SELECT host,ip,mac FROM guard_bindings WHERE source=?', (self.source,)
            )}

    def _addresses(self, db, source, known, rows, now, rules):
        # Passive, unique local observations only. Never infer a move from a name or vendor.
        by_mac = {r['mac']: ip for ip, r in rows.items()}
        occupied = {d['ip'] for d in [*known.values(), *self.engine.archived.values()]}
        bindings, learned = {}, {}
        for host, d in known.items():
            if not d.get('managed') or d['status'] in ('paused', 'maintenance'):
                continue
            old = db.execute(
                'SELECT * FROM guard_bindings WHERE source=? AND host=? AND ip=?', (source, host, d['ip'])
            ).fetchone()
            mac = mac_address(d.get('registered_mac')) or mac_address(
                (d.get('equipment') or {}).get('macaddress_a')
            )
            if not mac:
                mac = (
                    old['mac']
                    if old
                    else (rows.get(d['ip'], {}).get('mac') if d['status'] == 'online' else '')
                )
            if mac:
                learned[(host, d['ip'])] = mac
                bindings.setdefault(mac, []).append((d, old))
        moved = set()
        for mac, entries in bindings.items():
            if len(entries) != 1:
                continue
            d, old = entries[0]
            host, ip = d['id'], d['ip']
            previous = old['destination'] if old and old['mac'] == mac else ''
            target = by_mac.get(mac)
            if target and target != ip and target in occupied:
                continue
            dest = ('' if target == ip else target) if target else previous
            if target and dest:
                moved.add(dest)
            if not old or old['mac'] != mac or dest != previous:
                db.execute(
                    'INSERT OR REPLACE INTO guard_bindings VALUES(?,?,?,?,?)', (source, host, ip, mac, dest)
                )
                self._flag(db, source, rules, host, d['name'], 'ip_changed', 'ARP', now, False)
                if dest:
                    label = d['name'] + ' · ' + ip + ' → ' + dest
                    self._flag(db, source, rules, host, label, 'ip_changed', 'ARP', now, True)
                    db.execute(
                        """INSERT INTO guard_moves SELECT id,?,?,? FROM guard_cases
                        WHERE source=? AND host=? AND code='ip_changed' AND closed IS NULL""",
                        (ip, dest, mac, source, host),
                    )
        self._check_moves(db, source, known, rows, occupied, now)
        return moved, learned

    @staticmethod
    def _registered(device):
        return {mac_address(device.get('registered_mac')),
                mac_address((device.get('equipment') or {}).get('macaddress_a'))} - {''}

    def _owners(self, db, source, known):
        owners = defaultdict(set)
        for host, device in known.items():
            for mac in self._registered(device):
                owners[mac].add(host)
        for host, ip, mac in db.execute('SELECT host,ip,mac FROM guard_bindings WHERE source=?', (source,)):
            if host in known and known[host]['ip'] == ip and not self._registered(known[host]):
                owners[mac].add(host)
        return owners

    def _check_moves(self, db, source, known, rows, occupied, now):
        """A long-open suggestion is not proof of a stable address. Count separate local checks."""
        pending = db.execute("""SELECT g.id,g.host,m.*,v.* FROM guard_cases g
            JOIN guard_moves m ON g.id=m.case_id LEFT JOIN guard_move_checks v ON v.move_id=g.id
            WHERE g.source=? AND g.closed IS NULL""", (source,)).fetchall()
        if not pending:
            return
        owners = self._owners(db, source, known)
        for e in pending:
            host, ip, mac = e['host'], e['new_ip'], e['mac']
            device = known.get(host, {})
            observed = rows.get(ip, {}).get('mac')
            registered = self._registered(device)
            first, last, checks = 0, e['last_seen'] or 0, 0
            if (ip in occupied or device.get('ip') != e['old_ip'] or owners[mac] != {host}
                    or registered - {mac} or (observed and observed != mac)):
                state = 'conflict'
            elif not observed or device['status'] in ('paused', 'maintenance') or not device.get('managed'):
                state = 'unseen'
            else:
                continuing = (e['move_state'] in (('seen','verified') if registered else ('learned',))
                              and 0 <= now-last <= 180)
                first = e['first_seen'] if continuing else now
                checks = e['observations'] + int(now > last) if continuing else 1
                last = now
                state = ('learned' if not registered else
                         'verified' if checks >= 2 and last-first >= 45 else 'seen')
            db.execute('INSERT OR REPLACE INTO guard_move_checks VALUES(?,?,?,?,?,?)',
                       (e['id'], state, now, first, last, checks))

    @staticmethod
    def _can_follow(d, mac):
        # A learned neighbor alone is sufficient for a suggestion, never for automatic writes.
        return (Guard._registered(d) == {mac} and d.get('managed') and local_address(d['ip']) and ':' not in d['ip']
                and d.get('status') not in ('paused', 'maintenance')
                and not any(d.get(k) for k in ('local_host', 'video_conflict', 'maintenance', 'paused')))

    def _follow_moves(self, known, rows, now):
        after = self.follow_ip()
        if after is None:
            return False
        with closing(self.core.db()) as db:
            pending = db.execute(
                """SELECT id,host,new_ip,mac FROM guard_cases JOIN guard_moves ON case_id=id
                JOIN guard_move_checks ON move_id=id
                WHERE source=? AND id>? AND closed IS NULL AND owner='' AND move_state='verified' AND checked=?
                ORDER BY id""", (self.source, after, now)).fetchall()
        changed = False
        for event in pending:
            ip = event['new_ip']
            if (not local_address(ip) or ':' in ip or rows.get(ip, {}).get('mac') != event['mac']
                    or not self._can_follow(known.get(event['host'], {}), event['mac'])):
                continue
            # Confirm reachability before re-reading the unique neighbor and live inventory.
            if not self.core.ping(ip):
                continue
            try:
                self.move(event['id'], 'HNM', automatic=True, checked=now)
                changed = True
            except (EngineError, OSError) as exc:
                logging.warning('Monitoring address pending review (%s)', type(exc).__name__)
        return changed

    def move(self, case, actor, *, automatic=False, checked=None):
        with self.engine.lock:
            snap = self.engine.snapshot(force=True)
            with closing(self.core.db()) as db:
                event = db.execute(
                    """SELECT guard_cases.*,old_ip,new_ip,mac,move_state,checked FROM guard_cases
                    JOIN guard_moves ON id=case_id LEFT JOIN guard_move_checks ON id=move_id
                    WHERE source=? AND id=? AND closed IS NULL""",
                    (self.source, case),
                ).fetchone()
                owners = self._owners(db, self.source, {d['id']:d for d in snap['devices']})
            if not event or snap.get('stale'):
                raise EngineError('identity_changed')
            d = next((d for d in snap['devices'] if d['id'] == event['host']), None)
            target, mac = event['new_ip'], event['mac']
            observed = neighbors(self.core)
            # After a restart the ARP cache can be empty even for a previously verified move.
            if not automatic and target not in observed and local_address(target) and ':' not in target:
                if self.core.ping(target):
                    observed = neighbors(self.core)
            if (
                not d
                or not d['managed']
                or d['ip'] != event['old_ip']
                or d['status'] in ('paused', 'maintenance')
                or owners[mac] != {d['id']} or self._registered(d) - {mac}
                or observed.get(target, {}).get('mac') != mac
                or any(item['ip'] == target for item in [*snap['devices'], *self.engine.archived.values()])
            ):
                raise EngineError('identity_changed')
            if automatic:
                after = self.follow_ip()
                if (after is None or case <= after or event['owner'] or not self._can_follow(d, mac)
                        or event['move_state'] != 'verified' or event['checked'] != checked
                        or not local_address(target) or ':' in target):
                    raise EngineError('identity_changed')
            payload = {'ip': target}
            if d['name'] == d['ip']:
                payload['name'] = target
            with alta_poe.move_pairing(self.engine, self.source, d, target):
                self.engine.update_host(d['id'], payload, verified_mac=mac)
            if automatic:
                rules = self.desk.rules()
                with closing(self.core.db()) as db, db:
                    self._close(db, event, int(time.time()), rules, automatic=True)
                return {'ok': True}
            return self.review(case, actor, {'action': 'close', 'note': 'IP ' + d['ip'] + ' → ' + target})

    def observe(self, snapshot, now=None, discovered=None):
        if snapshot.get('stale'):
            return
        now, source, rules = now or int(time.time()), self.source, self.desk.rules()
        known = {d['id']: d for d in snapshot['devices']}
        catalog = load(self.engine, source)
        failures = reachability_failures(snapshot)
        hints = self.engine.identities.current()
        rows = neighbors(self.core)
        with closing(self.core.db()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM guard_history WHERE hour<?', (now // 3600 - 720,))
            db.execute('DELETE FROM network_frames WHERE stamp<?', (now - network_replay.DAY,))
            for row in db.execute(
                'SELECT * FROM guard_latest WHERE source=? AND stamp<?', (source, now - 600)
            ):
                field = FIELDS[row['metric']]
                d = known.get(row['host'])
                if (
                    d
                    and field['rule'] != 'event'
                    and now - row['stamp'] > field['ttl']
                    and d['status'] not in ('maintenance', 'paused', 'offline')
                ):
                    self._flag(
                        db,
                        source,
                        rules,
                        d['id'],
                        d['name'],
                        'missing.' + row['metric'],
                        row['origin'],
                        now,
                        True,
                    )
            moved, learned = self._addresses(db, source, known, rows, now, rules)
            for device in known.values():
                d = self.engine.network.enrich(enrich_video(resolve(device, self.core, rows, hints, learned), catalog))
                if d.get('identity_changed'):
                    device['identity_changed'] = True
                if (
                    d.get('firmware')
                    and d['mac']
                    and not d.get('video_conflict')
                    and not d['identity_changed']
                ):
                    key = (source, d['id'], d['mac'])
                    previous = db.execute(
                        'SELECT version FROM guard_versions WHERE source=? AND host=? AND mac=?', key
                    ).fetchone()
                    if not previous or previous[0] != d['firmware']:
                        db.execute(
                            'INSERT OR REPLACE INTO guard_versions VALUES(?,?,?,?)', (*key, d['firmware'])
                        )
                        if previous:
                            label = d['name'] + ' · ' + previous[0] + ' → ' + d['firmware']
                            self._flag(
                                db, source, rules, d['id'], label, 'firmware_changed', 'inventory', now, False
                            )
                            self._flag(
                                db, source, rules, d['id'], label, 'firmware_changed', 'inventory', now, True
                            )
                if d.get('identity_changed') and d.get('mac'):
                    fingerprint = d['mac']
                    last = db.execute(
                        'SELECT stamp FROM guard_seen WHERE source=? AND ip=?',
                        (source, d['id'] + '-' + fingerprint),
                    ).fetchone()
                    if not last:
                        self._flag(
                            db, source, rules, d['id'], d['name'], 'identity_changed', 'local', now, True
                        )
                        db.execute(
                            'INSERT OR REPLACE INTO guard_seen VALUES(?,?,?)',
                            (source, d['id'] + '-' + fingerprint, now),
                        )
            for item in discovered or []:
                ip = item['ip']
                if ip in moved:
                    continue
                seen = db.execute(
                    'SELECT stamp FROM guard_seen WHERE source=? AND ip=?', (source, ip)
                ).fetchone()
                if not seen or now - seen[0] > 86400:
                    self._flag(db, source, rules, '', ip, 'new_device', 'local', now, True)
                db.execute('INSERT OR REPLACE INTO guard_seen VALUES(?,?,?)', (source, ip, now))
            # Preserve ownership and history. A later independent escalation has a new sequence.
            linked = set()
            if failures:
                for case in db.execute("""SELECT id,host,origin,code FROM guard_cases
                        WHERE source=? AND closed IS NULL AND origin='zabbix'""", (source,)):
                    if linked_outage(case, failures):
                        linked.add(case['id'])
                seq = db.execute('SELECT COALESCE(MAX(seq),0) FROM engine_log').fetchone()[0]
                db.executemany('INSERT OR REPLACE INTO engine_grouped VALUES(?,?,?,?)',
                               [(source, 'guard-'+str(key), now, seq) for key in linked])
            for event in db.execute(
                """SELECT * FROM guard_cases WHERE source=? AND closed IS NULL AND
                    code!='rf_channel' AND owner='' AND escalated=0 AND opened<=? AND severity>=?""",
                (source, now - rules['minutes'] * 60, rules['severity']),
            ):
                # Observe runs just before ingest. Give returning hosts one cycle to report.
                if event['id'] in linked or (event['origin']=='zabbix' and db.execute(
                        'SELECT 1 FROM engine_grouped WHERE source=? AND id=? AND stamp BETWEEN ? AND ?',
                        (source, 'guard-'+str(event['id']), now-180, now)).fetchone()):
                    continue
                db.execute('UPDATE guard_cases SET escalated=1 WHERE id=?', (event['id'],))
                self.desk.record(
                    db,
                    source,
                    'guard-' + str(event['id']),
                    now,
                    'escalate',
                    detail=message(event['code'], event['name']),
                    notify=rules['enabled'],
                )
        # No network calls or nested writes while the observation transaction is open.
        return self._follow_moves(known, rows, now)

    def network_limits(self):
        with closing(self.core.db()) as db:
            return {host:profile.get('limits', {}) for host,profile in self._profiles(db, self.source).items()}

    def monitor_health(self, snapshot, now=None, admin=False):
        """Inventory-wide evidence, before pagination. No active probes or remote requests."""
        now = now or int(time.time())
        paired = (self.engine.directory/'home-assistant-token.sha256').is_file()
        if not paired:
            with closing(self.core.db()) as db:
                paired = db.execute("""SELECT 1 FROM guard_keys WHERE source=?
                    AND kind='ha_read' AND revoked=0 LIMIT 1""", (self.source,)).fetchone() is not None
        cycles = self.desk.cycles(now, paired)
        starting = any(r['key']=='collector' and r['state']=='starting' for r in cycles)
        stale = snapshot.get('stale')
        rows = []

        def coverage(key, values, waiting=False):
            total = len(values)
            known = 0 if stale else sum(bool(value) for value in values)
            state = ('late' if stale else 'starting' if not total or (waiting and not known)
                     else 'ok' if total == known else 'partial')
            rows.append(dict(key=key, state=state, current=known, total=total))

        devices = [d for d in snapshot['devices'] if d['status'] not in ('maintenance','paused')]
        coverage('probes', [d['status'] in ('online','offline') for d in devices])
        rows.extend(cycles)
        reports = [self.engine.network.report(d, now) for d in devices if d.get('managed') and d.get('snmp_interface')]
        if reports:
            coverage('snmp', reports, starting)
            power = [r.get('poe_stamp') and 0 <= now-r['poe_stamp'] <= NETWORK_TTL
                     for r in reports if 'poe_status' in r]
            if power:
                coverage('poe', power)
        radios = self.rf_5ghz(devices, now)
        if radios:
            coverage('rf', [r['decision']!='stale' for r in radios], starting)
        if snapshot.get('events_truncated') or snapshot.get('services_truncated'):
            rows.append(dict(key='events', state='partial'))
        if admin:
            from .transfer import Transfer
            try:
                transfer = Transfer(self.core)
                if transfer.daily()['enabled']:
                    paths = transfer.paths('daily')
                    stamp = int(paths[0].stat().st_mtime) if paths else 0
                    rows.append(dict(key='backup', stamp=stamp, state='ok' if 0 <= now-stamp <= 90000 else 'late'))
            except (OSError, ValueError, EngineError, TypeError, KeyError):
                rows.append(dict(key='backup', state='error'))
            try:
                disk = shutil.disk_usage(self.engine.directory)
                rows.append(dict(key='disk', free_mb=disk.free//1048576,
                                 state='low' if disk.free < 512*1048576 else 'ok'))
            except OSError:
                rows.append(dict(key='disk', state='error'))
        state = ('partial' if any(r['state'] not in ('ok','starting') for r in rows)
                 else 'starting' if any(r['state']=='starting' for r in rows) else 'ok')
        return dict(state=state, rows=rows)

    def dashboard(self, snapshot, now=None, details=True):
        now, source = now or int(time.time()), self.source
        latest = defaultdict(dict)
        with closing(self.core.db()) as db:
            profiles = self._profiles(db, source)
            # Keep stale switch reports out of current diagnostics.
            ports = {
                r['host']: json.loads(r['ports'])
                for r in db.execute(
                    'SELECT host,ports FROM guard_ports WHERE source=? AND stamp BETWEEN ? AND ?', (source, now - 600, now)
                )
            }
            for row in db.execute('SELECT * FROM guard_latest WHERE source=?', (source,)):
                latest[row['host']][row['metric']] = row
            days = {
                (r[0], r[1]): r[2]
                for r in db.execute(
                    """SELECT host,metric,COUNT(DISTINCT hour/24)
                    FROM guard_history WHERE source=? AND hour>=? AND hour<? GROUP BY host,metric""",
                    (source, now // 86400 * 24 - 720, now // 86400 * 24),
                )
            }

            def cases(closed):
                if not details:
                    return []
                sort = 'closed DESC LIMIT 100' if closed else 'severity DESC, opened DESC'
                condition = 'IS NOT NULL' if closed else 'IS NULL'
                return [
                    dict(r)
                    for r in db.execute(
                        f"""SELECT id,host,name,code,origin,opened,updated,value,
                    threshold AS 'limit',baseline,severity,owner,closed,escalated,old_ip,new_ip,mac,
                    move_state,checked,last_seen,observations FROM guard_cases
                    LEFT JOIN guard_moves ON id=case_id
                    LEFT JOIN guard_move_checks ON id=move_id
                    WHERE source=? AND closed {condition} ORDER BY {sort}""",
                        (source,),
                    )
                ]

            active, closed = cases(False), cases(True)
            failures = reachability_failures(snapshot)
            for case in active:
                if case['code'] == 'ip_changed':
                    case.update(move_status(case, now, snapshot.get('stale')))
                if linked_outage(case, failures):
                    case['symptom'] = True
        scores = {k: {'total': 0, 'known': 0, 'ok': 0} for k in ('network', 'video', 'home', 'policy')}
        devices = []
        for d in snapshot['devices']:
            host = d['id']
            profile = profiles.get(host, {})
            kind = profile.get('kind') or ('server' if d.get('local_host') else '') or (
                d.get('device_type') if d.get('device_type') in ('camera', 'recorder', 'wifi', 'switch') else classify(d)
            )
            unavailable = snapshot.get('stale') or d['status'] in ('paused', 'maintenance')
            network = self.engine.network.report(d, now) if details and not unavailable else {}
            status = (
                None if unavailable or d['status'] not in ('online', 'offline') else d['status'] == 'online'
            )
            add(scores['network'], status)
            checks = {}
            group = 'video' if kind in ('camera', 'recorder') else 'home' if kind == 'iot' else None
            for metric in dict.fromkeys([*PROFILES[kind], *POLICY, *latest[host]]):
                field = FIELDS[metric]
                if field['rule'] == 'event':
                    continue
                item = latest[host].get(metric)
                limit = profile.get('limits', {}).get(metric, field['limit'])
                ttl = NETWORK_TTL if item and item['origin'] == 'network' else field['ttl']
                fresh = item and not unavailable and 0 <= now - item['stamp'] <= ttl
                value = item['reading'] if fresh else None
                passed = (
                    None
                    if value is None or limit is None
                    else (value >= limit if field['rule'] == 'min' else value <= limit)
                )
                if metric in POLICY:
                    add(scores['policy'], passed)
                elif group and metric in PROFILES[kind] and limit is not None:
                    add(scores[group], passed)
                if details or metric not in POLICY:
                    checks[metric] = {
                        'value': value,
                        'passed': passed,
                        'limit': limit,
                        'stamp': item['stamp'] if item else 0,
                        'origin': item['origin'] if item else '',
                        'deviations': item['hits'] if item and fresh and metric in LEARN else 0,
                        'days': days.get((host, metric), 0) if metric in LEARN else None,
                    }
            devices.append(
                {
                    'id': host,
                    'ip': d['ip'],
                    'name': d['name'],
                    'kind': kind,
                    'network': status,
                    'parent': d.get('parent', ''),
                    'firmware': profile.get('firmware', ''),
                    'limits': profile.get('limits', {}),
                    'checks': checks,
                    **({'video_status': video_status(kind, checks, unavailable)} if group == 'video' else {}),
                    'ports': ports.get(host, network.get('ports', [])) if not unavailable and details else [],
                    'required_ports': profile.get('required_ports', []) if details else [],
                    'radios': network.get('radios', []),
                    'poe_capacity': network.get('capacity'),
                }
            )
        for score in scores.values():
            score['value'] = round(100 * score['ok'] / score['known'], 1) if score['known'] else None
        return {
            'scores': scores,
            'devices': devices,
            'fields': FIELDS,
            'profiles': PROFILES,
            'sources': SOURCES,
            'findings': active,
            'closed': closed,
            'stale': snapshot.get('stale', False),
            'updated': now,
        }

    def stop_network(self, host, metric=None):
        """Retire only automatically collected measurements, keeping history and manual checks."""
        source, now = self.source, int(time.time())
        with closing(self.core.db()) as db, db:
            db.execute("""DELETE FROM guard_latest WHERE source=? AND host=? AND origin='network'
                          AND (? IS NULL OR metric=?)""", (source, host, metric, metric))
            for row in db.execute("""SELECT * FROM guard_cases WHERE source=? AND host=? AND origin='network'
                                    AND closed IS NULL""", (source, host)):
                if not metric or row['code'].split('.')[-1] == metric:
                    db.execute('UPDATE guard_cases SET closed=? WHERE id=?', (now, row['id']))
                    self.desk.record(db, source, 'guard-' + str(row['id']), now, 'closed', detail='SNMP monitoring stopped')

    def rf_5ghz(self, devices, now):
        """Expose the background decision, including a quiet day, without a new scan."""
        hosts = {d['id']:d for d in devices if d.get('managed')}
        with closing(self.core.db()) as db:
            rows = db.execute("""SELECT r.*, c.id AS incident FROM guard_rf_5ghz r
                LEFT JOIN guard_cases c ON c.source=r.source AND c.host=r.host AND c.code='rf_channel'
                  AND c.origin='RF 5 GHz' AND c.closed IS NULL WHERE r.source=? ORDER BY r.host""",
                (self.source,)).fetchall()
        result = []
        for row in rows:
            device = hosts.get(row['host'])
            if not device:
                continue
            info = json.loads(row['details'])
            if (device.get('status')!='online' or device.get('identity_changed') or
                    not 0 <= now-row['observed'] <= NETWORK_TTL or
                    not 0 <= now-row['stamp'] <= alta_rf.INTERVAL+600):
                info = {'decision':'stale'}
            if info.get('decision')=='consider' and row['incident']:
                info['incident'] = row['incident']
            result.append(dict(info, name=device['name'], stamp=row['stamp']))
        return result

    def _rf_events(self, db, source, rules, equipment, now):
        # Retain the choice after manual dismissal until the advantage actually ends.
        previous = {(row['host'],row['band']):row for row in db.execute(
            'SELECT * FROM guard_rf_advice WHERE source=?',(source,))}
        for device in equipment:
            rf = device.get('rf',{})
            if rf.get('paired') and rf.get('auto'):
                radio = next((r for r in rf.get('radios',[]) if r['band']==5),{})
                fields = ('decision','channel','width','votes','required','overlap','suggested','percent')
                details = {k:radio[k] for k in fields if k in radio} or {'decision':'insufficient'}
                db.execute('INSERT OR REPLACE INTO guard_rf_5ghz VALUES(?,?,?,?,?)',
                           (source,device['id'],now,rf.get('stamp',0),json.dumps(details)))
            elif 'rf' in device:
                db.execute('DELETE FROM guard_rf_5ghz WHERE source=? AND host=?',(source,device['id']))
            for r in rf.get('radios',[]):
                host, band = device['id'], str(r['band'])
                if r['decision']=='stale':
                    continue
                old = previous.pop((host,band),None)
                choice = f"{r['channel']} → {r['suggested']}" if r['decision']=='consider' else ''
                if not old and not choice:
                    continue
                origin = 'RF '+band+' GHz'
                name = f"{device['name']} · {band} GHz · {choice}"
                if old and old['choice']!=choice:
                    self._flag(db,source,rules,host,name,'rf_channel',origin,now,False)
                    db.execute('DELETE FROM guard_rf_advice WHERE source=? AND host=? AND band=?',(source,host,band))
                if choice:
                    if not old or old['choice']!=choice:
                        self._flag(db,source,rules,host,name,'rf_channel',origin,now,True)
                    if not old or old['stamp']!=rf['stamp'] or old['choice']!=choice:
                        db.execute('INSERT OR REPLACE INTO guard_rf_advice VALUES(?,?,?,?,?)',
                                   (source,host,band,choice,rf['stamp']))
        for (host,band),old in previous.items():
            if now-old['stamp']>alta_rf.INTERVAL+600:
                self._flag(db,source,{**rules,'recovery':False},host,'','rf_channel','RF '+band+' GHz',now,False)
                db.execute('DELETE FROM guard_rf_advice WHERE source=? AND host=? AND band=?',(source,host,band))

    def poll(self, snapshot, now):
        # Only checks provisioned for managed devices. No credential discovery or subnet polling.
        devices = {d['id']:d for d in snapshot['devices'] if d.get('managed')}
        network = self.engine.network
        generation = network.generation
        walks, manual = defaultdict(list), defaultdict(set)
        keys = {'homeii.snmp.' + k: k for k, f in FIELDS.items() if f['rule'] != 'event'}
        # Table values can be large. Keep normal inventory batches and bound SNMP batches.
        batches = []
        for snmp, size in ((False, 400), (True, 16)):
            ids = [host for host,d in devices.items() if bool(d.get('snmp_interface')) == snmp]
            batches.extend(ids[n:n+size] for n in range(0,len(ids),size))
        for batch in batches:
            items = self.engine.client().call(
                'item.get',
                {
                    'hostids': batch,
                    'output': ['hostid', 'key_', 'lastclock', 'lastvalue', 'state'],
                    'filter': {'key_': [*keys, *NETWORK_KEYS], 'status': 0},
                },
            )
            rows = []
            for item in items:
                if item.get('key_') in NETWORK_KEYS:
                    walks[item['hostid']].append(item)
                    continue
                if item.get('key_') in keys:
                    manual[item['hostid']].add(keys[item['key_']])
                if item.get('state') != '0' or item.get('key_') not in keys:
                    continue
                stamp = int(item['lastclock'])
                metric = keys[item['key_']]
                if 0 <= now - stamp <= 300:
                    try:
                        value = float(item['lastvalue'])
                        validate(metric, value)
                    except (TypeError, ValueError, EngineError):
                        continue
                    rows.append({'id': item['hostid'], 'stamp': stamp, 'values': {metric: value}})
            for n in range(0, len(rows), 500):
                self.ingest('zabbix', rows[n : n + 500], snapshot, now)
        if walks or network.reports:
            # Do SSH I/O outside the inventory lock. Never connect to new discoveries.
            power = {}
            for host in walks:
                if host in devices:
                    d = devices[host]
                    reading = alta_poe.poll(self.engine, self.source, d, network.report(d, now))
                    if reading:
                        power[host] = reading
            if power:
                now = max(now, max(p.get('stamp', now) for p in power.values()))
            with self.engine.lock:
                if network is not self.engine.network or network.generation != generation:
                    return
                with closing(self.core.db()) as db:
                    profiles = self._profiles(db, self.source)
                rows = network.refresh(devices, walks, now, profiles, manual, power)
                for n in range(0, len(rows), 250):
                    self.ingest('network', rows[n : n + 250], snapshot, now)
                source = self.source
            # Archive outside the inventory lock. A history failure must not prevent live polling.
            if walks:
                observed = neighbors(self.core)
                with closing(self.core.db()) as db, db:
                    targets, equipment = network_replay.capture(db, source, devices, network, walks, profiles, now, observed)
                if (self.engine.directory/'alta-rf').is_dir() and source==self.source:
                    alta_rf.overview(self.engine,source,targets,equipment,now)
                    rules = self.desk.rules()
                    with closing(self.core.db()) as db, db:
                        db.execute('BEGIN IMMEDIATE')
                        self._rf_events(db,source,rules,equipment,now)
                alta_rf.schedule(self.engine, source, devices, observed, now)

    def run(self, stop):
        next_discovery = 0
        while not stop.is_set() and self.core.zabbix_enabled():
            try:
                if self.engine.public_config()['configured']:
                    snapshot = self.engine.snapshot()
                    if not snapshot.get('stale'):
                        now = int(time.time())
                        discovery = None
                        if now >= next_discovery:
                            next_discovery = now + 300
                            try:
                                discovery = self.engine.discoveries()['devices']
                            except EngineError:
                                logging.warning('Discovery results unavailable')
                        if self.observe(snapshot, now, discovery):
                            snapshot = self.engine.snapshot(force=True)
                            if snapshot.get('stale'):
                                raise EngineError('engine_unavailable')
                        # Reuse the measured ping, never infer internet service from it.
                        samples = [
                            {
                                'id': d['id'],
                                'stamp': d['last_check'],
                                'values': {'latency': d['latency_ms'], 'loss': d['loss_percent']},
                            }
                            for d in snapshot['devices']
                            if d['status'] == 'online'
                            and d.get('latency_ms') is not None
                            and d.get('loss_percent') is not None
                            and 0 <= now - d['last_check'] <= 300
                        ]
                        for start in range(0, len(samples), 500):
                            self.ingest('zabbix', samples[start : start + 500], snapshot, now)
                        self.poll(snapshot, now)
                    self.desk.cycle('collector', not snapshot.get('stale'))
            except Exception as exc:
                self.desk.cycle('collector', False)
                logging.warning('HOMEii service monitor will retry (%s)', type(exc).__name__)
            stop.wait(60)


def message(code, name):
    if code.startswith('missing.'):
        return 'Data missing · ' + FIELDS[code.split('.')[1]]['label'][1] + ' · ' + name
    if code.startswith('anomaly.'):
        return 'Unusual ' + FIELDS[code.split('.')[1]]['label'][1] + ' · ' + name
    return FIELDS[code]['label'][1] + ' · ' + name


def deviation_limit(metric, base, mad):
    # A utilization or temperature baseline is absolute. Tripling it can exceed the physical scale.
    floor = max(6 * mad, LEARN[metric])
    if FIELDS[metric]['unit'] in ('%', '°C'):
        return base + floor
    return max(base * 3, base + floor)


def validate(metric, value):
    if type(value) not in (int, float) or not -1e15 <= value <= 1e15 or not math.isfinite(value):
        invalid()
    unit = FIELDS[metric]['unit']
    if (
        unit == 'bool'
        and value not in (0, 1)
        or unit == '%'
        and not 0 <= value <= 100
        or unit == 'dBm'
        and not -150 <= value <= 0
        or unit == '°C'
        and not -100 <= value <= 350
        or unit not in ('dBm', '°C')
        and value < 0
    ):
        invalid()


def add(score, passed):
    score['total'] += 1
    if passed is not None:
        score['known'] += 1
        score['ok'] += int(passed)

"""Local incident journal. Only the monitoring engine determines recovery."""
from contextlib import closing
import hashlib
import json
import logging
import threading
import time

from .zabbix import EngineError

DEFAULT_RULES = {'enabled': False, 'minutes': 15, 'severity': 0, 'recovery': True}


def reachability_failures(snapshot):
    """Only an unambiguous, current ICMP problem can explain missing ping measurements."""
    if snapshot.get('stale') or snapshot.get('events_truncated'):
        return {}
    hosts = {d['id']: d for d in snapshot['devices']}
    failures = {}
    for event in snapshot.get('events', []):
        ids = event.get('hostids', [])
        if (len(ids) == 1 and not event.get('suppressed') and
                'unavailable by icmp ping' in event.get('name', '').lower() and
                hosts.get(ids[0], {}).get('status') == 'offline'):
            failures[ids[0]] = event
    return failures


def correlate(snapshot):
    """Group concurrent reachability failures only along explicit dependencies."""
    failures = reachability_failures(snapshot)
    hosts = {d['id']: d for d in snapshot['devices']}
    for child, event in failures.items():
        device = hosts[child]
        upstream = hosts.get(device.get('parent'))
        event['diagnosis'] = {
            'code': 'local_path' if upstream and upstream['status']=='online' else 'verify_path',
            'parent': upstream['id'] if upstream else '',
            'parent_name': upstream['name'] if upstream else '',
            'critical': bool(device.get('critical')),
            'location': device.get('location',''),
        }
        parent = hosts[child].get('parent')
        seen = {child}
        root = None
        while parent in failures and parent not in seen:
            candidate = failures[parent]
            if abs(candidate['since'] - event['since']) > 300:
                break
            root = candidate
            seen.add(parent)
            parent = hosts[parent].get('parent')
        if root and parent not in seen:
            event['related_to'] = root['id']
            root.setdefault('impact', []).append({'id': child, 'name': device['name'], 'event': event['id'],
                'critical':bool(device.get('critical')), 'since':event['since']})
            root['severity'] = max(root['severity'], event['severity'])
    # Keep every affected device visible even when a long chain spans more than one time window.
    for event in failures.values():
        if event.get('impact'):
            event.pop('related_to', None)
            impacted = event['impact']
            impacted.sort(key=lambda row: (not row['critical'], row['name']))
            event['diagnosis'].update(code='shared_path', critical_count=sum(r['critical'] for r in impacted),
                                      window=max(abs(event['since'] - r['since']) for r in impacted))


class IncidentDesk:
    def __init__(self, core, engine):
        self.core = core
        self.engine = engine
        self._clock_lock = threading.Lock()
        self._started = int(time.time())
        self._cycles = {}
        with closing(core.db()) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS engine_cases(
                  source TEXT, id TEXT, name TEXT, opened INTEGER, owner TEXT DEFAULT '',
                  accepted INTEGER, closed INTEGER, announced INTEGER DEFAULT 0, escalated INTEGER DEFAULT 0,
                  PRIMARY KEY(source,id));
                CREATE INDEX IF NOT EXISTS engine_open ON engine_cases(source,closed);
                CREATE TABLE IF NOT EXISTS engine_subjects(
                  source TEXT, event TEXT, host TEXT, PRIMARY KEY(source,event,host));
                CREATE INDEX IF NOT EXISTS engine_device_events ON engine_subjects(source,host,event);
                CREATE TABLE IF NOT EXISTS engine_log(
                  seq INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, id TEXT, stamp INTEGER,
                  action TEXT, actor TEXT, detail TEXT, notify INTEGER);
                CREATE INDEX IF NOT EXISTS engine_actions ON engine_log(source,id,seq);
                CREATE INDEX IF NOT EXISTS engine_delivery ON engine_log(source,notify,seq);
                CREATE TABLE IF NOT EXISTS engine_grouped(
                  source TEXT, id TEXT, stamp INTEGER, through_seq INTEGER, PRIMARY KEY(source,id));
            """)

    def cycle(self, worker, ok=True, now=None):
        source = self.source
        with self._clock_lock:
            last = self._cycles.get((source, worker), (0, False))[0]
            self._cycles[source, worker] = ((now or int(time.time())) if ok else last, ok)

    def cycles(self, now, paired):
        source = self.source
        deadlines = {'journal': 90, 'collector': 240}
        if paired:
            deadlines['ha'] = 900
        with self._clock_lock:
            rows = []
            for worker, deadline in deadlines.items():
                stamp, ok = self._cycles.get((source, worker), (0, True))
                state = ('error' if not ok else 'late' if not 0 <= now-(stamp or self._started) <= deadline
                         else 'ok' if stamp else 'starting')
                rows.append(dict(key=worker, stamp=stamp, state=state))
            return rows

    @property
    def source(self):
        return hashlib.sha256(self.engine.public_config()['url'].encode()).hexdigest()[:16]

    def categories(self, value=None):
        key = 'groups.' + self.source
        if value is None:
            return json.loads(self.core.get_setting(key, '[]'))
        self.validate_categories(value)
        self.core.set_setting(key, json.dumps(value, ensure_ascii=False))
        return value

    @staticmethod
    def validate_categories(items):
        import re
        if not isinstance(items,list) or len(items)>10000:
            raise EngineError('invalid_request')
        seen = set()
        for row in items:
            if (not isinstance(row,dict) or set(row)!={'name','icon','tone','label'}
                    or not all(isinstance(v,str) and len(v)<=255 and v==v.strip() and '\x00' not in v for v in row.values())
                    or row['name'] in seen or len(row['label'])>80
                    or not re.fullmatch('[a-z0-9-]{0,32}',row['icon'])
                    or row['tone'] not in ('','rose','gold','iris','clay','slate')):
                raise EngineError('invalid_request')
            seen.add(row['name'])

    def track(self, host, action, detail):
        # Device writes have already succeeded in Zabbix. A journal failure must not invite a retry.
        try:
            with closing(self.core.db()) as db, db:
                source, now = self.source, int(time.time())
                self.record(db, source, 'device-'+host, now, action, detail=detail)
                # Stop paging for removed equipment without announcing a service recovery.
                if action in ('trash', 'purge') and db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='guard_cases'"
                ).fetchone():
                    db.execute('UPDATE guard_cases SET closed=? WHERE source=? AND host=? AND closed IS NULL',
                               (now, source, host))
                    db.execute("UPDATE guard_bindings SET destination='' WHERE source=? AND host=?", (source, host))
        except Exception as exc:
            logging.warning('Device journal unavailable (%s)', type(exc).__name__)

    def timeline(self, host='', page=1, addresses=False):
        params = [self.source]
        where = ['l.source=?']
        if host:
            where.append("""(l.id=? OR g.host=? OR l.id IN
                         (SELECT event FROM engine_subjects WHERE source=l.source AND host=?))""")
            params.extend(['device-'+host,host,host])
        if addresses:
            where.append("""(l.action IN ('move','address','added') OR (l.action='open' AND g.code IN ('ip_changed','identity_changed'))
                         OR (l.action='recovered' AND l.actor='HNM' AND g.code='ip_changed'))""")
        with closing(self.core.db()) as db:
            rows = db.execute("""SELECT l.seq,l.id,l.stamp,l.action,l.actor,l.detail,g.code,m.old_ip,m.new_ip
                FROM engine_log l LEFT JOIN guard_cases g ON l.source=g.source AND l.id='guard-'||g.id
                AND g.id=CAST(substr(l.id,7) AS INTEGER) LEFT JOIN guard_moves m ON m.case_id=g.id
                WHERE """+' AND '.join(where)+' ORDER BY l.seq DESC LIMIT 7 OFFSET ?', (*params,(page-1)*6)).fetchall()
        return {'entries':[dict(r) for r in rows[:6]], 'more':len(rows)>6}

    def rules(self, value=None):
        key = 'desk.' + self.source
        if value is None:
            return {**DEFAULT_RULES, **json.loads(self.core.get_setting(key, '{}'))}
        self.validate_rules(value)
        self.core.set_setting(key, json.dumps(value))
        return value

    @staticmethod
    def validate_rules(value):
        if (not isinstance(value, dict) or set(value) - {'priorities'} != set(DEFAULT_RULES) or type(value['enabled']) is not bool or
                type(value['recovery']) is not bool or type(value['minutes']) is not int or
                not 1 <= value['minutes'] <= 1440 or type(value['severity']) is not int or
                not 0 <= value['severity'] <= 5):
            raise EngineError('invalid_request')

        priorities = value.get('priorities', [])
        if not isinstance(priorities, list) or len(priorities)>50:
            raise EngineError('invalid_request')
        for rule in priorities:
            if (not isinstance(rule, dict) or set(rule)!={'group','tag','critical','severity'} or
                    type(rule['critical']) is not bool or type(rule['severity']) is not int or
                    not 0 <= rule['severity'] <= 5 or any(not isinstance(rule[k],str) or len(rule[k])>255
                    for k in ('group','tag'))):
                raise EngineError('invalid_request')

    @staticmethod
    def prioritize(events, devices, rules):
        if not rules.get('priorities'):
            return
        hosts = {d['id']:d for d in devices}
        for event in events:
            for host in event.get('hostids',[]):
                d = hosts.get(host)
                if not d:
                    continue
                for rule in rules['priorities']:
                    if rule['critical'] and not d.get('critical'):
                        continue
                    if rule['group'] and rule['group'] not in d['groups']:
                        continue
                    if rule['tag'] and rule['tag'].casefold() not in {t.strip().casefold() for t in d.get('labels','').split(',')}:
                        continue
                    event['severity'] = max(event['severity'], rule['severity'])

    @staticmethod
    def record(conn, source, key, stamp, action, actor='', detail='', notify=False):
        conn.execute('INSERT INTO engine_log(source,id,stamp,action,actor,detail,notify) VALUES(?,?,?,?,?,?,?)',
                     (source, key, stamp, action, actor, detail, int(notify)))

    def observe(self, snapshot):
        if snapshot.get('stale') or snapshot.get('events_truncated'):
            return
        now = int(time.time())
        source, rules = self.source, self.rules()
        self.prioritize(snapshot['events'], snapshot.get('devices', []), rules)
        active = {e['id']: e for e in snapshot['events']}
        with closing(self.core.db()) as conn:
            missing = [r[0] for r in conn.execute(
                'SELECT id FROM engine_cases WHERE source=? AND closed IS NULL', (source,)) if r[0] not in active]
            with conn:
                conn.execute('BEGIN IMMEDIATE')
                known = {r['id']: r for r in conn.execute(
                    'SELECT * FROM engine_cases WHERE source=? AND closed IS NULL', (source,))}
                for key, event in active.items():
                    old = known.get(key)
                    if not old:
                        conn.execute('INSERT OR IGNORE INTO engine_cases(source,id,name,opened) VALUES(?,?,?,?)',
                                     (source, key, event['name'], event['since']))
                        conn.executemany('INSERT OR IGNORE INTO engine_subjects VALUES(?,?,?)',
                                         [(source, key, host) for host in event.get('hostids',[])])
                    if event['acknowledged'] and not (old and old['accepted']):
                        conn.execute('UPDATE engine_cases SET accepted=? WHERE source=? AND id=? AND accepted IS NULL',
                                     (now, source, key))
                    if (event.get('related_to') or event.get('suppressed') or event['severity'] < rules['severity']):
                        continue
                    if not old or not old['announced']:
                        if conn.execute('UPDATE engine_cases SET announced=1 WHERE source=? AND id=? AND announced=0 AND closed IS NULL',
                                        (source, key)).rowcount:
                            self.record(conn, source, key, now, 'open', detail=event['name'], notify=rules['enabled'])
                    elif (not old['escalated'] and not event['acknowledged'] and not old['accepted'] and
                          now - event['since'] >= rules['minutes'] * 60):
                        if conn.execute('UPDATE engine_cases SET escalated=1 WHERE source=? AND id=? AND escalated=0 AND closed IS NULL AND accepted IS NULL',
                                        (source, key)).rowcount:
                            self.record(conn, source, key, now, 'escalate', detail=event['name'], notify=rules['enabled'])
            # A missing problem may be a permissions change, a paused host or partial data.
            # Only accept an explicit recovery ID from the originating Zabbix server.
            for offset in range(0, len(missing), 250):
                events = self.engine.client().call('event.get', {'eventids': missing[offset:offset+250],
                    'output': ['eventid', 'r_eventid']})
                recoveries = {e['r_eventid']: e['eventid'] for e in events if e.get('r_eventid') not in (None, '0', 0)}
                if not recoveries:
                    continue
                cleared = self.engine.client().call('event.get', {'eventids': list(recoveries), 'output': ['eventid','clock']})
                if source != self.source:
                    return
                with conn:
                    for cleared_event in cleared:
                        key = recoveries[cleared_event['eventid']]
                        row = known.get(key)
                        stamp = int(cleared_event['clock'])
                        if row and conn.execute('UPDATE engine_cases SET closed=? WHERE source=? AND id=? AND closed IS NULL',
                                                (stamp, source, key)).rowcount:
                            if row['announced']:
                                self.record(conn, source, key, stamp, 'recovered', detail=row['name'],
                                            notify=rules['enabled'] and rules['recovery'])

    def enrich(self, result, for_ha=False):
        source = self.source
        with closing(self.core.db()) as conn:
            known = {r['id']: dict(r) for r in conn.execute(
                'SELECT id,owner,accepted,escalated FROM engine_cases WHERE source=? AND closed IS NULL', (source,))}
            for event in result['events']:
                event.update(known.get(event['id'], {}))
            feed = self.feed(conn, source, for_ha)
            if feed and hasattr(self, 'guard'):
                linked = self.guard.linked_alerts(conn, source, result, feed)
                feed = [r for r in feed if r['id'] not in linked]
            result['notifications' if for_ha else 'browser_feed'] = feed
        return result

    def feed(self, conn, source, for_ha):
        rules = self.rules()
        if for_ha and not rules['enabled']:
            return []
        rows = conn.execute("""SELECT seq,id,stamp,action,detail FROM engine_log l
            WHERE source=? AND (notify=1 OR ?=0) AND action IN ('open','escalate','recovered')
              AND NOT EXISTS (SELECT 1 FROM engine_grouped g
                              WHERE g.source=l.source AND g.id=l.id AND l.seq<=g.through_seq)
              AND (action!='recovered' OR ?=1) AND stamp>=? ORDER BY seq DESC LIMIT ?""",
            (source, int(for_ha),int(rules['recovery']),int(time.time())-(86400 if for_ha else 300),500 if for_ha else 100))
        feed = list(reversed([dict(r) for r in rows]))
        if for_ha:
            ids = {r['id'][6:] for r in feed if r['id'].startswith('guard-')}
            if ids:
                params = ','.join('?' for _ in ids)
                moves = {'guard-'+str(r['case_id']): r for r in conn.execute(
                    f'SELECT case_id,old_ip,new_ip FROM guard_moves WHERE case_id IN ({params})', tuple(ids))}
                for item in feed:
                    if item['id'] in moves:
                        row = moves[item['id']]
                        item.update(code='ip_changed', old_ip=row['old_ip'], new_ip=row['new_ip'])
        return feed

    def people(self, actor):
        with closing(self.core.db()) as conn:
            people = [r[0] for r in conn.execute("""SELECT username FROM users WHERE active=1 AND
                (role='admin' OR (role='user' AND can_manage_alerts=1)) ORDER BY username""")]
        return sorted(set(people + [actor]))

    def service_metrics(self, now=None):
        """Seven-day cohort of announced network cases. Unknown times are excluded, never zero-filled."""
        now = now or int(time.time())
        start = now - 7*86400
        with closing(self.core.db()) as conn:
            row = conn.execute("""SELECT COUNT(*) AS total,
                COUNT(CASE WHEN accepted BETWEEN opened AND ? THEN 1 END) AS acknowledged,
                AVG(CASE WHEN accepted BETWEEN opened AND ? THEN accepted-opened END) AS response,
                COUNT(CASE WHEN closed BETWEEN opened AND ? THEN 1 END) AS recovered,
                AVG(CASE WHEN closed BETWEEN opened AND ? THEN closed-opened END) AS recovery,
                COUNT(CASE WHEN escalated=1 THEN 1 END) AS escalations
                FROM engine_cases WHERE source=? AND announced=1 AND opened BETWEEN ? AND ?""",
                (now,now,now,now,self.source,start,now)).fetchone()
        return {**dict(row), 'start':start, 'end':now}

    def change(self, eventid, actor, data):
        owner = data.get('owner')
        note = data.get('note', '')
        if (owner is not None and owner not in ['', *self.people(actor)]) or not isinstance(note, str) or len(note) > 1000:
            raise EngineError('invalid_request')
        snapshot = self.engine.snapshot(force=True)
        if snapshot['stale']:
            raise EngineError(snapshot['error'])
        event = next((e for e in snapshot['events'] if e['id'] == eventid), None)
        if not event:
            raise EngineError('event_not_found')
        source = self.source
        now = int(time.time())
        if data.get('accept') is True and not event['acknowledged']:
            self.engine.acknowledge(eventid, actor)
        with closing(self.core.db()) as conn, conn:
            conn.execute('INSERT OR IGNORE INTO engine_cases(source,id,name,opened) VALUES(?,?,?,?)',
                         (source, eventid, event['name'], event['since']))
            if data.get('accept') is True:
                conn.execute('UPDATE engine_cases SET accepted=COALESCE(accepted,?) WHERE source=? AND id=?',
                             (now, source, eventid))
                self.record(conn, source, eventid, now, 'accepted', actor)
            if owner is not None:
                conn.execute('UPDATE engine_cases SET owner=? WHERE source=? AND id=?', (owner, source, eventid))
                self.record(conn, source, eventid, now, 'assigned', actor, owner)
            if note.strip():
                self.record(conn, source, eventid, now, 'note', actor, note.strip())
        return {'ok': True}

    def journal(self, key='', page=1):
        source = self.source
        with closing(self.core.db()) as conn:
            if key:
                return {'entries': [dict(r) for r in conn.execute("""SELECT stamp,action,actor,detail FROM engine_log
                    WHERE source=? AND id=? ORDER BY seq DESC LIMIT 100""", (source, key))]}
            total = conn.execute('SELECT COUNT(*) FROM engine_cases WHERE source=? AND closed IS NOT NULL', (source,)).fetchone()[0]
            return {'total': total, 'cases': [dict(r) for r in conn.execute("""SELECT id,name,opened,accepted,owner,closed
                FROM engine_cases WHERE source=? AND closed IS NOT NULL ORDER BY closed DESC LIMIT 20 OFFSET ?""",
                (source, (page-1)*20))]}

    def run(self, stop):
        while not stop.is_set() and self.core.zabbix_enabled():
            try:
                if self.engine.public_config()['configured']:
                    snapshot = self.engine.snapshot()
                    self.observe(snapshot)
                    self.cycle('journal', not snapshot.get('stale') and not snapshot.get('events_truncated'))
            except Exception as exc:
                self.cycle('journal', False)
                logging.warning('HOMEii incident journal will retry (%s)', type(exc).__name__)
            stop.wait(15)

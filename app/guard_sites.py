"""Scoped sources and aggregated branch reporting. Credentials are write-only at creation."""

from contextlib import closing
import hashlib
import re
import secrets
import time

from .guard_catalog import SOURCES
from .zabbix import EngineError


def invalid():
    raise EngineError('invalid_request')


def short(value, size=80):
    if not isinstance(value, str) or len(value) > size or any(ord(c) < 32 for c in value):
        invalid()
    return value.strip()


def init_sites(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS guard_keys(
          source TEXT, id TEXT PRIMARY KEY, kind TEXT, label TEXT, customer TEXT, digest TEXT UNIQUE,
          target REAL, updated INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS guard_pairing(
          source TEXT, id TEXT PRIMARY KEY, digest TEXT UNIQUE, expires INTEGER, approved INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS guard_access(
          id TEXT, reader TEXT, PRIMARY KEY(id,reader));
        CREATE TABLE IF NOT EXISTS guard_branches(
          id TEXT, slot INTEGER, stamp INTEGER, online INTEGER, offline INTEGER, unknown INTEGER,
          issues INTEGER, total INTEGER, PRIMARY KEY(id,slot));
    """)


class Sources:
    def issue(self, data):
        kind = short(data.get('kind'))
        label = short(data.get('label'))
        customer = short(data.get('customer', ''))
        readers = data.get('readers', [])
        target = data.get('target', 99.9)
        if (
            kind not in SOURCES
            or not label
            or type(target) not in (int, float)
            or not 0 < target <= 100
            or not isinstance(readers, list)
            or len(readers) > 100
        ):
            invalid()
        readers = set(short(r) for r in readers)
        key = secrets.token_hex(12)
        secret = 'hm.' + secrets.token_urlsafe(36)
        digest = hashlib.sha256(secret.encode()).hexdigest()
        source = self.source
        with closing(self.core.db()) as db, db:
            db.execute(
                'INSERT INTO guard_keys(source,id,kind,label,customer,digest,target) VALUES(?,?,?,?,?,?,?)',
                (source, key, kind, label, customer, digest, target),
            )
            db.executemany('INSERT INTO guard_access VALUES(?,?)', [(key, r) for r in readers if r])
        return {'id': key, 'token': secret}

    def request_pairing(self, digest):
        # Analytics keeps the random credential. Only its verifier ever reaches the pending queue.
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}',digest):
            invalid()
        now, source = int(time.time()), self.source
        code = hashlib.sha256(('HOMEII/1/'+digest).encode()).hexdigest()[:12].upper()
        with closing(self.core.db()) as db, db:
            db.execute('DELETE FROM guard_pairing WHERE expires<=?', (now,))
            if (db.execute('SELECT COUNT(*) FROM guard_pairing WHERE source=?',(source,)).fetchone()[0]>=5
                    or db.execute('SELECT 1 FROM guard_keys WHERE digest=?',(digest,)).fetchone()
                    or not db.execute('INSERT OR IGNORE INTO guard_pairing(source,id,digest,expires) VALUES(?,?,?,?)',
                                      (source,code,digest,now+300)).rowcount):
                invalid()
        return {'protocol':'homeii-pair/1','code':code,'ttl':300}

    def pairings(self):
        with closing(self.core.db()) as db:
            return [dict(row) for row in db.execute(
                'SELECT id,expires,approved FROM guard_pairing WHERE source=? AND expires>? ORDER BY expires DESC',
                (self.source,int(time.time())))]

    def decide_pairing(self, code, approve):
        if type(approve) is not bool:
            invalid()
        with closing(self.core.db()) as db, db:
            action = ('UPDATE guard_pairing SET approved=1 WHERE approved=0 AND ' if approve
                      else 'DELETE FROM guard_pairing WHERE ')
            if not db.execute(action+'source=? AND id=? AND expires>?',(self.source,code,int(time.time()))).rowcount:
                invalid()
        return {'ok':True}

    def authorize(self, header, export, analytics=False):
        if not header.startswith('Bearer hm.'):
            return None
        digest = hashlib.sha256(header[7:].encode()).hexdigest()
        with closing(self.core.db()) as db:
            if analytics:
                # Activation requires the original secret and consumes the approved request atomically.
                pending = db.execute('SELECT id FROM guard_pairing WHERE source=? AND digest=? AND approved=1',
                                     (self.source,digest)).fetchone()
                if pending:
                    with db:
                        if db.execute('DELETE FROM guard_pairing WHERE source=? AND digest=? AND approved=1 AND expires>?',
                                      (self.source,digest,int(time.time()))).rowcount:
                            db.execute('INSERT OR IGNORE INTO guard_keys(source,id,kind,label,customer,digest,target) VALUES(?,?,?,?,?,?,?)',
                                       (self.source,secrets.token_hex(12),'analytics_services',
                                        'HOMEII Analytics · '+pending['id'], '',digest,99.9))
            row = db.execute(
                'SELECT id,kind FROM guard_keys WHERE source=? AND digest=? AND revoked=0',
                (self.source, digest),
            ).fetchone()
            if row and (row['kind'] == 'export') == export and (row['kind'] in ('analytics','analytics_services','ha_read')) == analytics:
                if analytics:
                    with db:
                        now = int(time.time())
                        db.execute(
                            'UPDATE guard_keys SET updated=? WHERE id=? AND updated<?',
                            (now, row['id'], now - 60),
                        )
                return dict(row)

    def revoke(self, key):
        with closing(self.core.db()) as db, db:
            if not db.execute(
                'UPDATE guard_keys SET revoked=1 WHERE source=? AND id=?', (self.source, key)
            ).rowcount:
                invalid()
        return {'ok': True}

    def keys(self):
        with closing(self.core.db()) as db:
            return [
                dict(r)
                for r in db.execute(
                    """SELECT id,label,kind,customer,updated,target FROM guard_keys
                WHERE source=? AND revoked=0 ORDER BY label""",
                    (self.source,),
                )
            ]

    def branch(self, key, payload, now):
        fields = ('stamp', 'online', 'offline', 'unknown', 'issues', 'total')
        if set(payload) != set(fields) or any(
            type(payload[k]) is not int or not 0 <= payload[k] <= 10**11 for k in fields
        ):
            invalid()
        stamp, up, down, unknown, issues, total = (payload[k] for k in fields)
        if not -30 <= now - stamp <= 300 or total != up + down + unknown or total > 10000:
            invalid()
        with closing(self.core.db()) as db, db:
            if not db.execute(
                """UPDATE guard_keys SET updated=? WHERE source=? AND id=? AND kind='site'
                             AND revoked=0 AND updated<=?""",
                (stamp, self.source, key, stamp),
            ).rowcount:
                invalid()
            db.execute(
                'INSERT OR REPLACE INTO guard_branches VALUES(?,?,?,?,?,?,?,?)',
                (key, stamp // 300, stamp, up, down, unknown, issues, total),
            )
            db.execute('DELETE FROM guard_branches WHERE id=? AND slot<?', (key, now // 300 - 8640))
        return {'accepted': 1}

    def sites(self, user, admin, now=None, days=30):
        now = now or int(time.time())
        slots = days * 288
        with closing(self.core.db()) as db:
            rows = db.execute(
                """SELECT k.id,k.label,k.customer,k.updated,k.target,
                b.online,b.offline,b.unknown,b.issues,b.total, s.ok,s.measured,s.slots FROM guard_keys k
                LEFT JOIN guard_branches b ON b.id=k.id AND b.stamp=k.updated
                LEFT JOIN (SELECT id,SUM(online) ok,SUM(online+offline) measured,
                    SUM(CASE WHEN total>0 THEN (online+offline)*1.0/total ELSE 0 END) slots
                    FROM guard_branches WHERE slot>? GROUP BY id) s ON s.id=k.id
                WHERE k.source=? AND k.kind='site' AND k.revoked=0 AND
                    (? OR EXISTS(SELECT 1 FROM guard_access a WHERE a.id=k.id AND a.reader=?))
                ORDER BY k.customer,k.label""",
                (now // 300 - slots, self.source, int(admin), user),
            )
            return [
                {
                    **dict(r),
                    'late': now - r['updated'] > 600,
                    'availability': round(r['ok'] * 100 / r['measured'], 3) if r['measured'] else None,
                    'coverage': round(100 * (r['slots'] or 0) / slots, 3),
                }
                for r in rows
            ]

    def export(self, snapshot):
        if snapshot.get('stale') or snapshot.get('events_truncated'):
            raise EngineError('engine_unavailable')
        status = [d['status'] for d in snapshot['devices']]
        up, down = status.count('online'), status.count('offline')
        return {
            'stamp': snapshot['updated_at'],
            'total': len(status),
            'online': up,
            'offline': down,
            'unknown': len(status) - up - down,
            'issues': len(snapshot['events']) + self.count(),
        }

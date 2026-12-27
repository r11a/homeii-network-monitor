"""Local, bounded equipment history. No station identifiers, SNMP walks or credentials."""
import json
import zlib

from .device_identity import mac_address
from .network_identity import identify
from .network_monitor import TTL, network_overview


DAY = 86400
MAX_BYTES = 32 * 1024 * 1024
PORT_FIELDS = ('up', 'speed_bps', 'errors', 'watts', 'load', 'in_bps', 'out_bps', 'poe_state', 'admin_state', 'poe_enabled')


def init(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS network_frames(
            source TEXT, host TEXT, minute INTEGER, stamp INTEGER, kind TEXT, payload BLOB, changes TEXT,
            PRIMARY KEY(source, host, minute));
        CREATE INDEX IF NOT EXISTS network_time ON network_frames(stamp);
        CREATE INDEX IF NOT EXISTS network_events ON network_frames(source,stamp) WHERE changes IS NOT NULL;
    """)


def unpack(blob):
    try:
        return json.loads(zlib.decompress(blob))
    except (ValueError, zlib.error):
        return {}


def latest(db, source, now):
    return {row['host']:row['kind'] for row in db.execute(
        """SELECT host,kind,MAX(minute) FROM network_frames
        WHERE source=? AND stamp BETWEEN ? AND ? GROUP BY host""", (source, now-DAY, now))}


def changes(before, frame):
    """Only compare neighboring samples, never interpret a gap as a zero or a recovery."""
    if not before or not 0 < frame['stamp'] - before['stamp'] <= TTL:
        return []
    old, new = before['status'], frame['status']
    events = []
    if {old,new} == {'online','offline'}:
        events.append({'code':new})
    for name, port in frame['ports'].items():
        prev = before['ports'].get(name, {})
        code = None
        if prev.get('up') is not None and port.get('up') is not None and prev['up'] != port['up']:
            code = 'link_up' if port.get('up') else 'link_down'
        elif (prev.get('watts') or 0) > 0 and port.get('watts') == 0:
            code = 'power_lost'
        elif prev.get('watts') == 0 and (port.get('watts') or 0) > 0:
            code = 'power_back'
        elif prev.get('errors') == 0 and (port.get('errors') or 0) > 0:
            code = 'errors'
        if code:
            events.append({'port':name, 'code':code})
    previous = {r['radio']:r for r in before['radios']}
    for radio in frame['radios']:
        prev = previous.get(radio['radio'])
        if not prev or prev.get('band') != radio.get('band'):
            continue
        tag = {'radio':radio['radio'], 'band':radio.get('band')}
        if prev.get('channel') and radio.get('channel') and prev['channel'] != radio['channel']:
            events.append({**tag, 'code':'channel', 'old':prev['channel'], 'new':radio['channel']})
        if radio.get('streak') == 3 and prev.get('streak') != 3:
            events.append({**tag, 'code':'busy'})
        if prev.get('weak') == 0 and (radio.get('weak') or 0) > 0:
            events.append({**tag, 'code':'weak'})
    return events


def capture(db, source, devices, network, walks, profiles, now, observed):
    known = latest(db, source, now)
    targets = []
    for host in walks:
        d = devices.get(host)
        if not d or d.get('identity_changed') or d.get('status') in ('paused','maintenance'):
            continue
        report = network.report(d, now)
        kind = identify(report.get('description','') + ' ' + report.get('name',''))[2]
        if kind not in ('wifi','switch'):
            kind = 'wifi' if report.get('radios') or report.get('stations') else known.get(host)
        if not kind and report.get('ports'):
            kind = 'switch'
        mac = mac_address(d.get('registered_mac')) or mac_address((d.get('equipment') or {}).get('macaddress_a'))
        live = observed.get(d['ip'],{}).get('mac')
        if live and mac and live != mac:
            continue
        targets.append({**d,'device_type':kind,'mac':live or mac})
    snapshot = network_overview(targets, network, now, {}, lambda _: '',
                                {host:p.get('limits',{}) for host,p in profiles.items()})
    frames = {}
    for device in snapshot['equipment']:
        host = device['id']
        row = db.execute("""SELECT payload FROM network_frames WHERE source=? AND host=?
            AND minute<? ORDER BY minute DESC LIMIT 1""", (source,host,now//60)).fetchone()
        before = unpack(row[0]) if row else {}
        frame = {k:device.get(k) for k in ('status','temperature','poe_w','radio_stamp','station_stamp','radios','route')}
        frame.update(stamp=now, measured=device['stamp'], ports={
            p['port']:{k:p[k] for k in PORT_FIELDS if p.get(k) is not None} for p in device['ports']})
        if before and 0 < now-before['stamp'] <= TTL:
            # Count distinct fresh radio polls, even if the worker reads a cached walk twice.
            for r in frame['radios']:
                old = next((v for v in before['radios'] if v['radio']==r['radio'] and
                            v.get('channel')==r.get('channel') and v.get('band')==r.get('band')), {})
                if r['busy'] and old.get('busy') and frame['radio_stamp'] and before['radio_stamp']:
                    delta = frame['radio_stamp'] - before['radio_stamp']
                    if 0 <= delta <= TTL:
                        r['streak'] = old.get('streak',1) + int(delta > 0)
            if not frame['route'] and before.get('route'):
                frame['route'] = {**before['route'], 'previous':True}
        frames[host] = (device['kind'], frame, before)
    for host,(_,frame,_) in frames.items():
        route = frame.get('route')
        if route and route['switch'] in frames:
            port = frames[route['switch']][1]['ports'].get(route['port'])
            if route.get('previous') and (frame['status']=='online' or (port and port.get('up'))):
                frame['route'] = None
            elif port:
                frame['uplink'] = {k:port[k] for k in PORT_FIELDS if k in port}
                if route['via']=='LLDP':
                    # A learned address alone can't identify a directly connected AP.
                    port['ap'] = host if 'ap' not in port else None
                    port['previous'] = bool(route.get('previous'))
        elif route:
            frame['route'] = None
    for host,(kind,frame,before) in frames.items():
        events = changes(before,frame)
        blob = zlib.compress(json.dumps(frame,separators=(',',':')).encode(), 3)
        db.execute('INSERT OR REPLACE INTO network_frames VALUES(?,?,?,?,?,?,?)',
                   (source,host,now//60,now,kind,blob,json.dumps(events) if events else None))
    trim(db)
    return targets, snapshot['equipment']


def trim(db):
    if db.execute("SELECT COALESCE(SUM(length(payload)+length(COALESCE(changes,''))),0) FROM network_frames").fetchone()[0] > MAX_BYTES:
        db.execute("""DELETE FROM network_frames WHERE rowid IN
            (SELECT rowid FROM (SELECT rowid,SUM(length(payload)+length(COALESCE(changes,'')))
             OVER (ORDER BY stamp DESC) AS used FROM network_frames) WHERE used>?)""", (MAX_BYTES,))


def events(db, source, hosts, now):
    result = []
    for row in db.execute("""SELECT host,stamp,changes FROM network_frames
            WHERE source=? AND stamp BETWEEN ? AND ? AND changes IS NOT NULL ORDER BY stamp DESC""",
                          (source,now-DAY,now)):
        if row['host'] in hosts:
            result.extend(dict(e,host=row['host'],stamp=row['stamp']) for e in json.loads(row['changes']))
            if len(result) >= 100:
                break
    return result[:100]


def history(db, source, host, now, hours, port):
    samples, ports = [], set()
    for row in db.execute("""SELECT payload FROM network_frames
            WHERE source=? AND host=? AND stamp BETWEEN ? AND ? ORDER BY minute""",
                          (source,host,now-hours*3600,now)):
        frame = unpack(row[0])
        if not frame:
            continue
        links = frame.pop('ports')
        ports.update(links)
        if port:
            frame['link'] = links.get(port)
        else:
            frame['active'] = sum(p['up'] for p in links.values()) if links and all('up' in p for p in links.values()) else None
        samples.append(frame)
    return {'samples':samples,'ports':sorted(ports),'stamp':now}

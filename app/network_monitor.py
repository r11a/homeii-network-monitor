"""Read-only switch and access point profiles for the local Zabbix 7 SNMP poller."""
from collections import Counter, defaultdict
import http.client
import ipaddress
import json
import re
from statistics import median
import time

from .device_identity import clean, local_lookups, mac_address, reverse_name
from .guard_catalog import FIELDS
from .network_identity import aruba_family, brand, enrich_network, identify
from . import alta_poe


PREFIX = 'homeii.network.'
MIB = '.1.3.6.1.2.1.'
LLDP = '.1.0.8802.1.1.2.1.'
INSTANT = '.1.3.6.1.4.1.14823.2.3.3.1.2.'
ALTA = '.1.3.6.1.4.1.61802.'
TTL = 180
BUSY_CHANNEL = 70  # Advisory channel utilization threshold, separate from Ethernet load.

# Keep optional MIBs independent of link state. Only read the listed columns.
TABLES = {
    'system': {'description': MIB+'1.1', 'object': MIB+'1.2', 'name': MIB+'1.5'},
    'chassis': {k: MIB+'47.1.1.1.1.'+v for k, v in {
        'description':'2', 'class':'5', 'firmware':'9', 'software':'10', 'maker':'12', 'model':'13'}.items()},
    'interfaces': {k: MIB+'2.2.1.'+v for k, v in {
        'label':'2', 'type':'3', 'speed':'5', 'admin':'7', 'up':'8', 'in':'10', 'rxerr':'14', 'out':'16', 'txerr':'20'}.items()},
    'extended': {k: MIB+'31.1.1.1.'+v for k, v in {
        'name':'1', 'in':'6', 'out':'10', 'mbps':'15', 'alias':'18', 'reset':'19'}.items()},
    'power': {'capacity': MIB+'105.1.3.1.2', 'watts': MIB+'105.1.3.1.4'},
    'poe': {'state': MIB+'105.1.1.1.6', 'enabled': MIB+'105.1.1.1.3'},
    'cx': {'mw': '.1.3.6.1.4.1.47196.4.1.1.3.8.1.1.1.7'},
    'local': {'id': LLDP+'3.7.1.3', 'description': LLDP+'3.7.1.4'},
    'neighbors': {'subtype': LLDP+'4.1.1.4', 'mac': LLDP+'4.1.1.5',
                  'name': LLDP+'4.1.1.9', 'description': LLDP+'4.1.1.10'},
    'bridge': {'index': MIB+'17.1.4.1.2'},
    'fdb': {'port': MIB+'17.4.3.1.2', 'status': MIB+'17.4.3.1.3'},
    'vlans': {'port': MIB+'17.7.1.2.2.1.2', 'status': MIB+'17.7.1.2.2.1.3'},
    'aps': {'name': INSTANT+'1.1.2', 'ip': INSTANT+'1.1.3', 'model': INSTANT+'1.1.6',
            'cpu': INSTANT+'1.1.7'},
    'radios': {'channel': INSTANT+'2.1.4', 'noise': INSTANT+'2.1.6', 'load': INSTANT+'2.1.8', 'clients': INSTANT+'2.1.21'},
    'alta_radio': {'band': ALTA+'1.1.1.1.3', 'channel': ALTA+'1.1.1.1.4', 'load': ALTA+'1.1.1.1.5'},
    'alta_vap': {'band': ALTA+'1.1.2.1.6', 'clients': ALTA+'1.1.2.1.9'},
    'alta_stations': {name: ALTA+'1.1.3.1.'+str(column) for name,column in {
        'mac':1, 'vlan':3, 'mhz':4, 'tx':5, 'rx':6, 'signal':7, 'ip':8,
        'sent':10, 'received':12, 'drops':14}.items()},
    'alta_temp': {'degrees': ALTA+'2.1.1.2'},
}
KEYS = {PREFIX + key: key for key in TABLES}


def local_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(block) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))


def alta_hotspot(ip):
    """Read only the local redirect header. Never resolve, follow or store the DDNS URL."""
    if not local_address(ip) or ':' in ip:
        return False
    connection = http.client.HTTPConnection(ip, timeout=1)
    try:
        connection.request('GET', '/')
        response = connection.getresponse()
        if response.status != 307:
            return False
        location = response.getheader('Location', '')
        return len(location) <= 512 and bool(re.fullmatch(
            r'https?://' + ip.replace('.', '-') + r'[.-][a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,2}'
            r'\.ddns\.manage\.alta\.inc/hotspot\.html', location, re.I))
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def profile_items(host, kind='', maker='', *, legacy=False):
    items = []
    for table, columns in TABLES.items():
        if table in ('aps', 'radios') and (kind == 'switch' or maker == 'Alta Labs'):
            continue
        if table.startswith('alta_') and (maker == 'Aruba' or (kind == 'switch' and table != 'alta_temp')):
            continue
        if kind == 'wifi' and table not in ('system', 'chassis', 'interfaces', 'extended', 'aps', 'radios',
                                            'alta_radio', 'alta_vap', 'alta_stations', 'alta_temp'):
            continue
        if table == 'cx' and maker == 'Alta Labs':
            continue
        if legacy:
            added = {'interfaces':'admin', 'poe':'enabled', 'radios':'noise'}
            columns = {k:v for k,v in columns.items() if k!=added.get(table)}
        params = '\n'.join('{#' + name.upper() + '}\n' + oid + '\n' + ('2' if name == 'mac' else '0')
                           for name, oid in columns.items())
        items.append({'hostid': host, 'type': 20, 'value_type': 4,
                      'key_': PREFIX + table, 'name': 'HOMEii LAN · ' + table,
                      'snmp_oid': 'walk[' + ','.join(columns.values()) + ']',
                      'delay': '60s', 'history': '1h', 'trends': '0',
                      'preprocessing': [{'type': 29, 'params': params, 'error_handler': 0, 'error_handler_params': ''}]})
    return items


def number(value, limit=2**64-1):
    if isinstance(value, str):
        # Net-SNMP can render enumerations as either "1" or "up(1)" with MIBs installed.
        choice = re.fullmatch(r'[A-Za-z][A-Za-z0-9-]*\(([0-9]{1,10})\)', value)
        if choice:
            value = choice[1]
        if re.fullmatch(r'[0-9]{1,20}', value):
            value = int(value)
    return value if type(value) is int and 0 <= value <= limit else None


def table_rows(value, table):
    if not isinstance(value, str) or len(value) > 65535:
        return {}
    try:
        rows = json.loads(value)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(rows, list) or len(rows) > 2048:
        return {}
    result = {}
    for row in rows:
        index = row.get('{#SNMPINDEX}') if isinstance(row, dict) else None
        if not isinstance(index, str) or not re.fullmatch(r'\d{1,10}(?:\.\d{1,10}){0,8}', index) or index in result:
            return {}
        result[index] = {key: row['{#'+key.upper()+'}'] for key in TABLES[table] if '{#'+key.upper()+'}' in row}
    return result


def rate(row, old, key, seconds, multiplier):
    value, before = number(row.get(key)), number(old.get(key))
    if value is None or before is None or value < before or not 0 < seconds <= TTL:
        return None
    return round((value - before) * multiplier / seconds, 2)


def port_number(name):
    # PETH indexes are (group, port), not ifIndex. Map only unambiguous front-panel names.
    match = re.fullmatch(r'(?:port|gi|ge|ethernet|gigabitethernet)?\s*(?:(\d+)/[01]/)?(\d+)', name, re.I)
    return (match[1] or '1') + '.' + match[2] if match else ''


def interfaces(tables, stamps, previous, required, alta_ap, alta_switch=False):
    ports, by_index, counters = [], {}, {}
    for idx, base in sorted(tables.get('interfaces', {}).items(), key=lambda pair: number(pair[0]) or 0):
        if not number(idx) or number(base.get('type')) not in (6, 62, 117) or len(ports) >= 256:
            continue
        state = number(base.get('up'))
        if state not in (1, 2, 7):
            continue
        ext = tables.get('extended', {}).get(idx, {})
        name = clean(ext.get('name')) or clean(base.get('label')) or 'if' + idx
        # Alta exports its management interface alongside front-panel ifIndexes 10001 and up.
        if alta_switch and name.casefold() == 'mgmt' and int(idx) < 10000 and '10001' in tables['interfaces']:
            continue
        if alta_ap and not re.fullmatch(r'eth\d+', name, re.I):
            continue  # Linux bridges, tunnels, VAPs and VLANs can also report ifType ethernetCsmacd.
        speed = number(base.get('speed'), 4294967294) or (number(ext.get('mbps'), 4294967295) or 0) * 1000000
        hc = all(number(ext.get(k)) is not None for k in ('in', 'out'))
        stamp = stamps['extended' if hc else 'interfaces']
        current = {'in': (ext if hc else base).get('in'), 'out': (ext if hc else base).get('out'),
                   'rxerr': base.get('rxerr'), 'txerr': base.get('txerr'),
                   'time': stamp, 'errors_time': stamps['interfaces'], 'key': (name, hc, ext.get('reset'))}
        old = previous.get(idx, {})
        if old.get('key') != current['key']:
            old = {}
        dt = stamp - old.get('time', 0)
        err_dt = stamps['interfaces'] - old.get('errors_time', 0)
        rates = [rate(current, old, k, dt, 8) for k in ('in', 'out')]
        errors = [rate(current, old, k, err_dt, 60) for k in ('rxerr', 'txerr')]
        if dt == 0:
            rates = old['rates']
        if err_dt == 0:
            errors = old['errors']
        counters[idx] = {**current, 'rates': rates, 'errors': errors}
        p = {'port': name, 'alias': clean(ext.get('alias')), 'up': int(state == 1), 'required': name in required,
             'errors': round(sum(errors), 2) if None not in errors else None, 'watts': None,
             'speed_bps': speed or None}
        admin = number(base.get('admin'), 3)
        if admin:
            p['admin_state'] = admin
        if alta_switch and 10001 <= int(idx) <= 10048:
            p['slot'] = int(idx) - 10000
        if None not in rates and (not speed or max(rates) <= speed):
            p.update(in_bps=rates[0], out_bps=rates[1])
            if speed:
                p['load'] = round(max(rates)*100/speed, 2)
        by_index[idx] = name
        ports.append(p)
    if len(set(by_index.values())) != len(ports):
        return [], {}, {}
    indexes = [port_number(p['port']) for p in ports]
    for p, key in zip(ports, indexes):
        if not key or indexes.count(key) != 1:
            continue
        state = number(tables.get('poe', {}).get(key, {}).get('state'), 6)
        enabled = number(tables.get('poe', {}).get(key, {}).get('enabled'), 2)
        if enabled:
            p['poe_enabled'] = enabled == 1
        mw = number(tables.get('cx', {}).get(key, {}).get('mw'), 200000)
        if state:
            p['poe_state'] = state
        if mw is not None:
            p['watts'] = mw / 1000
    return ports, by_index, counters


def neighbors(tables, by_index, learned):
    """Prefer direct LLDP peers. A forwarding table with several clients is not an edge link."""
    bridge = {idx: by_index.get(str(number(row.get('index')))) for idx, row in tables.get('bridge', {}).items()}
    direct = set()
    for idx, row in tables.get('neighbors', {}).items():
        parts = idx.split('.')
        if len(parts) != 3:
            continue
        local = parts[1]
        labels = tables.get('local', {}).get(local, {})
        possible = {clean(v) for v in labels.values()} & set(by_index.values())
        name = next(iter(possible)) if len(possible) == 1 else bridge.get(local)
        if not name:
            continue
        direct.add(name)
        mac = mac_address(clean(row.get('mac')).replace(' ', ':')) if number(row.get('subtype')) == 4 else ''
        if mac:
            yield mac, {'via': 'LLDP', 'port': name, 'name': clean(row.get('name')),
                        'description': clean(row.get('description'))}
    for table in ('fdb', 'vlans'):
        for idx, row in tables.get(table, {}).items():
            name = bridge.get(str(number(row.get('port'))))
            if not name or number(row.get('status')) != 3:
                continue
            octets = [number(n, 255) for n in idx.split('.')[-6:]]
            if len(octets) == 6 and None not in octets:
                mac = mac_address(bytes(octets).hex())
                if mac:
                    learned[name].add(mac)
    for name, macs in learned.items():
        if len(macs) == 1 and name not in direct:
            yield next(iter(macs)), {'via': 'FDB', 'port': name}


def station_readings(rows, stamp, previous):
    """Station indexes can change during roaming. Pair counters only within one AP and MAC."""
    clients, counters = [], {}
    for row in rows.values():
        mac = mac_address(clean(row.get('mac')).replace(' ', ':'))
        if not mac or mac in counters:
            continue
        ip = clean(row.get('ip'))
        signal = str(row.get('signal'))
        mhz = number(row.get('mhz'), 7200)
        client = {'mac':mac, 'ip':ip if local_address(ip) else '', 'vlan':number(row.get('vlan'),4094),
                  'mhz':mhz, 'signal':int(signal) if re.fullmatch(r'-(?:[1-9]\d?|1[01]\d|120)', signal) else None,
                  'tx':number(row.get('tx'), 100000), 'rx':number(row.get('rx'), 100000)}
        old = previous.get(mac, {})
        if old.get('time') == stamp:
            client.update(old['rates'])
            counters[mac] = old
        else:
            delta = stamp-old.get('time',0)
            rates = {'sent_bps':rate(row,old,'sent',delta,8), 'received_bps':rate(row,old,'received',delta,8),
                     'drops_ps':rate(row,old,'drops',delta,1)}
            client.update(rates)
            counters[mac] = {**row, 'time':stamp, 'rates':rates}
        clients.append(client)
    return clients, counters


def decode(device, items, now, previous, required):
    """Return the current report, counter baselines, candidate links and timestamped samples."""
    tables, stamps, samples = {}, {}, defaultdict(dict)
    for item in items:
        table = KEYS[item['key_']]
        stamp = number(item.get('lastclock'))
        if item.get('state') != '0' or not stamp or not 0 <= now - stamp <= TTL:
            continue
        rows = table_rows(item.get('lastvalue'), table)
        if rows:
            tables[table], stamps[table] = rows, stamp
    system = tables.get('system', {}).get('0', {})
    chassis = [r for r in tables.get('chassis', {}).values() if number(r.get('class')) == 3]
    chassis = chassis[0] if len(chassis) == 1 else {}
    description = ' '.join(clean(v) for v in (chassis.get('maker'), chassis.get('model'),
                            chassis.get('description'), system.get('description'))).strip()
    oid = clean(system.get('object')).lstrip('.')
    if oid.startswith('1.3.6.1.4.1.14823.'):
        description += ' Aruba'
    elif oid.startswith('1.3.6.1.4.1.47196.'):
        description += ' Aruba CX'
    name = clean(system.get('name'))
    firmware = clean(chassis.get('software')) or clean(chassis.get('firmware'))
    version = re.match(r'(?i)Alta(?: Labs)?\s+(?:AP6(?:-Pro(?:-Outdoor)?)?|S\d+(?:-A?PoE)?)\s+(\d+\.\S+)', description)
    if version and not firmware:
        firmware = version[1]
    radios = []
    temperatures = [number(row.get('degrees'), 250) for row in tables.get('alta_temp', {}).values()]
    if temperatures and None not in temperatures:
        samples[stamps['alta_temp']]['temperature'] = max(temperatures)
    vaps = list(tables.get('alta_vap', {}).values())
    per_band = defaultdict(int)
    if vaps and all(number(v.get('clients'), 65535) is not None for v in vaps):
        for vap in vaps:
            per_band[number(vap.get('band'))] += number(vap['clients'])
        samples[stamps['alta_vap']]['clients'] = sum(per_band.values())
    alta_radios = tables.get('alta_radio', {})
    bands = [number(r.get('band')) for r in alta_radios.values()]
    for key, row in alta_radios.items():
        band = number(row.get('band'))
        radios.append({'radio': key, 'channel': clean(row.get('channel')), 'band': {2:2.4, 5:5, 6:6}.get(band),
                       'load': number(row.get('load'), 100),
                       'clients': per_band.get(band) if band and bands.count(band) == 1 else None})
    # An Instant virtual controller can return every AP in a cluster. Match the managed IP first.
    aps = [(index, ap) for index, ap in tables.get('aps', {}).items() if ap.get('ip') == device['ip']]
    if len(aps) == 1:
        index, ap = aps[0]
        model = clean(ap.get('model'))
        description = 'Aruba Instant AP' + ('-' if model.isdigit() else ' ') + model + ' ' + description
        name = clean(ap.get('name')) or name
        cpu = number(ap.get('cpu'), 100)
        if cpu is not None:
            samples[stamps['aps']]['cpu'] = cpu
        for key, row in tables.get('radios', {}).items():
            if key.rpartition('.')[0] == index:
                channel = clean(row.get('channel'))
                radio = {'radio': key.split('.')[-1], 'channel': channel,
                         'load': number(row.get('load'), 100), 'clients': number(row.get('clients'), 65535)}
                noise = str(row.get('noise',''))
                if re.fullmatch(r'-[1-9]\d{0,2}',noise) and int(noise) >= -130:
                    radio['noise_dbm'] = int(noise)
                # Channel numbers overlap across 2.4/5/6 GHz. Only accept explicit bands.
                band = re.search(r'\b(2\.4|5|6)\s*GHz\b',channel,re.I)
                if band:
                    radio['band'] = float(band[1])
                if channel or any(radio.get(k) is not None for k in ('load','clients','noise_dbm')):
                    radios.append(radio)
        if radios and all(r['clients'] is not None for r in radios):
            samples[stamps['radios']]['clients'] = sum(r['clients'] for r in radios)
    power = list(tables.get('power', {}).values())
    capacity = None
    if power and all(number(row.get('watts'), 100000) is not None for row in power):
        watts = sum(number(row['watts']) for row in power)
        samples[stamps['power']]['poe_w'] = watts
        if all(number(row.get('capacity'), 100000) for row in power):
            capacity = sum(number(row['capacity']) for row in power)
            if watts <= capacity:
                samples[stamps['power']]['poe'] = round(100*watts/capacity, 2)
    maker, _, kind = identify(description + ' ' + name)
    ports, indexes, counters = interfaces(tables, stamps, previous, required,
        alta_ap=bool(alta_radios) or (maker == 'Alta Labs' and kind == 'wifi'),
        alta_switch=maker == 'Alta Labs' and kind == 'switch')
    if ports:
        stamp = stamps['interfaces']
        down = sum(1 for p in ports if p['required'] and not p['up'])
        if required and (down or set(required).issubset(indexes.values())):
            samples[stamp]['ports_down'] = down
        if all(p['errors'] is not None for p in ports):
            samples[stamp]['port_errors'] = round(sum(p['errors'] for p in ports), 2)
        traffic_stamp = min(row['time'] for row in counters.values())
        if all('load' in p for p in ports):
            samples[traffic_stamp]['load'] = max(p['load'] for p in ports)
        if all('in_bps' in p for p in ports):
            for direction in ('in', 'out'):
                samples[traffic_stamp][direction] = sum(p[direction+'_bps'] for p in ports)
    learned = defaultdict(set)
    links = list(neighbors(tables, indexes, learned)) if kind != 'wifi' and (kind == 'switch' or power or tables.get('bridge')) else []
    for _, peer in links:
        if peer.get('name'):
            for port in ports:
                if port['port'] == peer['port']:
                    port['peer'] = peer['name']
    station_rows = tables.get('alta_stations', {})
    stations = []
    if station_rows:
        stations, counters['_stations'] = station_readings(
            station_rows, stamps['alta_stations'], previous.get('_stations', {}))
    report = {'ip': device['ip'], 'name': name, 'description': description, 'firmware': firmware,
              'stations':stations, 'forwarding':{name:sorted(macs) for name,macs in learned.items()},
              'radio_stamp':stamps.get('alta_radio') or stamps.get('radios'),
              'station_stamp':stamps.get('alta_stations'),
              'direct':{mac:link for mac,link in links if link['via']=='LLDP'},
              'temperature':samples.get(stamps.get('alta_temp'),{}).get('temperature'),
              'poe_w':samples.get(stamps.get('power'),{}).get('poe_w'),
              'ports': ports, 'port_stamp': stamps.get('interfaces'), 'radios': radios, 'capacity': capacity,
              'stamp': max(stamps.values(), default=0), 'expires': min(stamps.values(), default=now) + TTL}
    if len(aps)==1:
        report['instant_ap'] = True
    # A product label entered by a user must never enable SSH. Require a live sysDescr.
    if alta_radios and re.match(r'(?i)^Alta(?: Labs)?\s+AP\d+\b', clean(system.get('description'))):
        report['alta_rf'] = True
    match = re.match(r'(?i)^Alta(?: Labs)?\s+(S\d+-POE)\b', clean(system.get('description')))
    if match and match[1].upper() in alta_poe.MODELS and kind == 'switch':
        model = match[1].upper()
        count, budget = alta_poe.MODELS[model]
        report.update(poe_model=model, poe_count=count, capacity=capacity or budget)
        for p in ports:
            if 1 <= p.get('slot', 0) <= count:
                p['poe_slot'] = p['slot']
    return report, counters, links, samples


def radio_quality(radios, stations, minimum):
    """Associate measured stations only when one radio matches their frequency."""
    groups = defaultdict(list)
    for station in stations:
        mhz = station.get('mhz') or 0
        freq = 2.4 if 2400 <= mhz < 2500 else 5 if 4900 <= mhz < 5925 else 6 if 5925 <= mhz <= 7125 else None
        if freq:
            groups[freq].append(station)
    bands = [r.get('band') for r in radios]
    for r in radios:
        band = r.get('band')
        group = groups[band] if band and bands.count(band) == 1 else []
        signals = [w['signal'] for w in group if w.get('signal') is not None]
        frequencies = {w['mhz'] for w in group}
        drops = [w['drops_ps'] for w in group if w.get('drops_ps') is not None]
        yield {**r, 'busy':r.get('load') is not None and r['load'] >= BUSY_CHANNEL,
               'mhz':next(iter(frequencies)) if len(frequencies)==1 else None,
               'measured':len(signals), 'median':median(signals) if signals else None,
               'weak':sum(v < minimum for v in signals) if signals and minimum is not None else None,
               'drops_ps':round(sum(drops), 2) if drops and len(drops)==len(group) else None}


def aruba_capabilities(device, item, report):
    """Describe fresh local evidence. Product family does not imply a management mode."""
    ports, radios = item['ports'], item['radios']
    family = device.get('aruba_family') or aruba_family(item['model'] or '')
    if report.get('instant_ap'):
        family = 'Instant'
    features = {}
    for key, column in [('ports','up'), ('admin','admin_state'), ('traffic','in_bps'),
                        ('poe','poe_state'), ('poeAdmin','poe_enabled'), ('watts','watts')]:
        if any(p.get(column) is not None for p in ports):
            features[key] = 'SNMP'
    for key, column in [('channels','channel'), ('utilization','load'), ('clients','clients'), ('noise','noise_dbm')]:
        if any(r.get(column) not in (None,'') for r in radios):
            features[key] = 'SNMP'
    if item['poe_w'] is not None:
        features['total'] = 'SNMP'
    if report.get('direct'):
        features['neighbors'] = 'LLDP'
    if report.get('forwarding'):
        features['forwarding'] = 'FDB'
    return {'family':family, 'features':features, 'read_only':True,
            'snmp':bool(report.get('stamp')), 'identity':device.get('field_sources',{}).get('model',''),
            'cloud_snmp':family=='Instant On' and item['model'] in ('1840','1940','1960')}


def network_overview(devices, monitor, now, labels, vendor, limits=None):
    """Join only fresh observations by MAC. A forwarding path does not imply a direct cable."""
    equipment, clients = [], {}
    inventory = dict(labels)
    for d in devices:
        if d.get('mac') and not d.get('identity_changed') and not d.get('video_conflict'):
            inventory[d['mac']] = {**inventory.get(d['mac'], {}), 'ip':d['ip'],
                                   'name':d.get('name') if d.get('name') != d['ip'] else d.get('hostname', '')}

    def client(mac):
        if mac not in clients:
            known = inventory.get(mac, {})
            company = clean(known.get('vendor')) or vendor(mac)
            clients[mac] = {'mac':mac, 'name':clean(known.get('name')), 'ip':known.get('ip', ''),
                            'vendor':'' if company in ('Private / Randomized','IEEE Registration Authority') else company,
                            'paths':[], 'wifi':[]}
        return clients[mac]

    for d in devices:
        if d.get('identity_changed') or d.get('video_conflict'):
            continue
        r = monitor.report(d,now) if d.get('status') != 'offline' else {}
        kind = d.get('device_type')
        if kind not in ('switch','wifi'):
            kind = 'wifi' if r.get('radios') or r.get('stations') else 'switch' if r.get('ports') else ''
        if not kind:
            continue
        item = {key:d.get(key,'') for key in ('id','ip','mac','name','model','status')}
        item['limits'] = {k:(limits or {}).get(d['id'],{}).get(k,FIELDS[k]['limit'])
                          for k in ('rssi','temperature','load','poe')}
        item.update(kind=kind, firmware=r.get('firmware') or d.get('firmware',''), stamp=r.get('stamp'),
                    radio_stamp=r.get('radio_stamp'), station_stamp=r.get('station_stamp'),
                    ports=r.get('ports',[]), temperature=r.get('temperature'),
                    capacity=r.get('capacity'), poe_w=r.get('poe_w'))
        item['radios'] = list(radio_quality(r.get('radios',[]), r.get('stations',[]), item['limits']['rssi']))
        if d.get('network_vendor')=='Aruba' or brand(d.get('manufacturer') or d.get('vendor') or '')=='Aruba':
            item['aruba'] = aruba_capabilities(d,item,r)
        if alta_poe.eligible(d, r.get('poe_model')):
            item.update({k:r.get(k) for k in ('poe_model','poe_count','poe_status','poe_stamp')})
        equipment.append(item)
        live = {p['port'] for p in item['ports'] if p['up']}
        for mac, link in r.get('direct',{}).items():
            if link['port'] in live:
                target = client(mac)
                target['paths'].append({'switch':d['id'],'port':link['port'],'via':'LLDP'})
                target['name'] = target['name'] or link.get('name','')
        for port, macs in r.get('forwarding',{}).items():
            if port not in live:
                continue
            for mac in macs:
                if mac != item['mac'] and r.get('direct',{}).get(mac,{}).get('port') != port:
                    client(mac)['paths'].append({'switch':d['id'],'port':port,'via':'FDB'})
        for station in r.get('stations',[]):
            target = client(station['mac'])
            if not target['ip']:
                target['ip'] = station['ip']
            minimum = item['limits']['rssi']
            weak = minimum is not None and station['signal'] is not None and station['signal'] < minimum
            target['wifi'].append({'ap':d['id'], 'weak':weak,
                                   **{k:v for k,v in station.items() if k not in ('ip','mac')}})
    switches = {s['id']:s for s in equipment if s['kind']=='switch'}
    mac_counts = Counter(d['mac'] for d in equipment)
    direct_counts = Counter((path['switch'],path['port']) for c in clients.values()
                            for path in c['paths'] if path['via']=='LLDP')
    for ap in equipment:
        if ap['kind'] != 'wifi' or not ap.get('mac'):
            continue
        paths = clients.get(ap['mac'], {}).get('paths', [])
        direct = [p for p in paths if p['via']=='LLDP']
        if len(direct or paths) == 1:
            ap['route'] = (direct or paths)[0]
        if len(direct)==1 and 'aruba' in ap:
            route = direct[0]
            switch = switches.get(route['switch'])
            if not switch or mac_counts[ap['mac']]!=1:
                continue
            matches = [p for p in switch['ports'] if p['port']==route['port'] and p['up']]
            if len(matches)!=1 or direct_counts[route['switch'],route['port']]!=1:
                continue
            port = matches[0]
            # Keep switch counters separate from AP radio and interface measurements.
            ap['aruba']['uplink'] = {key:port[key] for key in
                ('speed_bps','in_bps','out_bps','poe_state','watts') if port.get(key) is not None}
            for key, column in [('traffic','in_bps'),('poe','poe_state'),('watts','watts')]:
                if port.get(column) is not None:
                    ap['aruba']['features'].setdefault(key,'LLDP')
    return {'equipment':equipment, 'clients':list(clients.values()), 'stamp':now, 'busy_channel':BUSY_CHANNEL}


class NetworkMonitor:
    """Per-engine, short-lived readings. Credentials and raw walks stay in Zabbix."""
    def __init__(self):
        self.generation = 0
        self.reports = {}
        self.counters = {}
        self.links = {}
        self.alta_hints = {}

    def check_alta(self, devices, core, focus=''):
        """Admin discovery only. Cache positive and negative hints for the observed IP/MAC pair."""
        now = time.monotonic()
        cached = {k:v for k,v in self.alta_hints.items() if v[0] > now}
        pending = {}
        for d in devices:
            ip = d['ip']
            if ((focus and d.get('id') != focus) or d.get('identity') != 'local_neighbor'
                    or d.get('identity_changed') or d.get('video_conflict') or d.get('video_protocol')
                    or d.get('local_host') or not d.get('mac') or d.get('model')
                    or (d.get('manufacturer') and brand(d['manufacturer']) != 'Alta Labs')
                    or brand(d.get('vendor', '')) != 'Alta Labs' or not local_address(ip) or ':' in ip
                    or (ip, d['mac']) in cached or d.get('device_type') not in ('', 'network', None)):
                continue
            pending[ip] = d
            if len(pending) >= 64:
                break

        def lookup(ip):
            d = pending[ip]
            name = d.get('hostname') or reverse_name(ip, core)
            kind = identify(name, d['vendor'])[2]
            hotspot = (not kind and not d.get('device_type') and
                       not re.search(r'\b(?:route[- ]?10|control|gateway|router)\b', name, re.I) and alta_hotspot(ip))
            return now + 300, name, hotspot

        for ip, result in local_lookups(pending, lookup).items():
            cached[ip, pending[ip]['mac']] = result
        self.alta_hints = cached

    def forget(self, host, ip):
        self.generation += 1
        self.reports.pop((host, ip), None)
        self.counters.pop((host, ip), None)
        self.links = {mac: link for mac, link in self.links.items() if link['switch'] != ip}

    def refresh(self, devices, items, now, profiles, manual, power=None):
        reports, counters, observations, rows = {}, {}, defaultdict(list), []
        for host, group in items.items():
            device = devices.get(host)
            if not device or device.get('identity_changed') or device.get('status') in ('paused', 'maintenance'):
                continue
            key = (host, device['ip'])
            required = profiles.get(host, {}).get('required_ports', [])
            report, counters[key], links, samples = decode(device, group, now, self.counters.get(key, {}), required)
            reading = (power or {}).get(host)
            values = alta_poe.merge(report, reading)
            if values:
                samples[reading['stamp']].update(values)
            reports[key] = report
            for mac, link in links:
                observations[mac].append({**link, 'switch': device['ip'], 'expires': report['expires']})
            for stamp, values in samples.items():
                selected = {k:v for k,v in values.items() if k not in manual[host] and 0 <= v <= 1e15}
                if selected:
                    rows.append({'id': host, 'stamp': stamp, 'values': selected})
        unique = {}
        for mac, choices in observations.items():
            direct = [p for p in choices if p['via'] == 'LLDP']
            candidates = direct or choices
            if len(candidates) == 1:
                unique[mac] = candidates[0]
        self.reports, self.counters, self.links = reports, counters, unique
        return rows

    def report(self, device, now):
        data = self.reports.get((device.get('id'), device['ip']))
        if data and not device.get('identity_changed') and device.get('status') not in ('paused', 'maintenance'):
            if data['stamp'] and data['stamp'] <= now <= data['expires']:
                return data
        return {}

    def enrich(self, device, stale=False):
        if stale:
            return enrich_network(device)
        hotspot = False
        hint = self.alta_hints.get((device['ip'], device.get('mac')))
        if (hint and hint[0] > time.monotonic() and device.get('identity') == 'local_neighbor'
                and not device.get('identity_changed') and not device.get('video_conflict')):
            _, name, hotspot = hint
            if name and not device.get('hostname'):
                device['hostname'] = name
                device['field_sources']['hostname'] = 'discovery_dns'
                if 'discovery_dns' not in device['identity_sources']:
                    device['identity_sources'].append('discovery_dns')
                if not device.get('suggested_name'):
                    device['suggested_name'] = name
        now = int(time.time())
        link = self.links.get(device.get('mac'))
        return enrich_network(device, self.report(device, now), link if link and link['expires'] >= now else None,
                              hotspot=hotspot)

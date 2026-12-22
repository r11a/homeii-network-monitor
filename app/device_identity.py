"""Passive device identification. The operator's label is never evidence."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
import hashlib
import ipaddress
import socket
import re
import time

from .local_host import local_host


def mac_address(value):
    text = re.sub('[:-]', '', str(value)).lower()
    if not re.fullmatch('[0-9a-f]{12}', text) or not int(text, 16) or int(text[:2], 16) & 1:
        return ''
    return ':'.join(text[n:n+2] for n in range(0, 12, 2))


def clean(value):
    if not isinstance(value, str):
        return ''
    value = ' '.join(value.split())[:128]
    if value.casefold() in ('-', 'unknown', 'n/a', 'none', 'unavailable', 'not specified', 'default string'):
        return ''
    return value


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def neighbors(core):
    rows = {}
    for row in core.read_proc_arp():
        ip, mac = row['ip'], mac_address(row['mac'])
        if not mac:
            continue
        if ip in rows and rows[ip].get('mac') != mac:
            rows[ip] = {}
        else:
            rows[ip] = {**row, 'mac': mac}
    # Proxy ARP or conflicting observations must not project one identity onto many devices.
    counts = Counter(r.get('mac') for r in rows.values())
    host = local_host()
    local_mac = mac_address(host.get('mac'))
    result = {ip: r for ip, r in rows.items() if r and counts[r['mac']] == 1 and r['mac'] != local_mac}
    if host and local_mac:
        result[host['ip']] = {**host, 'mac':local_mac}
    return result


_resolvers = ThreadPoolExecutor(max_workers=8, thread_name_prefix='inventory-dns')


def reverse_name(ip, core):
    try:
        return clean(core.short_hostname(socket.gethostbyaddr(ip)[0]))
    except (OSError, UnicodeError):
        return ''


def local_lookups(addresses, lookup):
    pending = {_resolvers.submit(lookup, ip): ip for ip in addresses}
    done, remaining = wait(pending, timeout=2)
    for task in remaining:
        task.cancel()
    return {pending[t]: t.result() for t in done if t.result()}


def refresh_names(devices, core, focus=''):
    """Bound a manual refresh to monitored local neighbors and the system resolver."""
    local = neighbors(core)
    addresses = []
    for device in devices:
        ip = device.get('ip', '')
        if (focus and device['id'] != focus) or ip not in local:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if local.get(ip, {}).get('local_host') or addr.version != 4 or not addr.is_private or addr.is_loopback or addr.is_link_local:
            continue
        addresses.append(ip)
        if len(addresses) >= 256:
            break
    return local_lookups(addresses, lambda ip: reverse_name(ip, core))


def targets(rows):
    return {fingerprint(r['mac']): fingerprint(ip) for ip, r in list(rows.items())[:4096]}


class RegistryHints:
    """Short-lived evidence per engine. No registry export on disk."""
    def __init__(self):
        self.clear()

    def clear(self):
        self.batch = (0, {})
        self.dns = (0, {})

    def remember_names(self, proposals):
        self.dns = (time.monotonic() + 600, {
            (d['ip'], d['mac']): d['hostname'] for d in proposals if d['hostname']
        })

    def lookup(self, addresses, core):
        rows = neighbors(core)
        expires, names = self.dns
        hints = self.current()
        result = []
        for ip in addresses:
            mac = rows.get(ip, {}).get('mac', '')
            dns = names.get((ip, mac), '') if expires > time.monotonic() else ''
            result.append(resolve({'ip': ip, 'name': ip, 'hostname': dns}, core, rows, hints))
        return result

    def sync_state(self):
        expires, data = self.batch
        if not expires:
            return 'missing'
        if expires <= time.monotonic():
            return 'expired'
        return 'matched' if data else 'empty'

    def current(self):
        expires, data = self.batch
        return data if expires > time.monotonic() else {}

    def accept(self, records, rows):
        if not isinstance(records, dict) or len(records) > 4096:
            raise ValueError
        allowed = targets(rows)
        accepted = {}
        for key, record in records.items():
            if not isinstance(record, dict) or record.get('via') not in ('mac', 'ip'):
                raise ValueError
            if key not in allowed or record.get('address') != allowed[key]:
                continue
            fields = ('name', 'manufacturer', 'model','firmware','serial','provider') if record['via'] == 'mac' else ('name',)
            values = {k: clean(record.get(k)) for k in fields}
            if any(values.values()):
                accepted[key] = {**values, 'via': record['via'], 'address': allowed[key]}
        self.batch = (time.monotonic() + 660, accepted)
        return len(accepted)


# A network adapter vendor is only a review hint. Never use it as a product name.
TYPES = {
    'recorder': ('מקליטים', r'\b[dnxh]vr|recorder|מקליט|\bds-[789]\d{3}[nih]'),
    'intercom': ('אינטרקום', r'intercom|doorbell|door.station|אינטרקום|פעמון'),
    'access': ('בקרת כניסה', r'access.control|card.reader|בקרת כניסה|קודן'),
    'alarm': ('אזעקות', r'alarm.panel|intruder.alarm|אזעקה'),
    'ups': ('אל פסק', r'\bups\b|smart-ups|אל[־ -]?פסק'),
    'audio': ('שמע', r'\bsonos\b|soundbar|smart.speaker|רמקול'),
    'media': ('מדיה וציוד היקפי', r'chromecast|apple[ -]?tv|streamer|סטרימר'),
    'voip': ('טלפוניה', r'\b(?:ip|sip)[ -]?phone|voip|טלפון קווי'),
    'hvac': ('מיזוג אוויר', r'\bhvac\b|air.conditioner|מזגן'),
    'controller': ('בקרים', r'\bplc\b|home[ -]?assistant|\bhaos\b|knx.gateway'),
    'camera': ('מצלמות', r'\b(?:ip[- ]?)?cam(?:era)?(?:\d|\b)|\b(?:ds-2[cdf]|dh-ipc|ipc[-_ ]?[a-z]*\d|axis [mpqf]\d{4}|di-\d{3,4}ip|ptz\b|cctv\b)|מצלמ'),
    'wifi': ('נקודות גישה', r'access[ -]point|\b(?:uap|wap|ap)(?:\d|\b)|\bu[67][ -]?(?:pro|lite|lr|mesh|plus)\b|\beap\d{3}\b|נקודת גישה'),
    'switch': ('מתגים', r'\bswitch(?:es|\d|\b)|\b(?:usw|us|tl-sg)-?\d{1,4}\b|\busw[- ](?:pro|lite|flex|enterprise)|מתג'),
    'network': ('תקשורת', r'router|gateway|firewall|\b(?:udm|usg|uxg|fortigate)\b|נתב'),
    'storage': ('אחסון', r'\bnas\b|diskstation|rackstation|\b[dr]s\d{3,4}(?:xs|j|play|slim|\+|\b)|אחסון'),
    'server': ('שרתים', r'server|proxmox|שרת'),
    'printer': ('מדפסות', r'printer|laserjet|officejet|deskjet|ecotank|מדפס'),
    'iot': ('בית חכם', r'esphome|shelly|sonoff|tasmota|zigbee|\biot\b|smart.home|חיישן|בית חכם'),
    'computer': ('מחשבים', r'desktop|laptop|macbook|מחשב'),
    'mobile': ('טלפונים', r'iphone|smartphone|טלפון'),
    'tablet': ('טאבלטים', r'ipad|tablet|טאבלט'),
    'tv': ('טלוויזיות', r'\btv\b|bravia|smarttv|טלוויזי'),
}


def category_hint(clues, vendor):
    text = clues.replace('_', ' ')
    for kind, (group, pattern) in TYPES.items():
        if re.search(pattern, text, re.I):
            return kind, group, ''
    for pattern, kind in [(r'espressif|shelly|sonoff', 'iot'), (r'mikrotik|ubiquiti|cisco', 'network'),
                          (r'hikvision|dahua|reolink|\baxis(?: communications)?\b|\bprovision[- ]?isr\b', 'camera'), (r'synology|qnap', 'server')]:
        if re.search(pattern, vendor, re.I):
            return '', '', TYPES[kind][0]
    return '', '', ''


def reported_kind(value):
    """An explicit equipment type takes precedence over incidental words in a hostname."""
    label = clean(value).casefold()
    if not label:
        return ''
    for key, (group, _) in TYPES.items():
        if label in (key, group.casefold()):
            return key
    return category_hint(label, '')[0]


def default_group(groups):
    return not groups or (len(groups)==1 and groups[0].strip().casefold() in {
        'homeii', 'לזיהוי', 'ללא קטגוריה', 'לא מזוהה', 'unknown', 'unidentified', 'ungrouped', 'uncategorized'
    })


def equipment_links(devices):
    """Resolve reported references across the entire site, never a filtered page."""
    lookup = {}
    hosts = {d['id']: d for d in devices}
    for d in devices:
        for value in {clean(d.get(field)).casefold() for field in ('name','ip','hostname','reported_name','mac')} - {''}:
            lookup[value] = d if value not in lookup else None
    links = {}
    for d in devices:
        if d.get('video_conflict') or d.get('identity_changed') or not d.get('mac'):
            continue
        for field in ('switch', 'recorder'):
            ref = clean(d.get(field)).casefold()
            approved = field == 'switch' and not ref and d.get('parent') and d.get('confirmed_port')
            if not ref and not approved:
                continue
            target = hosts.get(d['parent']) if approved else lookup.get(ref)
            if not target or target is d or target.get('identity_changed') or target.get('video_conflict'):
                continue
            kind = target.get('device_type')
            if (field == 'switch' and kind in ('camera','recorder')) or (field == 'recorder' and kind in ('switch','camera')):
                continue
            if field == 'switch':
                if d.get('parent') and d['parent'] != target['id']:
                    continue
                cursor = target
                seen = {d['id']}
                while cursor and cursor['id'] not in seen:
                    seen.add(cursor['id'])
                    cursor = hosts.get(cursor.get('parent'))
                if cursor:
                    continue
            links.setdefault(d['id'], {})[field] = {
                'id':target['id'], 'name':target['name'], 'ip':target['ip'], 'status':target['status'],
                'port':approved or d.get('port' if field=='switch' else 'channel', ''),
            }
    return links


def confidence(d):
    """Strength of the identity match, not a probability of the inferred product type."""
    if d.get('identity_changed') or d.get('video_conflict'):
        return 'conflict'
    sources = set(d.get('field_sources', {}).values())
    if d.get('local_host'):
        return 'matched'
    if d.get('mac') and ('ha_mac' in sources or d.get('video_protocol') or
                          ('zabbix' in sources and d.get('identity') == 'local_neighbor')):
        return 'matched'
    if d.get('mac') or d.get('hostname') or 'zabbix' in sources:
        return 'partial'
    return 'address'


def proposal(d):
    changes = {}
    candidate = ''
    conflict = bool(d.get('video_conflict') or d['identity_changed'])
    if d.get('managed') and not conflict:
        if d['name'] == d['ip'] and d['suggested_name']:
            changes['name'] = d['suggested_name']
        if default_group(d['groups']) and not d.get('category_override'):
            candidate = d['suggested_group'] or d['review_group']
            if d['suggested_group']:
                changes['group'] = candidate
    # An existing category is only reconsidered by the operator, never bulk-replaced.
    clue = {} if conflict else d.get('video_hint', {})
    alternative = '' if conflict else d['suggested_group'] or clue.get('group') or d['review_group']
    if alternative in d['groups'] or alternative == candidate:
        alternative = ''
    sources = set(d['field_sources'].values())
    source = ', '.join(label for label, present in [
        ('SNMP', 'SNMP' in sources), ('LLDP', 'LLDP' in sources), ('FDB', 'FDB' in sources),
        ('HA', sources & {'ha_mac','ha_ip'}), ('Home Assistant · Host', d.get('local_host')),
        ('DNS', d['hostname'] and not d.get('local_host')),
        ('Zabbix', 'zabbix' in sources), ('HOMEii', 'manual' in sources), ('MAC', d['vendor'])] if present)
    return {**{k:d[k] for k in ('id','ip','name','mac','groups','manufacturer','vendor','model','identity_changed')},
            'confidence':confidence(d), 'changes':changes, 'candidate':candidate, 'source':', '.join(filter(None,[source,*d.get('video_sources',[])])),
            'conflict':conflict, 'uncategorized':default_group(d['groups']),
            'alternative':alternative, 'estimated':not bool(d['suggested_group']),
            'video_hint':clue,
            'reported':d.get('suggested_name','') if not conflict else '',
            'inferred_maker':bool(d.get('manufacturer_inferred'))}


def resolve(device, core, rows, hints, learned=None):
    ip = device['ip']
    row = rows.get(ip, {})
    inventory = device.get('equipment') or {}
    observed = row.get('mac', '')
    recorded = mac_address(inventory.get('macaddress_a')) or mac_address(device.get('registered_mac'))
    # A learned binding can flag a replacement, but is not proof of the current identity.
    expected = recorded or (learned or {}).get((device.get('id'), ip))
    changed = bool(observed and expected and observed != expected)
    mac = observed or recorded
    hint = hints.get(fingerprint(observed), {}) if observed and hints else {}
    if hint and hint.get('address') != fingerprint(ip):
        hint = {}
    if changed:
        inventory = {}
    dns = '' if changed else clean(device.get('hostname'))
    if 'id' not in device and 'hostname' not in device:
        dns = clean(device.get('name'))
    if dns == ip:
        dns = ''
    vendor = row.get('vendor', '') if observed else (core.vendor_from_mac(mac) if mac else '')
    private = bool(mac and core.is_local_admin_mac(mac))
    if private or vendor in ('Private / Randomized', 'IEEE Registration Authority'):
        vendor = ''
    sources = {}
    values = {}
    # Never combine competing manufacturers into one apparent model.
    maker = clean(inventory.get('vendor')).casefold()
    other = hint.get('manufacturer', '').casefold()
    conflict = bool(maker and other and maker != other)
    if hint.get('model') and clean(inventory.get('model')) and clean(inventory.get('model')).casefold() != hint['model'].casefold():
        conflict = True
    if conflict:
        hint = {}
    for key, field in (('reported_name', 'name'), ('manufacturer', 'vendor'), ('model', 'model')):
        value = clean(inventory.get(field))
        source = 'zabbix'
        if not value:
            value = hint.get('name' if field == 'name' else key, '')
            source = 'ha_' + hint.get('via', '')
        if value and value != ip:
            values[key], sources[key] = value, source
        else:
            values[key] = ''
    for key in ('serial','firmware','provider'):
        if hint.get(key):
            values[key]=hint[key]
            sources[key]='ha_mac'
    if dns:
        sources['hostname'] = 'interface_dns' if 'id' in device else 'discovery_dns'
    label = values['reported_name']
    # IP evidence is useful for review, never a persistent automatic rename.
    suggestion = (label if sources.get('reported_name') != 'ha_ip' else '') or dns
    clues = ' '.join([clean(inventory.get('type')), label, values['model'], dns]).strip()
    trusted = ' '.join([clean(inventory.get('type')), values['model'], suggestion, dns])
    kind, group, weak = category_hint(trusted, values['manufacturer'] or vendor)
    declared = reported_kind(inventory.get('type'))
    if declared:
        kind, group, weak = declared, TYPES[declared][0], ''
    category = kind or (core.auto_category(clues, '') if clues else '')
    result = {**device, **values, 'hostname': dns, 'mac': mac, 'vendor': vendor, 'private_mac': private,
              'suggested_name': suggestion, 'identity_changed': changed, 'field_sources': sources,
              'identity': 'local_neighbor' if observed else 'inventory' if recorded else 'address_only',
              'identity_sources': list(dict.fromkeys(sources.values())) + (['local_arp'] if observed else []),
              'suggested_group': '' if changed else group, 'review_group': weak,
              'device_type': category, 'type_inferred': bool(category)}
    result.pop('equipment', None)
    result.pop('registered_mac', None)
    if row.get('local_host') and not changed:
        for key in ('hostname','reported_name','platform','machine','manufacturer','model'):
            if row.get(key):
                result[key] = row[key]
                result['field_sources'][key] = 'host'
        result.update(local_host=True, identity='host', identity_sources=['host'],
                      suggested_name=row['reported_name'], device_type='server',
                      suggested_group=TYPES['server'][0], review_group='', type_inferred=False)
    elif conflict:
        result.update(video_conflict=True, suggested_name='', suggested_group='', review_group='')
    return result


def display_identity(device):
    device['confidence'] = confidence(device)
    # Operator corrections are for display/search, never evidence for hardware matching.
    if not device.get('identity_changed'):
        for key, value in device.get('manual_identity', {}).items():
            if key in ('manufacturer', 'model') and value:
                device[key] = value
                device['field_sources'][key] = 'manual'
                if key == 'manufacturer':
                    device.pop('manufacturer_inferred', None)
    return device


def discovery_identity(result, core, hints=None, learned=None):
    rows = neighbors(core)
    return {**result, 'devices': [resolve(d, core, rows, hints or {}, learned) for d in result['devices']]}

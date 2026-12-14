"""Passive device identification. The operator's label is never evidence."""
from collections import Counter
import hashlib
import re
import time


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
    return {ip: r for ip, r in rows.items() if r and counts[r['mac']] == 1}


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
    'controller': ('בקרים', r'\bplc\b|home[ -]?assistant|knx.gateway'),
    'camera': ('מצלמות', r'\b(?:ip[- ]?)?cam(?:era)?(?:\d|\b)|\bds-2cd|מצלמ'),
    'wifi': ('נקודות גישה', r'access[ -]point|\b(?:uap|wap|ap)(?:\d|\b)|\bu[67][ -]?(?:pro|lite|lr)\b|נקודת גישה'),
    'switch': ('מתגים', r'\bswitch(?:\d|\b)|מתג'),
    'network': ('תקשורת', r'router|gateway|firewall|נתב'),
    'server': ('שרתים', r'\bnas\b|server|proxmox|שרת'),
    'printer': ('מדפסות', r'printer|laserjet|officejet|deskjet|ecotank|מדפס'),
    'iot': ('בית חכם', r'esphome|shelly|sonoff|tasmota|zigbee|חיישן|בית חכם'),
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
                          (r'hikvision|dahua|reolink', 'camera'), (r'synology|qnap', 'server')]:
        if re.search(pattern, vendor, re.I):
            return '', '', TYPES[kind][0]
    return '', '', ''


def default_group(groups):
    return not groups or (len(groups)==1 and groups[0].strip().casefold() in {
        'homeii', 'לזיהוי', 'ללא קטגוריה', 'לא מזוהה', 'unknown', 'unidentified', 'ungrouped', 'uncategorized'
    })


def proposal(d):
    changes = {}
    candidate = ''
    conflict = bool(d.get('video_conflict') or d['identity_changed'])
    if d.get('managed') and not conflict:
        if d['name'] == d['ip'] and d['suggested_name']:
            changes['name'] = d['suggested_name']
        if default_group(d['groups']):
            candidate = d['suggested_group'] or d['review_group']
            if d['suggested_group']:
                changes['group'] = candidate
    sources = set(d['field_sources'].values())
    source = ', '.join(label for label, present in [
        ('HA', sources & {'ha_mac','ha_ip'}), ('DNS', d['hostname']),
        ('Zabbix', 'zabbix' in sources), ('MAC', d['vendor'])] if present)
    return {**{k:d[k] for k in ('id','ip','name','mac','groups','manufacturer','vendor','model','identity_changed')},
            'changes':changes, 'candidate':candidate, 'source':', '.join(filter(None,[source,*d.get('video_sources',[])])),
            'conflict':conflict, 'uncategorized':default_group(d['groups']),
            'inferred_maker':bool(d.get('manufacturer_inferred'))}


def resolve(device, core, rows, hints):
    ip = device['ip']
    row = rows.get(ip, {})
    inventory = device.get('equipment') or {}
    observed = row.get('mac', '')
    recorded = mac_address(inventory.get('macaddress_a')) or mac_address(device.get('registered_mac'))
    changed = bool(observed and recorded and observed != recorded)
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
    if maker and other and maker != other:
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
    category = kind or (core.auto_category(clues, '') if clues else '')
    result = {**device, **values, 'hostname': dns, 'mac': mac, 'vendor': vendor, 'private_mac': private,
              'suggested_name': suggestion, 'identity_changed': changed, 'field_sources': sources,
              'identity': 'local_neighbor' if observed else 'inventory' if recorded else 'address_only',
              'identity_sources': list(dict.fromkeys(sources.values())) + (['local_arp'] if observed else []),
              'suggested_group': '' if changed else group, 'review_group': weak,
              'device_type': category, 'type_inferred': bool(category)}
    result.pop('equipment', None)
    result.pop('registered_mac', None)
    return result


def discovery_identity(result, core, hints=None):
    rows = neighbors(core)
    return {**result, 'devices': [resolve(d, core, rows, hints or {}) for d in result['devices']]}

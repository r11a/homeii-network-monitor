"""Read approved equipment exports locally. Store only allowlisted metadata keyed by MAC."""

from collections import Counter
import csv
import io
import ipaddress
import json
import os
import re
import time

from .device_identity import TYPES, category_hint, clean, mac_address, reported_kind
from .zabbix import EngineError

SOURCES = {
    'hikvision': 'SADP / HiTools',
    'dahua': 'ConfigTool',
    'axis': 'AXIS Device Manager',
    'provision': 'Provision-ISR IP Manager',
    'uniview': 'EZTools',
    'onvif': 'ONVIF',
    'unifi': 'UniFi',
    'omada': 'Omada',
    'frigate': 'Frigate',
    'vms': 'VMS / NVR',
    'vapix': 'VAPIX',
    'snmp': 'SNMP',
}
ALIASES = {
    'mac': 'mac macaddress physicaladdress ethernetaddress hwaddr',
    'ip': 'ip address ipaddress ipv4address ipv4 deviceip hostaddress',
    'name': 'name devicename displayname alias hostname cameraname friendlyname',
    'manufacturer': 'brand vendor manufacturer make',
    'model': 'model productname modelname devicemodel productmodel modelnumber',
    'type': 'type devicetype producttype deviceclass category kind',
    'serial': 'sn serial serialnumber deviceserialno deviceserialnumber serialno',
    'firmware': 'firmware firmwareversion version softwareversion axisos axisosversion',
    'shape': 'shape formfactor cameratype housing',
    'resolution': 'resolution maxresolution videoresolution',
    'recorder': 'recorder recordername nvr nvrname recorderip',
    'switch': 'switch switchname uplinkswitch switchip',
    'port': 'switchport uplinkport interface ethernetport',
    'poe': 'poe poweroverethernet',
    'channel': 'channel channelnumber',
}
BRANDS = {
    'hikvision': 'Hikvision',
    'dahua': 'Dahua',
    'axis': 'AXIS',
    'provision': 'Provision-ISR',
    'uniview': 'Uniview',
}
SHAPES = {
    'ptz': 'PTZ',
    'turret': 'Turret',
    'eyeball': 'Turret',
    'bullet': 'Bullet',
    'dome': 'Dome',
    'fisheye': 'Fisheye',
    'כיפה': 'Dome',
    'צינור': 'Bullet',
}


def video_type(info):
    text = ' '.join(info.get(k, '') for k in ('type', 'model', 'shape')).lower()
    if re.search(r'\b(?:[ndxh]vr|recorder)|מקליט', text):
        return 'recorder'
    if re.search(r'intercom|doorbell|door station|אינטרקום', text):
        return 'intercom'
    if re.search(
        r'\b(?:ipc|ipcam|camera|ptz|dome|bullet|turret|ds-2[cdf]|dh-ipc|fisheye)|מצלמ|\baxis [mpqf]\d{4}-',
        text,
    ):
        return 'camera'
    if 'provision' in info.get('manufacturer', '').lower() and re.search(r'\bdi-\d{3,4}ip', text):
        return 'camera'
    if 'axis' in info.get('manufacturer', '').lower() and re.search(r'\b[mpq]\d{4}-', text):
        return 'camera'
    return ''


def records(text):
    if not isinstance(text, str) or len(text.encode()) > 1048576:
        raise ValueError
    text = text.lstrip('\ufeff \n\r\t')
    if text.startswith(('[', '{')):
        rows = json.loads(text)
        if isinstance(rows, dict):
            rows = next(
                (
                    v
                    for k, v in rows.items()
                    if k.lower() in ('devices', 'items', 'cameras', 'data') and isinstance(v, list)
                ),
                [rows],
            )
        return rows
    line = text.splitlines()[0]
    return csv.DictReader(io.StringIO(text), delimiter=max(',;\t', key=line.count), strict=True)


def reference_rows(text):
    """Strict reference format. Never infer missing expected values from detection rules."""
    columns = {'mac', 'name', 'category', 'manufacturer', 'model'}
    reference = {}
    try:
        reader = records(text)
        if not isinstance(reader, csv.DictReader) or len(reader.fieldnames or []) != len(columns):
            raise ValueError
        for row in reader:
            if len(reference) >= 500 or None in row or any(not v or len(v) > 128 for v in row.values()):
                raise ValueError
            fields = {key.strip().casefold(): clean(value) for key, value in row.items()}
            if set(fields) != columns or not all(fields.values()):
                raise ValueError
            mac = mac_address(fields.pop('mac').replace('.', ''))
            if not mac or mac in reference:
                raise ValueError
            reference[mac] = fields
        if not reference:
            raise ValueError
    except (ValueError, IndexError, OverflowError, RecursionError, csv.Error):
        raise EngineError('invalid_reference') from None
    return reference


def compare_inventory(devices, reference):
    """Use the proposed identity before manual edits. Count every reference device, including absences."""
    lookup = {}
    for device in devices:
        if device.get('mac'):
            lookup.setdefault(device['mac'], []).append(device)
    differences = []
    matched = 0
    for mac, expected in reference.items():
        found = lookup.get(mac, [])
        if not found:
            differences.append({'mac': mac, 'name': expected['name'], 'reason': 'missing'})
            continue
        d = found[0]
        if len(found) != 1 or d.get('video_conflict') or d.get('identity_changed'):
            differences.append({'mac': mac, 'name': expected['name'], 'reason': 'conflict'})
            continue
        observed = {
            'name': d.get('suggested_name', ''),
            'category': d.get('suggested_group', ''),
            'manufacturer': d.get('manufacturer', ''),
            'model': d.get('model', ''),
        }
        mismatch = {
            k: [v, observed[k]] for k, v in expected.items() if v.casefold() != clean(observed[k]).casefold()
        }
        if mismatch:
            differences.append(
                {'mac': mac, 'name': expected['name'], 'reason': 'different', 'fields': mismatch}
            )
        else:
            matched += 1
    return {'total': len(reference), 'matched': matched, 'differences': differences}


def parse(text, source):
    result = {}
    if not isinstance(source, str) or source not in SOURCES:
        raise ValueError
    for i, row in enumerate(records(text), 1):
        if i > 500 or not isinstance(row, dict) or None in row:
            raise ValueError
        fields = {
            re.sub('[^a-z0-9]', '', k.lower()): clean(str(v))
            for k, v in row.items()
            if type(v) in (str, int, float, bool)
        }
        item = {}
        for key, aliases in ALIASES.items():
            value = next((fields[k] for k in aliases.split() if fields.get(k)), '')
            if value:
                if '://' in value or '@' in value:
                    raise ValueError
                item[key] = value
        mac = mac_address(item.pop('mac', '').replace('.', ''))
        if not mac:
            raise ValueError
        if 'ip' in item:
            item['ip'] = str(ipaddress.ip_address(item['ip']))
        if 'port' not in item and 'switch' in item and fields.get('port', '').isdigit():
            item['port'] = fields['port']
        if 'type' in item and not item.get('model') and re.search(r'\d{2}', item['type']):
            item['model'] = item['type']
        model = item.get('model', '').lower()
        if 'manufacturer' not in item:
            for key, prefix in [
                ('axis', 'axis '),
                ('hikvision', 'ds-'),
                ('dahua', 'dh-'),
                ('uniview', 'uniview '),
                ('provision', 'provision-isr '),
            ]:
                if model.startswith(prefix) and source in (key, 'onvif', 'vms', 'vapix'):
                    item['manufacturer'] = BRANDS[key]
                    item['manufacturer_inferred'] = True
                    break
        if not set(item) - {'ip'}:
            raise ValueError
        if mac in result and item != result[mac]:
            raise ValueError
        result[mac] = item
    if not result:
        raise ValueError
    return result


def load(engine, scope):
    path = engine.directory / ('video-' + scope + '.json')
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding='utf8'))


def inventory(engine, scope, data, approved_only=False):
    source = data.get('source')
    try:
        batch = parse(data.get('text'), source)
    except (ValueError, IndexError, OverflowError, RecursionError, csv.Error):
        raise EngineError('invalid_video_inventory') from None
    with engine.lock:
        catalog = load(engine, scope)
        now = int(time.time())
        rows = []
        for mac, item in batch.items():
            old = catalog.get(mac, {})
            if approved_only and not old:
                raise EngineError('invalid_video_inventory')
            for k in ('serial', 'model', 'manufacturer'):
                if old.get(k) and item.get(k) and old[k].casefold() != item[k].casefold():
                    raise EngineError('identity_changed')
            history = old.get('history', [])
            for k in ('firmware', 'ip', 'port', 'switch', 'recorder', 'channel', 'poe', 'resolution'):
                if item.get(k) and old.get(k) and old[k] != item[k]:
                    history.append({'field': k, 'from': old[k], 'to': item[k], 'stamp': now})
            inferred = item.pop('manufacturer_inferred', False)
            if inferred and old.get('manufacturer'):
                item.pop('manufacturer')
            providers = {**old.get('providers', {}), **{k: SOURCES[source] for k in item}}
            value = {**old, **item, 'providers': providers, 'history': history[-20:], 'stamp': now}
            if 'manufacturer' in item:
                value['manufacturer_inferred'] = inferred
            catalog[mac] = value
            rows.append({'mac': mac, **value, 'kind': reported_kind(value.get('type')) or video_type(value)})
        if data.get('commit') is True:
            save_catalog(engine, scope, catalog)
            return {'saved': len(rows)}
        if len(catalog) > 5000:
            raise EngineError('invalid_video_inventory')
        return {'rows': rows}


def save_catalog(engine, scope, catalog):
    """Replace the site's MAC index atomically while holding the engine lock."""
    if len(catalog) > 5000:
        raise EngineError('invalid_video_inventory')
    engine.directory.mkdir(parents=True, exist_ok=True)
    path = engine.directory / ('video-' + scope + '.json')
    temp = path.with_suffix('.tmp')
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf8') as f:
        json.dump(catalog, f, ensure_ascii=False)
    os.replace(temp, path)


def complete_video(engine, scope, devices, replies, *, focus=''):
    """Apply only fresh, unambiguous findings to an already registered IP and MAC pair."""
    catalog = load(engine, scope)
    by_ip = {d['ip']: d for d in devices}
    ip_counts = Counter(d['ip'] for d in devices)
    mac_counts = Counter(d['mac'] for d in devices if d.get('mac'))
    reply_macs = Counter(r['mac'] for r in replies.values() if r.get('mac'))
    cache, _ = engine.video.snapshot()
    rows = []
    for ip, report in replies.items():
        host = by_ip.get(ip)
        # Keep site-wide duplicate checks even when saving just one device.
        if focus and (not host or host['id'] != focus):
            continue
        row = {
            k: report.get(k, '')
            for k in ('ip', 'protocol', 'type', 'manufacturer', 'model', 'inferred_maker')
        }
        row.update(
            state='review',
            id=host['id'] if host else '',
            name=host['name'] if host else report.get('name', ''),
        )
        rows.append(row)
        claimed = report.get('mac')
        if (
            report.get('conflict')
            or cache.get(ip, {}).get('conflict')
            or (claimed and reply_macs[claimed] > 1)
        ):
            row['state'] = 'conflict'
            continue
        if not host:
            if not claimed or not mac_counts[claimed]:
                row['state'] = 'new'
            continue
        mac = host.get('mac')
        if host.get('identity_changed') or host.get('video_conflict') or (claimed and mac and claimed != mac):
            row['state'] = 'conflict'
            continue
        if (
            not mac
            or ip_counts[ip] != 1
            or mac_counts[mac] != 1
            or (not claimed and (host.get('identity') != 'local_neighbor' or reply_macs[mac]))
        ):
            continue
        # Compare with persisted evidence without projecting this round's transient fields onto the host.
        existing = enrich_video(dict(host), catalog)
        if (
            existing.get('video_conflict')
            or any(
                existing.get(k) and report.get(k) and existing[k].casefold() != report[k].casefold()
                for k in ('manufacturer', 'model')
            )
            or (reported_kind(existing.get('type')) and reported_kind(existing['type']) != report['type'])
        ):
            row['state'] = 'conflict'
            continue
        old = catalog.get(mac, {})
        if not row['manufacturer'] and existing.get('manufacturer'):
            row.update(
                manufacturer=existing['manufacturer'],
                inferred_maker=bool(existing.get('manufacturer_inferred')),
            )
        if not row['model']:
            row['model'] = existing.get('model', '')
        additions = {
            k: report[k]
            for k in ('manufacturer', 'model', 'type', 'name')
            if report.get(k) and not old.get(k) and not existing.get('reported_name' if k == 'name' else k)
        }
        if (
            old.get('manufacturer_inferred')
            and report.get('manufacturer')
            and not report.get('inferred_maker')
        ):
            additions['manufacturer'] = report['manufacturer']
        row['state'] = 'matched'
        if additions:
            providers = {**old.get('providers', {}), **{k: report['protocol'] for k in additions}}
            record = {'history': [], **old, **additions, 'stamp': int(time.time()), 'providers': providers}
            if 'manufacturer' in additions:
                record['manufacturer_inferred'] = bool(report.get('inferred_maker'))
            catalog[mac] = record
            row.update(state='updated', fields=list(additions))
    totals = Counter(r['state'] for r in rows)
    if totals['updated']:
        save_catalog(engine, scope, catalog)
    return {
        'devices': rows,
        'updated': totals['updated'],
        'new': totals['new'],
        'matched': totals['matched'],
        'review': totals['review'] + totals['conflict'],
    }


def enrich_video(d, catalog, signals=None):
    saved = d.pop('saved_video', None)
    if d.get('local_host'):
        return d
    signal = (signals or {}).get(d.get('ip'))
    if (
        saved
        and d.get('mac')
        and (not signal or (not signal.get('mac') and d.get('identity') != 'local_neighbor'))
    ):
        signal = saved
    if d.get('identity_changed') or d.get('video_conflict') or (not d.get('mac') and not signal):
        return d
    item = catalog.get(d.get('mac') or (signal or {}).get('mac'), {})
    if signal:
        if signal.get('conflict') or any(
            signal.get(k) and v and signal[k].casefold() != v.casefold()
            for k in ('mac', 'model', 'manufacturer')
            for v in (d.get(k), item.get(k))
        ):
            return {**d, 'video_conflict': True}
        # An address-only announcement can suggest a new candidate, never re-identify a monitored host.
        if 'id' not in d or (
            d.get('mac') and (signal.get('mac') == d['mac'] or d.get('identity') == 'local_neighbor')
        ):
            protocol = signal['protocol']
            d['video_protocol'] = protocol
            d['video_seen'] = signal['stamp']
            if not d.get('mac') and signal.get('mac'):
                d['mac'] = signal['mac']
                d['identity'] = 'reported_mac'
            for key in ('manufacturer', 'model', 'type'):
                if signal.get(key) and not d.get(key) and not item.get(key):
                    d[key] = signal[key]
                    d['field_sources'][key] = protocol
                    if key == 'manufacturer' and signal.get('inferred_maker'):
                        d['manufacturer_inferred'] = True
            if signal.get('name') and not d.get('suggested_name') and not item.get('name'):
                d['suggested_name'] = d['reported_name'] = signal['name']
                d['field_sources']['reported_name'] = protocol
        else:
            # A DHCP address alone is enough to display a clue, not to bind hardware.
            kind = reported_kind(signal.get('type')) or video_type(signal)
            d['video_hint'] = {
                'protocol': signal['protocol'],
                'group': TYPES[kind][0] if kind else '',
                **{k: signal.get(k, '') for k in ('name', 'manufacturer', 'model')},
            }
    if any(
        item.get(k) and d.get(k) and item[k].casefold() != d[k].casefold()
        for k in ('manufacturer', 'model', 'serial')
    ):
        return {**d, 'video_conflict': True}
    providers = item.get('providers', {})
    for key in (
        'manufacturer',
        'model',
        'serial',
        'firmware',
        'shape',
        'resolution',
        'recorder',
        'switch',
        'port',
        'channel',
        'poe',
        'type',
    ):
        if item.get(key) and not d.get(key):
            d[key] = item[key]
            d['field_sources'][key] = providers[key]
            if key == 'manufacturer' and item.get('manufacturer_inferred'):
                d['manufacturer_inferred'] = True
    if item.get('name') and not d['suggested_name']:
        d['suggested_name'] = item['name']
        d['reported_name'] = item['name']
        d['field_sources']['reported_name'] = providers['name']
    kind = reported_kind(d.get('type')) or video_type(d)
    if item and not kind and not d.get('suggested_group'):
        clues = ' '.join([d.get('model', ''), d.get('suggested_name', '')])
        kind, _, weak = category_hint(clues, d.get('manufacturer', ''))
        if weak:
            d['review_group'] = weak
    if kind:
        d.update(
            device_type=kind,
            type_inferred=True,
            suggested_group=TYPES[kind][0],
        )
    if kind == 'camera' and not d.get('shape'):
        text = (d.get('model', '') + ' ' + d.get('type', '')).lower()
        d['shape'] = next((v for k, v in SHAPES.items() if k in text), '')
        if text.strip().removeprefix('axis ') == 'p3265-lve' and 'axis' in d.get('manufacturer', '').lower():
            d['shape'] = 'Dome'
            d['field_sources']['shape'] = 'AXIS'
    if item:
        d.update(
            video_history=item['history'],
            inventory_stamp=item['stamp'],
            video_sources=sorted(set(providers.values())),
        )
    if d.get('video_protocol'):
        d['video_sources'] = list(dict.fromkeys([*d.get('video_sources', []), d['video_protocol']]))
    return d

"""Return only matching device metadata to an explicitly paired HOMEii instance."""
from collections import defaultdict
from hashlib import sha256
import re
from urllib.parse import urlsplit


def fingerprint(value):
    return sha256(value.encode()).hexdigest()


def registry_matches(targets, devices, sensors, entity_device, extended=False):
    # IP hints require two agreeing HA fields and are never used for model/vendor.
    addresses = {address: key for key, address in targets.items()}
    ip_devices = defaultdict(set)
    for sensor in sensors:
        if not sensor.entity_id.endswith(('_ipv4_address', '_ip_address', '_ip', '_ipv4')):
            continue
        if sensor.attributes.get('restored') or fingerprint(sensor.state) not in addresses:
            continue
        ip_devices[entity_device(sensor.entity_id)].add(sensor.state)

    matches = defaultdict(dict)
    provisional = defaultdict(dict)
    for device in devices:
        if device.disabled_by or any(k == 'homeii_network_monitor' for k, _ in device.identifiers):
            continue
        name = device.name_by_user or device.name or ''
        for kind, value in device.connections:
            if kind != 'mac':
                continue
            digits = re.sub('[:-]', '', value).lower()
            if not re.fullmatch('[a-f0-9]{12}', digits):
                continue
            key = fingerprint(':'.join(digits[i:i+2] for i in range(0, 12, 2)))
            if key in targets:
                matches[key][device.id] = {
                    'via': 'mac', 'address': targets[key], 'name': name[:128],
                    'manufacturer': (device.manufacturer or '')[:128],
                    'model': (device.model or getattr(device, 'model_id', None) or '')[:128]}
                if extended:
                    record = matches[key][device.id]
                    for attr, field in [('sw_version','firmware'), ('serial_number','serial')]:
                        value = getattr(device, attr, None)
                        if isinstance(value,str) and value:
                            record[field] = value[:128]
                    providers = {'onvif','axis','hikvision','dahua','provision_isr','unifi','omada','frigate','uniview'}
                    provider = sorted({domain for domain,_ in device.identifiers} & providers)
                    if provider:
                        record['provider'] = ', '.join(provider)
        if not name or device.id not in ip_devices or not device.configuration_url:
            continue
        try:
            host = urlsplit(device.configuration_url).hostname
        except ValueError:
            continue
        if host in ip_devices[device.id]:
            address = fingerprint(host)
            key = addresses[address]
            provisional[key][device.id] = {'via': 'ip', 'address': address, 'name': name[:128]}

    result = {}
    for key, candidates in {**provisional, **matches}.items():
        if len(candidates) == 1:
            result[key] = next(iter(candidates.values()))
    return result

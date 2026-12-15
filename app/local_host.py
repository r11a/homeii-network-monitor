"""Read-only identity of the HA host sharing this app's network namespace."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from threading import Lock
import time

_lock = Lock()
_cache = (0, {})


def _text(value):
    if not isinstance(value, str):
        return ''
    value = ' '.join(value.split())[:128]
    if value.casefold() in ('to be filled by o.e.m.', 'system manufacturer', 'system product name',
                            'default string', 'n/a', 'none', 'unknown', 'not specified'):
        return ''
    return value


def _hardware(path):
    try:
        return _text(Path(path).read_bytes()[:512].decode('utf-8', 'replace').strip('\x00\n'))
    except OSError:
        return ''


def _system(token):
    if not token:
        return {}
    # Fixed Supervisor endpoint, no redirects, no proxy, no token in a URL or log.
    conn = http.client.HTTPConnection('supervisor', timeout=1.5)
    try:
        conn.request('GET', '/info', headers={'Authorization': 'Bearer ' + token})
        response = conn.getresponse()
        if response.status == 200:
            body = json.loads(response.read(65536))
            if isinstance(body, dict) and body.get('result') == 'ok' and isinstance(body.get('data'), dict):
                return body['data']
    except (OSError, ValueError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    return {}


def _ip(*args):
    return json.loads(subprocess.check_output(['ip', '-j', *args], timeout=2, stderr=subprocess.DEVNULL))


def _interface(interfaces, routes):
    # Avoid a separate discovery candidate for every VLAN, bridge or alias.
    candidates = {}
    for iface in interfaces:
        name = iface.get('ifname', '')
        if not name or re.match(r'^(lo$|docker|veth|hassio|br-[a-f0-9]{8}|tun|tailscale|wg\d|virbr)', name):
            continue
        if 'UP' not in iface.get('flags', []) or iface.get('operstate') == 'DOWN':
            continue
        for addr in iface.get('addr_info', []):
            if addr.get('family') != 'inet' or addr.get('scope') != 'global' or addr.get('secondary') or addr.get('deprecated'):
                continue
            ip = ipaddress.IPv4Address(addr['local'])
            if not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified):
                candidates.setdefault(name, []).append((str(ip), iface.get('address', '')))
    for route in sorted(routes, key=lambda r: r.get('metric', 0)):
        options = candidates.get(route.get('dev'), [])
        if options:
            return next((item for item in options if item[0] == route.get('prefsrc')), options[0])
    if len(candidates) == 1:
        return next(iter(candidates.values()))[0]
    return None


def local_host():
    global _cache
    token = os.environ.get('SUPERVISOR_TOKEN')
    if os.environ.get('HOMEII_BUNDLED_ZABBIX') != '1' or not (token or Path('/data/options.json').is_file()):
        return {}
    with _lock:
        if time.monotonic() < _cache[0]:
            return _cache[1].copy()
        result = {}
        try:
            primary = _interface(_ip('addr', 'show', 'up'), _ip('-4', 'route', 'show', 'default'))
            if primary:
                info = _system(token)
                os_version = _text(info.get('hassos'))
                system = _text(info.get('operating_system'))
                haos = bool(os_version or 'home assistant os' in system.lower())
                model = (_hardware('/sys/firmware/devicetree/base/model') or
                         _hardware('/sys/class/dmi/id/product_name'))
                result = {
                    'ip': primary[0], 'mac': primary[1],
                    'hostname': _text(info.get('hostname')),
                    'reported_name': 'Home Assistant OS' if haos else 'Home Assistant',
                    'platform': system or ('Home Assistant OS ' + os_version if haos else ''),
                    'machine': _text(info.get('machine')),
                    'manufacturer': _hardware('/sys/class/dmi/id/sys_vendor'),
                    'model': model, 'local_host': True,
                }
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            pass
        _cache = (time.monotonic() + (60 if result else 15), result)
        return result.copy()

"""Receive-only video announcements. Never follow advertised URLs or retain datagrams."""

from contextlib import ExitStack
import ipaddress
import json
import re
import select
import socket
import subprocess
import threading
import time
from urllib.parse import unquote
from xml.etree import ElementTree as ET

from .device_identity import clean, mac_address

PORTS = {'ONVIF': 3702, 'SADP': 37020}
MAX_PACKET = 16384
TTL = 1800


def field(value):
    value = clean(value)
    if any(c in value for c in ('://', '@', '\\', '<', '>', '?', '#', '\u202e')):
        return ''
    return value[:80]


def parse_video(raw, protocol, ip):
    if not raw or len(raw) > MAX_PACKET or b'<!' in raw or b'\x00' in raw:
        return
    try:
        root = ET.fromstring(raw.decode('utf-8-sig').strip())
    except (ValueError, ET.ParseError):
        return

    def tag(node):
        return node.tag.split('}')[-1].lower()

    if protocol == 'ONVIF':
        messages = [n for n in root.iter() if tag(n) in ('hello', 'probematch')]
        if len(messages) != 1:
            return
        payload = {tag(n): n.text or '' for n in messages[0]}
        scopes = {}
        for uri in payload.get('scopes', '').split():
            prefix = 'onvif://www.onvif.org/'
            if uri.lower().startswith(prefix):
                key, _, value = uri[len(prefix) :].partition('/')
                scopes.setdefault(key.lower(), []).append(field(unquote(value)))
        if not scopes:
            return

        def first(key):
            return next((v for v in scopes.get(key, []) if v), '')

        model = first('model') or first('hardware')
        maker = first('manufacturer') or first('vendor')
        name = first('name')
        types = (payload.get('types', '') + ' ' + ' '.join(scopes.get('type', []))).lower()
        mac = mac_address(first('mac'))
    elif protocol == 'SADP' and tag(root) == 'probematch':
        data = {tag(n): field(n.text) for n in root}
        if data.get('ipv4address') != ip:
            return
        mac = mac_address(data.get('mac'))
        if not mac:
            return
        model = data.get('devicedescription') or data.get('model', '')
        maker = data.get('manufacturer', '')
        name = data.get('devicename', '')
        types = ' '.join(
            data.get(k, '') for k in ('devicetype', 'devicetypedescription', 'deviceclass')
        ).lower()
    else:
        return

    info = (types + ' ' + model).lower()
    if re.search(
        r'networkvideo(?:storage|recorder)|\b(?:[ndxh]vr|recorder|video_storage|video_recorder)|\bds-[789]\d{3}[nih]',
        info,
    ):
        kind = 'recorder'
    elif re.search(r'intercom|doorbell|door station', info):
        kind = 'intercom'
    elif re.search(r'networkvideotransmitter|\b(?:video_encoder|ipcam|camera|ipc|ds-2[cdf])', info):
        kind = 'camera'
    else:
        return
    inferred = not maker
    if inferred:
        for pattern, brand in [
            (r'^(?:hikvision\b|ds-(?:2[cdf]|[789]\d{3}[nih]))', 'Hikvision'),
            (r'^axis\b', 'AXIS'),
            (r'^provision[- ]?isr\b', 'Provision-ISR'),
            (r'^(?:dahua\b|dh-ipc)', 'Dahua'),
            (r'^uniview\b', 'Uniview'),
        ]:
            if re.search(pattern, model, re.I) or (
                model and model.casefold() in name.casefold() and re.search(pattern, name, re.I)
            ):
                maker = brand
                break
    return {
        'protocol': protocol,
        'ip': ip,
        'mac': mac,
        'type': kind,
        'name': name,
        'model': model,
        'manufacturer': maker,
        'inferred_maker': bool(maker and inferred),
    }


def interfaces():
    try:
        rows = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'up'], timeout=2))
        return [
            ipaddress.IPv4Interface(f'{a["local"]}/{a["prefixlen"]}')
            for row in rows
            if 'MULTICAST' in row.get('flags', [])
            for a in row['addr_info']
            if a.get('scope') == 'global'
        ]
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        return []


class VideoSignals:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}
        self.active = set()

    def accept(self, packet, protocol, ip, now):
        report = parse_video(packet, protocol, ip)
        if not report:
            return
        with self.lock:
            key = (ip, protocol)
            if len(self.entries) >= 1024 and key not in self.entries:
                self.entries.pop(next(iter(self.entries)))
            self.entries[key] = {**report, 'stamp': now}

    def snapshot(self):
        now = time.time()
        with self.lock:
            self.entries = {k: v for k, v in self.entries.items() if 0 <= now - v['stamp'] < TTL}
            records = list(self.entries.values())
            state = {
                p: {'listening': p in self.active, 'count': sum(v['protocol'] == p for v in records)}
                for p in PORTS
            }
        merged = {}
        for row in records:
            ip = row['ip']
            old = merged.get(ip, {})
            if any(
                row[k] and old.get(k) and row[k].casefold() != old[k].casefold()
                for k in ('mac', 'type', 'model', 'manufacturer')
            ):
                old = {**old, 'conflict': True}
            merged[ip] = {
                **old,
                **{k: v for k, v in row.items() if v},
                'stamp': max(row['stamp'], old.get('stamp', 0)),
                'protocol': ' + '.join(filter(None, [old.get('protocol'), row['protocol']])),
            }
        return merged, state

    def run(self, stop):
        while not stop.is_set():
            links = interfaces()
            with ExitStack() as stack:
                listeners = {}
                for protocol, port in PORTS.items():
                    if not links:
                        break
                    try:
                        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        sock.bind(('', port))
                        sock.setblocking(False)
                        for link in links:
                            try:
                                sock.setsockopt(
                                    socket.IPPROTO_IP,
                                    socket.IP_ADD_MEMBERSHIP,
                                    socket.inet_aton('239.255.255.250') + link.ip.packed,
                                )
                                listeners[sock] = protocol
                            except OSError:
                                continue
                    except OSError:
                        continue
                with self.lock:
                    self.active = set(listeners.values())
                deadline = time.monotonic() + 120
                try:
                    while listeners and not stop.is_set() and time.monotonic() < deadline:
                        for sock in select.select(list(listeners), [], [], 0.5)[0]:
                            try:
                                raw, (ip, _) = sock.recvfrom(MAX_PACKET + 1)
                            except BlockingIOError:
                                continue
                            addr = ipaddress.IPv4Address(ip)
                            if addr.is_private and any(
                                addr in link.network and addr != link.ip for link in links
                            ):
                                self.accept(raw, listeners[sock], ip, int(time.time()))
                except (OSError, ValueError):
                    stop.wait(2)
                finally:
                    with self.lock:
                        self.active.clear()
            if not listeners:
                stop.wait(30)

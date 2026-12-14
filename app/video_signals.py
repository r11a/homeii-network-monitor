"""On-link video announcements and manual discovery. Never follow advertised URLs or retain datagrams."""

from contextlib import ExitStack
import ipaddress
import json
import re
import select
import socket
import subprocess
import threading
import time
import uuid
from urllib.parse import unquote
from xml.etree import ElementTree as ET

from .device_identity import clean, mac_address

PORTS = {'ONVIF': 3702, 'SADP': 37020}
MULTICAST = '239.255.255.250'
LAN = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
DISCOVERY_SECONDS = 4
COOLDOWN = 15
MAX_PACKET = 16384
TTL = 1800


def field(value):
    value = clean(value)
    if any(c in value for c in ('://', '@', '\\', '<', '>', '?', '#', '\u202e')):
        return ''
    return value[:80]


def parse_video(raw, protocol, ip, request_id=None):
    if not raw or len(raw) > MAX_PACKET or b'<!' in raw or b'\x00' in raw:
        return
    try:
        root = ET.fromstring(raw.decode('utf-8-sig').strip())
    except (ValueError, ET.ParseError):
        return

    def tag(node):
        return node.tag.split('}')[-1].lower()

    if request_id:
        name = 'relatesto' if protocol == 'ONVIF' else 'uuid'
        identifiers = [
            (n.text or '').strip().lower().removeprefix('urn:').removeprefix('uuid:')
            for n in root.iter()
            if tag(n) == name
        ]
        if identifiers != [request_id]:
            return
    if protocol == 'ONVIF':
        messages = [n for n in root.iter() if tag(n) in ('hello', 'probematch')]
        if len(messages) != 1 or (request_id and tag(messages[0]) != 'probematch'):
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
        mac = mac_address(first('mac') or first('macaddress'))
    elif protocol == 'SADP' and tag(root) == 'probematch':
        data = {tag(n): field(n.text) for n in root}
        if data.get('ipv4address') != ip:
            return
        mac = mac_address(data.get('mac'))
        if not mac:
            return
        model = data.get('model') or data.get('devicedescription') or data.get('devicemodel', '')
        maker = data.get('manufacturer', '')
        name = data.get('devicename', '')
        types = ' '.join(
            data.get(k, '') for k in ('devicetype', 'devicetypedescription', 'deviceclass')
        ).lower()
    else:
        return

    info = (types + ' ' + maker + ' ' + model).lower()
    if re.search(
        r'network[_ -]?video[_ -]?(?:storage|recorder)|\b(?:[ndxh]vr|recorder|video_storage|video_recorder)|\bds-[789]\d{3}[nih]',
        info,
    ):
        kind = 'recorder'
    elif re.search(r'intercom|doorbell|door station', info):
        kind = 'intercom'
    elif re.search(
        r'networkvideotransmitter|\b(?:video_encoder|ipcam|camera|ipc|ds-2[cdf]|di-\d{3,4}ip|axis [mpqf]\d{4})',
        info,
    ):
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


def interfaces(*, discovery=False):
    try:
        rows = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show', 'up'], timeout=2))
        return [
            ipaddress.IPv4Interface(f'{a["local"]}/{a["prefixlen"]}')
            for row in rows
            if 'MULTICAST' in row.get('flags', [])
            if not discovery
            or not re.match(
                r'(?:docker|veth|hassio|br-[a-f0-9]{12}$|tun|tailscale|wg\d)', row.get('ifname', '')
            )
            for a in row['addr_info']
            if a.get('scope') == 'global'
        ]
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        return []


def inquiry(protocol, request_id):
    if protocol == 'SADP':
        return (
            f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{request_id.upper()}</Uuid>'
            '<Types>inquiry</Types></Probe>'
        ).encode()
    # Older transmitters and newer storage devices advertise different discovery types.
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        f'<s:Header><a:MessageID>urn:uuid:{request_id}</a:MessageID>'
        '<a:To s:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>'
        '<a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>'
        '</s:Header><s:Body><d:Probe/></s:Body></s:Envelope>'
    ).encode()


def open_inquiry(stack, link, protocol, request_id):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, link.ip.packed)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    if protocol == 'SADP':
        # The normal listener stays open. Some devices multicast the reply on the service port.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('', PORTS[protocol]))
        sock.setsockopt(
            socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(MULTICAST) + link.ip.packed
        )
    else:
        sock.bind((str(link.ip), 0))
    sock.setblocking(False)
    sock.sendto(inquiry(protocol, request_id), (MULTICAST, PORTS[protocol]))
    return sock


class VideoSignals:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}
        self.active = set()
        self.next_request = 0

    def accept(self, packet, protocol, ip, now):
        report = parse_video(packet, protocol, ip)
        if not report:
            return
        self.remember(report, now)

    def remember(self, report, now):
        with self.lock:
            key = (report['ip'], report['protocol'])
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
        return self.merge(records), state

    @staticmethod
    def merge(records):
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
                'protocol': ' + '.join(
                    dict.fromkeys(filter(None, [*old.get('protocol', '').split(' + '), row['protocol']]))
                ),
            }
            if any(v.get('manufacturer') and not v.get('inferred_maker') for v in (old, row)):
                merged[ip]['inferred_maker'] = False
        return merged

    def discover(self):
        """One user-initiated multicast per local network and protocol. No target supplied by a client."""
        with self.lock:
            now = time.monotonic()
            if now < self.next_request:
                return None
            self.next_request = now + COOLDOWN
        links = {
            link.network: link
            for link in interfaces(discovery=True)
            if any(link.network.subnet_of(lan) for lan in LAN) and link.network.prefixlen < 32
        }
        replies = []
        counts = {p: 0 for p in PORTS}
        with ExitStack() as stack:
            readers = {}
            for link in links.values():
                for protocol in PORTS:
                    request_id = str(uuid.uuid4())
                    try:
                        sock = open_inquiry(stack, link, protocol, request_id)
                    except OSError:
                        continue
                    readers[sock] = (link, protocol, request_id)
                    counts[protocol] += 1
            deadline = time.monotonic() + DISCOVERY_SECONDS
            while readers and len(replies) < 1024:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    ready = select.select(list(readers), [], [], remaining)[0]
                except (OSError, ValueError):
                    return {}, {p: 0 for p in PORTS}
                if not ready:
                    break
                for sock in ready:
                    link, protocol, request_id = readers[sock]
                    try:
                        raw, (ip, _) = sock.recvfrom(MAX_PACKET + 1)
                    except BlockingIOError:
                        continue
                    except OSError:
                        del readers[sock]
                        counts[protocol] -= 1
                        continue
                    addr = ipaddress.IPv4Address(ip)
                    if addr not in link.network or addr in (
                        link.ip,
                        link.network.network_address,
                        link.network.broadcast_address,
                    ):
                        continue
                    report = parse_video(raw, protocol, ip, request_id)
                    if report:
                        replies.append({**report, 'stamp': int(time.time())})
        # A repeated or contradictory response must never silently replace a competing identity.
        merged = self.merge(replies)
        for row in replies:
            if not merged[row['ip']].get('conflict'):
                self.remember(row, row['stamp'])
        return merged, counts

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
                                    socket.inet_aton(MULTICAST) + link.ip.packed,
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

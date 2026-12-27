"""Optional local PoE readings from explicitly paired Alta switches."""
import base64
from contextlib import contextmanager
import hashlib
import ipaddress
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time


# PoE+ ports are the first copper ports on these models. Budget is not a measurement.
MODELS = {'S8-POE': (4, 60), 'S16-POE': (8, 120), 'S24-POE': (16, 240)}
_setup = threading.Lock()
_separator = 'HOMEII_POE_PORT_'


def _measurement(text, label, unit):
    # Only labelled readings with explicit units. Never use a port's power limit.
    units = rf'(m?{unit})(?![a-z])'
    value = r'([0-9]{1,7}(?:\.[0-9]{1,6})?)'
    match = re.search(rf'(?i)(?:^|[,;\s{{])["\x27]?(?:{label})["\x27]?\s*'
                      rf'(?:(?:[\[(]\s*{units}\s*[\])]|_{units})\s*)?'
                      rf'(?:[:=]\s*|\s+)["\x27]?{value}[ \t]*(?:{units})?', text)
    if not match:
        return None
    before, suffix, number, after = match.groups()
    scale = before or suffix or after
    if not scale or ((before or suffix) and after and scale.lower() != after.lower()):
        return None
    return float(number) / (1000 if scale.lower().startswith('m') else 1)


def watts(text):
    """Read power directly or derive it from two separately measured quantities."""
    text = re.sub(r'(?i)\b(?:max(?:imum)?|limit|budget|allocated|available|requested|rated)\b[^\n,;]*', '', text)
    power = _measurement(text, r'(?:power[\s_-]*)?consumption|power(?:[\s_-]*(?:used|draw|consumed))?|wattage', 'W')
    if power is None:
        volts = _measurement(text, 'voltage', 'V')
        amps = _measurement(text, 'current', 'A')
        if volts is not None and amps is not None and volts <= 65 and amps <= 1.5:
            power = volts * amps
    return round(power, 3) if power is not None and 0 <= power <= 35 else None


def enabled(output):
    values = re.findall(r'''(?im)(?:^|[\s,{;])["']?enabled["']?\s*[:=]\s*["']?([01])["']?(?=$|[\s,};])''',output)
    return values[0]=='1' if len(values)==1 else None


def parse(output, count, field=watts):
    blocks = re.split(r'(?m)^' + _separator + r'([0-9]+)\r?$', output)
    if blocks[1::2] != [str(i) for i in range(count)]:
        return [None] * count
    return [field(block) for block in blocks[2::2]]


def _run(args, timeout):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False, text=True, encoding='utf-8', errors='replace')


def _folder(engine, source, host, model):
    identity = '\n'.join((source, host['id'], host['ip'], model))
    return engine.directory / 'alta-poe' / hashlib.sha256(identity.encode()).hexdigest()


@contextmanager
def move_pairing(engine, source, host, target):
    """Carry a pinned pairing through a MAC-verified Guard move."""
    from .network_monitor import local_address
    from .zabbix import EngineError

    with _setup:
        # A stale SNMP report cannot identify the model during a move.
        pairs = [(_folder(engine, source, host, model),
                  _folder(engine, source, dict(host, ip=target), model)) for model in MODELS]
        existing = [(old, new) for old, new in pairs if old.is_dir()]
        if len(existing) > 1 or any(new.exists() for _, new in pairs):
            raise EngineError('identity_changed')
        if not existing:
            yield
            return
        if not local_address(target) or ':' in target:
            raise EngineError('network_local_only')
        old, new = existing[0]
        # Rename within the same directory. Never copy keys or learn a new server pin.
        old.rename(new)
        try:
            yield
        except Exception:
            new.rename(old)
            raise


def eligible(host, model):
    from .network_monitor import local_address
    ip = host.get('ip')
    return (model in MODELS and host.get('managed') and host.get('status') == 'online'
            and not any(host.get(k) for k in ('identity_changed', 'video_conflict', 'local_host'))
            and local_address(ip) and ipaddress.ip_address(ip).version == 4)


def _hostkey(ip):
    # Probe SSH host identity without an authentication attempt. Pin it before using the key.
    result = _run(['ssh-keyscan', '-T', '4', '-t', 'rsa', ip], 7)
    hostkey = next((line for line in result.stdout.splitlines()
                    if re.fullmatch(re.escape(ip) + r' ssh-rsa [a-zA-Z0-9+/]{100,1500}={0,2}', line)), None)
    if not hostkey:
        raise ValueError('no host key')
    return hostkey


def _prepare(folder, ip):
    if folder.exists():
        return
    hostkey = _hostkey(ip)
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp)
        key = path / 'identity'
        generated = _run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'HNM-PoE', '-f', str(key)], 8)
        if generated.returncode:
            raise OSError('key generation failed')
        key.chmod(0o600)
        (path / 'known_hosts').write_text(hostkey + '\n', encoding='ascii')
        path.rename(folder)


def _status(folder):
    if not folder.is_dir():
        return {'state':'new'}
    public = (folder / 'identity.pub').read_text(encoding='ascii').strip()
    if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68} HNM-PoE', public):
        raise ValueError('invalid public key')
    return {'state':'enabled' if (folder / 'enabled').is_file() else 'ready',
            'fingerprint':_fingerprint((folder / 'known_hosts').read_text(encoding='ascii')),
            'public_key':public}


def _fingerprint(hostkey):
    digest = hashlib.sha256(base64.b64decode(hostkey.split()[2], validate=True)).digest()
    return 'SHA256:' + base64.b64encode(digest).decode('ascii').rstrip('=')


def _ssh(folder, hosts, ip, command, timeout):
    # Look up the original, pinned server identity even after a verified address change.
    alias = ipaddress.IPv4Address(hosts.read_text(encoding='ascii').partition(' ')[0])
    args = ['ssh', '-F', '/dev/null', '-T', '-n', '-i', str(folder / 'identity')]
    for option in ('BatchMode=yes', 'IdentitiesOnly=yes', 'IdentityAgent=none',
                   'PreferredAuthentications=publickey', 'ClearAllForwardings=yes',
                   'StrictHostKeyChecking=yes', 'GlobalKnownHostsFile=/dev/null', 'UpdateHostKeys=no',
                   'UserKnownHostsFile=' + str(hosts), f'HostKeyAlias={alias}', 'ConnectTimeout=4'):
        args.extend(['-o', option])
    result = _run([*args, 'root@' + ip, command], timeout)
    if result.returncode:
        message = result.stderr.lower()
        reason = ('host_changed' if 'host key verification' in message or 'host identification has changed' in message
                  else 'denied' if 'permission denied' in message or 'no supported authentication' in message
                  else 'unreachable')
        return reason, ''
    return 'ok', result.stdout


def _read(folder, ip, model, diagnostic=False):
    count = MODELS[model][0]
    # Single connection, zero-based hardware slots. No user-supplied commands or port names.
    command = '\n'.join(f"echo {_separator}{i}\npoe -p {i}\necho" for i in range(count))
    state, output = _ssh(folder, folder / 'known_hosts', ip, command, 12)
    if state != 'ok':
        return {'state':state}
    if len(output) > 65536:
        return {'state':'format'}
    values = parse(output, count)
    state = 'ok' if None not in values else 'partial' if any(v is not None for v in values) else 'format'
    reading = {'state':state, 'watts':values, 'stamp':int(time.time()), 'model':model}
    reading['enabled'] = parse(output,count,enabled)
    if diagnostic and state in ('partial','format'):
        # Show only electrical labels and numbers to the admin. Never return raw SSH output.
        reading['fields'] = re.findall(
            r'(?i)\b(?:power|consumption|current|voltage|wattage|enabled)[a-z ()_/-]{0,20}["\x27]?\s*'
            r'[:=]\s*["\x27]?[0-9.]{1,14}(?:[ \t]*m?[wva]\b)?', output)[:10]
    return reading


def configure(engine, source, host, model, data):
    from .zabbix import EngineError
    action = data.get('action')
    if action not in ('status','prepare','enable','disable') or set(data) - {'action','expected_ip','fingerprint'}:
        raise EngineError('invalid_request')
    if not eligible(host, model) or host['ip'] != data.get('expected_ip'):
        raise EngineError('identity_changed')
    folder = _folder(engine, source, host, model)
    if not _setup.acquire(blocking=False):
        return {'error':'busy'}
    try:
        if action == 'prepare':
            _prepare(folder, host['ip'])
        status = _status(folder)
        if action in ('status','prepare'):
            return status
        if status['state'] == 'new' or status['fingerprint'] != data.get('fingerprint'):
            raise EngineError('identity_changed')
        enabled = folder / 'enabled'
        if action == 'disable':
            enabled.unlink(missing_ok=True)
            return _status(folder)
        reading = _read(folder, host['ip'], model, diagnostic=True)
        if reading['state'] not in ('ok','partial'):
            return {**status, 'error':reading['state'], 'fields':reading.get('fields', [])}
        enabled.touch(mode=0o600)
        return {**_status(folder), 'reading':reading}
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return {'error':'unreachable'}
    finally:
        _setup.release()


def poll(engine, source, host, report):
    model = report.get('poe_model')
    if not eligible(host, model):
        return None
    folder = _folder(engine, source, host, model)
    try:
        if (folder / 'enabled').is_file():
            return _read(folder, host['ip'], model)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {'state':'unreachable'}
    return None


def merge(report, reading):
    """Overlay one measurement cycle on fresh SNMP links, including down ports."""
    if 'poe_status' in report:
        report.pop('poe_status')
        report.pop('poe_stamp', None)
        report['poe_w'] = report.pop('_snmp_total', None)
        for p in report['ports']:
            if p.get('poe_slot'):
                p.pop('ssh_poe_enabled',None)
                p['watts'] = None
    if not reading or not report.get('poe_model'):
        return {}
    report['_snmp_total'] = report['poe_w']
    report['poe_status'] = reading['state']
    model = report['poe_model']
    count, budget = MODELS[model]
    if model != reading.get('model') or len(reading.get('watts', [])) != count:
        return {}
    report['poe_stamp'] = reading['stamp']
    for p in report['ports']:
        slot = p.get('poe_slot')
        if slot and slot<=count and len(reading.get('enabled',[]))==count:
            p['ssh_poe_enabled'] = reading['enabled'][slot-1]
        if slot and slot <= count and p['watts'] is None:
            p['watts'] = reading['watts'][slot - 1]
    if None in reading['watts'] or report['poe_w'] is not None:
        return {}
    total = round(sum(reading['watts']), 3)
    report['poe_w'] = total
    budget = report.get('capacity') or budget
    return {'poe_w':total, **({'poe':round(100 * total / budget, 2)} if total <= budget else {})}

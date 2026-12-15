"""Manual IPv4 exclusions. A pool describes policy, never observed lease activity."""
import ipaddress
import json
import time


def exclusions(policy, known):
    def mark(ip, source):
        if ip in known and known[ip]['source'] not in ('pool', 'lease'):
            known[ip]['dhcp'] = source
        else:
            known[ip] = {'source': source, 'name': ''}

    if policy.get('start'):
        first = int(ipaddress.IPv4Address(policy['start']))
        last = int(ipaddress.IPv4Address(policy['end']))
        for number in range(first, last + 1):
            mark(str(ipaddress.IPv4Address(number)), 'pool')
    for ip in policy.get('leases', []):
        mark(ip, 'lease')
    if policy.get('gateway'):
        mark(policy['gateway'], 'gateway')


def normalize(subnet, data):
    def host(value):
        if not isinstance(value, str):
            raise ValueError
        ip = ipaddress.IPv4Address(value)
        if ip not in subnet or (subnet.prefixlen < 31 and ip in (subnet.network_address, subnet.broadcast_address)):
            raise ValueError
        return str(ip)

    policy = {key: host(data[key]) if data.get(key, '') != '' else '' for key in ('gateway','start','end')}
    start, end = policy['start'], policy['end']
    if bool(start) != bool(end) or (start and ipaddress.IPv4Address(start) > ipaddress.IPv4Address(end)):
        raise ValueError
    leases = data.get('leases', [])
    if not isinstance(leases, list) or len(leases) > 4096:
        raise ValueError
    policy['leases'] = sorted({host(ip) for ip in leases}, key=ipaddress.IPv4Address)
    return policy


def save(core, data):
    cidr = data.get('network')
    if not isinstance(cidr, str) or not cidr:
        raise ValueError
    subnet = ipaddress.IPv4Network(cidr)
    policy = normalize(subnet, data)
    if not core.free_ips_diagnostics(network=cidr).get('ok'):
        raise ValueError
    key = 'dhcp:' + cidr
    with core._db_lock:
        previous = json.loads(core.get_setting(key, '{}'))
        if data.get('revision') != previous.get('revision'):
            return False
        policy['revision'] = time.time_ns() // 1000000
        core.set_setting(key, json.dumps(policy))
    return True

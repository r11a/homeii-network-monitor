"""Read device telemetry from Zabbix. Provision only explicitly chosen, numeric SNMP metrics."""
import math
import re
import time
from .zabbix import EngineError, interval_seconds
from .guard_catalog import FIELDS as SERVICE_FIELDS
from .network_monitor import KEYS, PREFIX, TTL, local_address, profile_items

INTERFACE_TAG = PREFIX + 'interface'

FIELDS = {
    'cpu': ('CPU', '%', r'^system\.cpu\.util(?:\[.*\])?$'),
    'memory': ('Memory', '%', r'^(?:vm\.memory\.(?:util|size\[pused\])|memory\.util)'),
    'temperature': ('Temperature', '°C', r'^(?:sensor\.|.*[.]temp(?:erature)?\[)'),
    'in': ('Inbound', 'bps', r'^net\.if\.in\['),
    'out': ('Outbound', 'bps', r'^net\.if\.out\[')
}


for _key in ('ports_down','poe','poe_w','port_errors','load','rssi','clients','disconnects','free_disk','battery','fps','retention','channels_down','jitter',
             'video_ok','recording_age','frozen','video_quality','disk_ok'):
    _field=SERVICE_FIELDS[_key]
    FIELDS[_key]=(_field['label'][1], _field['unit'], r'(?!)')


def device(engine, hostid):
    snapshot = engine.snapshot()
    if snapshot['stale']:
        raise EngineError(snapshot['error'])
    host = next((d for d in snapshot['devices'] if d['id'] == hostid), None)
    if not host:
        raise EngineError('host_not_found')
    return host


def metrics(engine, hostid):
    host = device(engine, hostid)
    client = engine.client()
    rows = client.call('item.get', {'hostids': [hostid], 'filter': {'status': 0, 'value_type': [0, 3]},
        'output': ['key_', 'itemid', 'name', 'units', 'state', 'lastclock', 'lastvalue', 'delay', 'value_type']})
    now = int(time.time())
    result = []
    for row in rows:
        key = row['key_']
        field = next((f for f, (_, unit, pattern) in FIELDS.items() if key == 'homeii.snmp.'+f or
                      (re.search(pattern, key) and row.get('units') == unit)), None)
        if not field:
            continue
        stamp = int(row.get('lastclock') or 0)
        fresh = row.get('state') == '0' and 0 <= now-stamp <= max(90, interval_seconds(row['delay'])*3)
        try:
            value = float(row['lastvalue'])
        except (TypeError, ValueError):
            value = None
        result.append({'id': row['itemid'], 'field': field, 'label': row.get('name'), 'managed': key.startswith('homeii.snmp.'),
                       'unit': FIELDS[field][1], 'stamp': stamp, 'kind': int(row['value_type']),
                       'value': value if fresh and value is not None and math.isfinite(value) else None})
    response = {'metrics': result}
    if host.get('managed') and host.get('snmp_interface') is True:
        entries = network_items(client, hostid)
        enabled = [i for i in entries if i['key_'] in KEYS and i['status'] == '0']
        if entries:
            report = engine.network.report(host, now)
            primary = [i for i in enabled if i['key_'] in (PREFIX+'system', PREFIX+'interfaces')]
            state = 'disabled' if not enabled else 'receiving' if report else (
                'unavailable' if primary and all(i.get('state') == '1' or
                    (int(i.get('lastclock') or 0) and now-int(i['lastclock']) > TTL) for i in primary)
                else 'pending')
            response['network'] = {'state': state, 'stamp': report.get('stamp', 0),
                                   'owns_interface': owns_interface(entries)}
    return response


def interface_details(payload):
    alta = payload.get('snmp_profile') == 'alta'
    if 'snmp_profile' in payload and (not alta or payload.get('version') != 3 or payload.get('privacy') is not None):
        raise EngineError('invalid_request')
    if payload.get('version',2)==3:
        user=payload.get('username')
        # Alta's single password configures both USM keys. Never infer the profile from a missing key.
        auth = payload.get('auth')
        privacy = auth if alta else payload.get('privacy')
        if (not isinstance(user,str) or not 1<=len(user.strip())<=64 or
                any(not isinstance(v,str) or not 8<=len(v)<=128 for v in (auth, privacy))):
            raise EngineError('snmp_privacy_required')
        return {'version':3,'securityname':user.strip(),'securitylevel':2,'authprotocol':1 if alta else 3,
                'privprotocol':1,'authpassphrase':auth,'privpassphrase':privacy}
    community=payload.get('community')
    if payload.get('version',2)!=2 or not isinstance(community,str) or not 1<=len(community)<=128:
        raise EngineError('community_required')
    return {'version':2,'community':community}


def network_items(client, hostid, *, check_profile=False):
    extra = {'selectPreprocessing':['type','params','error_handler','error_handler_params']} if check_profile else {}
    return client.call('item.get', {'hostids':[hostid], 'filter':{'key_':list(KEYS)},
        'output':['key_', 'itemid', 'status', 'interfaceid', 'type', 'templateid', 'state', 'lastclock']+
                 (['snmp_oid'] if check_profile else []), **extra,
        'selectTags':['tag','value']})


def profile_changes(hostid, entries, enable):
    """Upgrade only exact stock 9.4 walks during an explicit re-enable."""
    def steps(item):
        return [{k:str(v) for k,v in step.items()} for step in item.get('preprocessing',[])]
    changes = []
    status = '0' if enable else '1'
    old = {r['key_']:r for r in profile_items(hostid, legacy=True)} if enable else {}
    new = {r['key_']:r for r in profile_items(hostid)} if enable else {}
    for row in entries:
        if row['status'] == status:
            continue
        change = {'itemid':row['itemid'], 'status':status}
        key = row['key_']
        if (enable and key in old and old[key]!=new[key] and row.get('snmp_oid')==old[key]['snmp_oid']
                and steps(row)==steps(old[key])):
            change.update(snmp_oid=new[key]['snmp_oid'], preprocessing=new[key]['preprocessing'])
        changes.append(change)
    return changes


def owns_interface(entries):
    return any(tag.get('tag') == INTERFACE_TAG and tag.get('value') == item['interfaceid']
               for item in entries if item['key_'] == PREFIX+'system' for tag in item.get('tags', []))


def create_items(client, host, payload, interfaces, items):
    """Use the existing main interface, or roll back a newly created one on failure."""
    interface = interfaces[0]['interfaceid'] if interfaces else client.call('hostinterface.create', {
        'hostid':host['id'], 'main':1, 'type':2, 'useip':1, 'ip':host['ip'], 'port':'161',
        'dns':'', 'details':interface_details(payload)})['interfaceids'][0]
    for item in items:
        item['interfaceid'] = interface
        if not interfaces and item['key_'] == PREFIX+'system':
            item['tags'] = [{'tag':INTERFACE_TAG, 'value':interface}]
    try:
        client.call('item.create', items)
    except EngineError:
        if not interfaces:
            client.call('hostinterface.delete', [interface])
        raise


def setup_metrics(engine, hostid, payload, *, network_device=None):
    with engine.lock:
        host = network_device or device(engine, hostid)
        if not host['managed']:
            raise EngineError('external_host')
        if 'network' in payload:
            return setup_network(engine, host, payload)
        oids = payload.get('oids', {})
        if not isinstance(oids, dict) or not oids or not set(oids).issubset(FIELDS):
            raise EngineError('invalid_request')
        if any(not isinstance(oid, str) or len(oid)>180 or not re.fullmatch(r'\.?1(?:\.\d{1,10}){3,40}', oid)
               for oid in oids.values()):
            raise EngineError('invalid_oid')
        client = engine.client()
        existing = client.call('item.get', {'hostids':[hostid], 'output':['key_'],
            'filter':{'key_':['homeii.snmp.' + key for key in oids]}})
        if existing:
            raise EngineError('metric_exists')
        interfaces = client.call('hostinterface.get', {'hostids':[hostid], 'filter':{'type':2, 'main':1},
                                                      'output':['interfaceid']})
        items = []
        for field, oid in oids.items():
            name, unit, _ = FIELDS[field]
            item = {'hostid':hostid, 'name':'HOMEii '+name, 'type':20,
                    'key_':'homeii.snmp.'+field, 'value_type':0, 'delay':'60s', 'units':'' if unit=='bool' else unit, 'snmp_oid':oid}
            if field in ('in','out'):
                item['preprocessing'] = [{'type':10,'params':'','error_handler':0,'error_handler_params':''},
                                         {'type':1,'params':'8','error_handler':0,'error_handler_params':''}]
            items.append(item)
        create_items(client, host, payload, interfaces, items)
        return {'ok':True}


def setup_network(engine, host, payload):
    """Enable only the reviewed LAN host. Leave external interfaces and manual OIDs intact."""
    enable, hostid, ip = payload['network'], host['id'], host['ip']
    if type(enable) is not bool or 'oids' in payload:
        raise EngineError('invalid_request')
    if ip != payload.get('expected_ip') or (enable and (host.get('identity_changed') or host.get('video_conflict'))):
        raise EngineError('identity_changed')
    if enable and (not local_address(ip) or host.get('local_host')):
        raise EngineError('network_local_only')
    client = engine.client()
    existing = network_items(client, hostid, check_profile=enable)
    replace = payload.get('replace_credentials') is True
    if replace and (not enable or not owns_interface(existing)):
        raise EngineError('network_interface_shared')
    if any(row['key_'] not in KEYS or str(row.get('type')) != '20' or str(row.get('templateid','0')) != '0'
           for row in existing):
        raise EngineError('metric_exists')
    interfaces = client.call('hostinterface.get', {'hostids':[hostid], 'filter':{'type':2, 'main':1},
                            'output':['interfaceid','ip','useip'], **({'selectItems':['itemid']} if replace else {})})
    if enable and interfaces and (interfaces[0].get('ip') != ip or str(interfaces[0].get('useip')) != '1'):
        raise EngineError('network_interface_mismatch')
    if existing:
        if enable and (not interfaces or any(r['interfaceid'] != interfaces[0]['interfaceid'] for r in existing)):
            raise EngineError('network_interface_mismatch')
        if replace:
            if {i['itemid'] for i in interfaces[0].get('items', [])} != {i['itemid'] for i in existing}:
                raise EngineError('network_interface_shared')
            client.call('hostinterface.update', {'interfaceid':interfaces[0]['interfaceid'],
                                                'details':interface_details(payload)})
            engine.network.forget(hostid, ip)
        changes = profile_changes(hostid, existing, enable)
        if changes:
            client.call('item.update', changes)
    elif enable:
        items = profile_items(hostid, host.get('device_type'), host.get('network_vendor'))
        create_items(client, host, payload, interfaces, items)
    if not enable:
        engine.network.forget(hostid, ip)
    engine.attempted = 0
    return {'ok': True, 'network': enable}

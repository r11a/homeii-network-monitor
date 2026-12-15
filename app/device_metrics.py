"""Read device telemetry from Zabbix. Provision only explicitly chosen, numeric SNMP metrics."""
import math
import re
import time
from .zabbix import EngineError, interval_seconds
from .guard_catalog import FIELDS as SERVICE_FIELDS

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
    device(engine, hostid)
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
    return {'metrics': result}


def interface_details(payload):
    if payload.get('version',2)==3:
        user=payload.get('username')
        secrets=[payload.get('auth'),payload.get('privacy')]
        if (not isinstance(user,str) or not 1<=len(user.strip())<=64 or
                any(not isinstance(v,str) or not 8<=len(v)<=128 for v in secrets)):
            raise EngineError('snmp_privacy_required')
        return {'version':3,'securityname':user.strip(),'securitylevel':2,'authprotocol':3,'privprotocol':1,
                'authpassphrase':secrets[0],'privpassphrase':secrets[1]}
    community=payload.get('community')
    if payload.get('version',2)!=2 or not isinstance(community,str) or not 1<=len(community)<=128:
        raise EngineError('community_required')
    return {'version':2,'community':community}


def setup_metrics(engine, hostid, payload):
    with engine.lock:
        host = device(engine, hostid)
        if not host['managed']:
            raise EngineError('external_host')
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
        if interfaces:
            interface = interfaces[0]['interfaceid']
        else:
            interface = client.call('hostinterface.create', {'hostid':hostid, 'main':1, 'type':2, 'useip':1,
                'ip':host['ip'], 'port':'161', 'dns':'', 'details':interface_details(payload)})['interfaceids'][0]
        items = []
        for field, oid in oids.items():
            name, unit, _ = FIELDS[field]
            item = {'hostid':hostid, 'interfaceid':interface, 'name':'HOMEii '+name, 'type':20,
                    'key_':'homeii.snmp.'+field, 'value_type':0, 'delay':'60s', 'units':'' if unit=='bool' else unit, 'snmp_oid':oid}
            if field in ('in','out'):
                item['preprocessing'] = [{'type':10,'params':'','error_handler':0,'error_handler_params':''},
                                         {'type':1,'params':'8','error_handler':0,'error_handler_params':''}]
            items.append(item)
        try:
            client.call('item.create', items)
        except EngineError:
            if not interfaces:
                client.call('hostinterface.delete', [interface])
            raise
        return {'ok':True}

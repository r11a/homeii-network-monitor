"""Device identity tests use documentation addresses and synthetic registry entries."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import api, core, engine_routes, vendor_lookup
from app.device_identity import RegistryHints, discovery_identity, neighbors, targets


spec = spec_from_file_location('ha_identity', Path(__file__).parents[1] /
                               'custom_components/homeii_network_monitor/identity.py')
ha = module_from_spec(spec)
spec.loader.exec_module(ha)

IP = '192.0.2.11'
MAC = '02:aa:bb:cc:dd:ee'
ROW = {'ip': IP, 'mac': MAC, 'vendor': 'Private / Randomized'}
HOST = {'id': '9', 'ip': IP, 'name': 'Operator label', 'groups': ['Lab'], 'status': 'online'}


def entry(**changes):
    return SimpleNamespace(**{'id': 'test', 'name': 'Tablet', 'name_by_user': 'Office tablet',
        'disabled_by': None, 'identifiers': set(), 'connections': {('mac', MAC.upper().replace(':', '-'))},
        'manufacturer': 'Maker', 'model': 'Tab 42', 'configuration_url': 'http://' + IP, **changes})


def registry(*devices, sensors=()):
    return ha.registry_matches(targets({IP: ROW}), devices, sensors, lambda _: 'test')


def test_precise_vendor_lookup_uses_longest_match_before_cache(tmp_path):
    for name, prefix, label in [('oui','001122','A'),('mam','0011223','B'),('oui36','001122345','C')]:
        (tmp_path / (name + '.csv')).write_text(f'Assignment,Organization Name\n{prefix},{label}\n')
    with patch.object(vendor_lookup, '_assignments', return_value=vendor_lookup._assignments(tmp_path)):
        assert vendor_lookup.lookup_vendor('00:11:22:11:22:33') == 'A'
        assert vendor_lookup.lookup_vendor('00:11:22:33:22:33') == 'B'
        assert vendor_lookup.lookup_vendor('00:11:22:34:5f:33') == 'C'
        assert vendor_lookup.lookup_vendor('00:11:22:33:22:33') == 'B'
        assert vendor_lookup.lookup_vendor(MAC) == 'Private / Randomized'
        assert not vendor_lookup.lookup_vendor('ff:ff:ff:ff:ff:ff')


def test_extended_metadata_is_opt_in():
    device = entry(sw_version='1.2', serial_number='LAB', identifiers={('onvif','test')})
    assert not {'serial','firmware','provider'}.intersection(next(iter(registry(device).values())))
    records = ha.registry_matches(targets({IP:ROW}), [device], [], lambda _:None, extended=True)
    record = next(iter(records.values()))
    assert (record['serial'], record['firmware'], record['provider']) == ('LAB','1.2','onvif')


def test_only_unambiguous_enabled_hardware_is_shared():
    assert not registry(entry(disabled_by='user'))
    assert not registry(entry(identifiers={('homeii_network_monitor','abc')}))
    assert not registry(entry(), entry(id='other'))
    assert not registry(entry(connections={('bluetooth', MAC)}))
    record, = registry(entry()).values()
    assert set(record) == {'address', 'via', 'name', 'manufacturer', 'model'}
    assert record['name'] == 'Office tablet' and record['via'] == 'mac'


def test_ip_hint_needs_both_sensor_and_management_url_and_never_sets_hardware_or_name():
    device = entry(connections=set())
    sensor = SimpleNamespace(entity_id='sensor.test_ipv4_address', state=IP, attributes={})
    assert not registry(device)
    assert not registry(entry(connections=set(), configuration_url=None), sensors=[sensor])
    records = registry(device, sensors=[sensor])
    for r in records.values():
        assert 'model' not in r and 'manufacturer' not in r
        r.update(model='Ignore', manufacturer='Ignore')
    hints = RegistryHints()
    assert hints.accept(records, {IP: ROW}) == 1
    with patch.object(core, 'read_proc_arp', return_value=[ROW]):
        d = hints.lookup([IP], core)[0]
    assert d['reported_name'] == 'Office tablet' and d['field_sources']['reported_name'] == 'ha_ip'
    assert not d['model'] and not d['manufacturer'] and not d['suggested_name']


def test_manual_label_is_not_a_hostname_and_adapter_is_not_equipment():
    with patch.object(core, 'read_proc_arp', return_value=[ROW]):
        d = discovery_identity({'devices': [HOST]}, core)['devices'][0]
    assert not any(d[k] for k in ('hostname', 'reported_name', 'manufacturer', 'model', 'vendor', 'suggested_name'))
    assert d['private_mac'] and d['name'] == HOST['name']


def test_changed_mac_clears_old_inventory_and_discovery_and_ambiguous_neighbors():
    hints = RegistryHints()
    assert hints.accept(registry(entry()), {IP: ROW}) == 1
    hints.remember_names([dict(ROW, hostname='saved.local')])
    changed = dict(ROW, mac='02:aa:bb:cc:dd:ff')
    previous = dict(HOST, registered_mac=MAC, hostname='saved.local', equipment={'model': 'Old'})
    with patch.object(core, 'read_proc_arp', return_value=[changed]):
        d = discovery_identity({'devices':[previous]}, core, hints.current())['devices'][0]
        assert d['identity_changed'] and not d['hostname'] and not d['reported_name'] and not d['model']
        assert not hints.lookup([IP], core)[0]['suggested_name']
    for other in (changed, dict(ROW, ip='192.0.2.99')):
        with patch.object(core, 'read_proc_arp', return_value=[ROW, other]):
            assert not neighbors(core)


def test_registry_rechecks_current_pair_and_expires():
    hints = RegistryHints()
    assert hints.accept(registry(entry()), {'192.0.2.12': ROW}) == 0
    assert hints.accept(registry(entry()), {IP: ROW}) == 1
    with patch.object(core, 'read_proc_arp', return_value=[ROW]):
        d = hints.lookup([IP], core)[0]
        assert d['suggested_name'] == 'Office tablet' and d['device_type'] == 'tablet'
        assert d['model'] == 'Tab 42' and d['manufacturer'] == 'Maker'
        hints.remember_names([dict(ROW, hostname='work.local')])
        assert hints.lookup([IP], core)[0]['hostname'] == 'work.local'
        with patch('app.device_identity.time.monotonic', return_value=float('inf')):
            assert not hints.lookup([IP], core)[0]['suggested_name']


def test_key_scope_rotation_preview_and_reassignment(tmp_path, monkeypatch):
    for mod in (api, core):
        monkeypatch.setattr(mod, 'BASE_DIR', tmp_path)
        monkeypatch.setattr(mod, 'zabbix_enabled', lambda: True)
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [ROW])
    monkeypatch.setattr(api, 'log_audit', lambda *args: None)
    monkeypatch.setattr(api, 'session_user', lambda _: {'role':'admin','username':'Test'})
    client = TestClient(api.app)
    engine = engine_routes.engine(tmp_path)
    engine.snapshot = lambda: dict(stale=False, counts={}, updated_at=1, devices=[], events=[])
    endpoint = '/api/ha/identities'
    def key(query=''):
        token = client.post('/api/engine/ha-token' + query).json()['token']
        return {'Authorization': 'Bearer ' + token}
    assert client.post(endpoint, headers=key(), json={}).status_code == 403
    scoped = key('?identities=true')
    assert client.post(endpoint, headers=scoped, json=[]).status_code == 400
    assert client.post(endpoint, headers=scoped, json=registry(entry())).json() == {'matched': 1}
    assert client.get('/api/engine/identity?ip=' + IP).json()['suggested_name'] == 'Office tablet'
    csv = client.post('/api/engine/import-preview', json={'csv': 'ip,name\n' + IP + ',Keep'}).json()['rows'][0]
    assert csv['name'] == 'Keep' and csv['model'] == 'Tab 42' and csv['mac'] == MAC
    with patch.object(engine, 'add_host') as create:
        assert client.post('/api/engine/hosts', json={'ip': IP, 'observed_mac':'different'}).json()['error'] == 'identity_changed'
        create.assert_not_called()
    key()
    assert not engine.identities.current()
    assert client.post(endpoint, headers=scoped, json={}).status_code == 403
    monkeypatch.setattr(api, 'session_user', lambda _: None)
    assert client.get('/api/engine/identity?ip=' + IP).status_code == 401


def test_imported_switch_type_overrides_ambiguous_equipment_name():
    from app.device_identity import resolve, proposal
    from app.video_inventory import enrich_video

    d = resolve(dict(HOST, managed=True, groups=['לזיהוי']), core, {IP: ROW}, {})
    catalog = {MAC: {'type': 'switch', 'name': 'Camera switch', 'providers': {'type': 'UniFi', 'name': 'UniFi'},
                     'history': [], 'stamp': 1}}
    assert proposal(enrich_video(d, catalog))['changes']['group'] == 'מתגים'


def test_different_models_with_same_maker_block_identity_edits():
    from app.device_identity import resolve, proposal

    hints = RegistryHints()
    hints.accept(registry(entry(model='Other', manufacturer='Acme')), {IP: ROW})
    host = dict(HOST, managed=True, name=IP, groups=['HOMEii'], equipment={'model':'Camera X','vendor':'Acme'})
    row = proposal(resolve(host, core, {IP: ROW}, hints.current()))
    assert row['conflict'] and not row['changes']


def test_review_preserves_labels_and_requires_reliable_type():
    from app.device_identity import proposal, resolve
    host = dict(HOST, managed=True, name=IP, groups=['HOMEii'])
    def check(device, vendor='Espressif Inc.'):
        return proposal(resolve(device, core, {IP:dict(ROW, mac='00:11:22:33:44:55', vendor=vendor)}, {}))
    assert check(host)['changes'] == {}
    assert check(host)['candidate'] == 'בית חכם'
    assert check(dict(host, hostname='cam-01.local'))['changes'] == {'name':'cam-01.local','group':'מצלמות'}
    assert check(dict(host, hostname='NVR-01'))['changes']['group'] == 'מקליטים'
    assert check(dict(host, hostname='switch-1',name='Edited',groups=['Office']))['changes'] == {}
    assert check(dict(host, hostname='switch-1',name='Edited',groups=['Office']))['alternative'] == 'מתגים'
    assert check(dict(host, hostname='switch-1',managed=False))['changes'] == {}
    assert check(dict(host, hostname='switch-1',registered_mac=MAC))['changes'] == {}
    assert check(host, 'Samsung Electronics')['changes'] == {}
    for vendor in ('Axis Communications AB', 'Provision-ISR'):
        guess = check(host, vendor)
        assert guess['candidate'] == 'מצלמות' and not guess['changes'] and not guess['manufacturer']
        assert check(dict(host, hostname='door-station-03'), vendor)['changes']['group'] == 'אינטרקום'
    for label, group in [('doorbell-3','אינטרקום'),('U6-Pro','נקודות גישה'),('DS-7608NI-K2','מקליטים'),
                         ('IPC-HDW1234','מצלמות'),('USW-24','מתגים'),('DS220+','אחסון'),
                         ('sonos-living-room','שמע'),('smart-ups','אל פסק'),('homeassistant','בקרים')]:
        pending = dict(host, groups=['לזיהוי'],hostname=label)
        assert check(pending)['changes']['group'] == group
        assert check(dict(pending,groups=['לזיהוי','Custom']))['changes'] == {'name':label}
        assert check(dict(pending,video_conflict=True))['changes'] == {}


def test_recheck_resolves_only_monitored_neighbors_in_scope(monkeypatch):
    from app import device_identity
    rows = [ROW, dict(ROW, ip='192.0.2.12', mac='00:11:22:33:44:55')]
    monkeypatch.setattr(core, 'read_proc_arp', lambda: rows)
    devices = [HOST, dict(HOST, id='10', ip='192.0.2.12'), dict(HOST, id='11', ip='192.0.2.13')]
    with patch.object(device_identity.socket, 'gethostbyaddr', return_value=('door-station.lan', [], [])) as query:
        assert device_identity.refresh_names(devices, core, '9') == {IP: 'door-station'}
        query.assert_called_once_with(IP)
    with patch.object(device_identity.socket, 'gethostbyaddr', side_effect=OSError) as query:
        assert not device_identity.refresh_names(devices, core)
        assert query.call_count == 2
    hints = RegistryHints()
    assert hints.sync_state() == 'missing'
    hints.accept({}, {})
    assert hints.sync_state() == 'empty'
    hints.batch = (1, {})
    assert hints.sync_state() == 'expired'


def test_review_endpoint_checks_permissions_and_prevents_stale_changes(tmp_path, monkeypatch):
    for mod in (api, core):
        monkeypatch.setattr(mod, 'BASE_DIR', tmp_path)
        monkeypatch.setattr(mod, 'zabbix_enabled', lambda: True)
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [ROW])
    monkeypatch.setattr(api, 'log_audit', lambda *args: None)
    actor = {'role':'viewer', 'username':'Test'}
    monkeypatch.setattr(api, 'session_user', lambda _: actor)
    client = TestClient(api.app)
    engine = engine_routes.engine(tmp_path)
    host = dict(HOST, managed=True, name=IP, groups=['לזיהוי'])
    engine.snapshot = lambda **kw: dict(stale=False, devices=[host])
    engine.discoveries = lambda include_known: {'devices':[{'ip':IP,'name':'cam-01'}] if include_known else []}
    endpoint = '/api/engine/identity-review'
    assert client.get(endpoint).status_code == 403
    actor['role']='admin'
    row, = client.get(endpoint).json()['rows']
    assert row['changes'] == {'name':'cam-01','group':'מצלמות'}
    assert client.get(endpoint+'?focus=9').json()['rows'] == [row]
    assert not client.get(endpoint+'?focus=10').json()['rows']
    with patch('app.device_identity.refresh_names', return_value={IP:'door-station'}) as refresh:
        updated = client.get(endpoint+'?focus=9&refresh=true').json()
        assert updated['rows'][0]['changes'] == {'name':'door-station', 'group':'אינטרקום'}
        assert updated['registry_state'] == 'missing'
        refresh.assert_called_once_with([host], core, '9')
    body = dict(row['changes'], expected={k:row[k] for k in ('ip','mac','name','groups')})
    with patch.object(engine, 'update_host', return_value={'ok':True}) as update:
        assert client.post('/api/engine/hosts/9/update', json=body).json()['ok']
        host['name']='Edited'
        assert client.post('/api/engine/hosts/9/update', json=body).json()['error']=='identity_changed'
        update.assert_called_once_with('9',row['changes'])

def test_host_identity_selects_active_lan_and_does_not_use_dns_or_duplicate_arp(monkeypatch):
    from app import local_host
    monkeypatch.setenv('HOMEII_BUNDLED_ZABBIX', '1')
    monkeypatch.setenv('SUPERVISOR_TOKEN', 'TEST_ONLY')
    monkeypatch.setattr(local_host, '_cache', (0, {}))
    def iface(name, ip):
        return {'ifname':name, 'flags':['UP'], 'address':MAC,
                'addr_info':[{'family':'inet6','scope':'global','local':'2001:db8::10'},
                             {'family':'inet','scope':'global','local':ip}]}
    interfaces = [iface('docker0','172.17.0.1'), iface('hassio','172.30.32.1'),
                  iface('wlan0','192.0.2.99'), iface('eth0',IP)]
    assert local_host._interface(interfaces, []) is None
    routes = [{'dev':'eth0','metric':5}, {'dev':'wlan0','metric':20}]
    with patch.object(local_host, '_ip', side_effect=[interfaces, routes]), \
         patch.object(local_host, '_hardware', side_effect=['Lab board', 'Test maker']), \
         patch.object(local_host, '_system', return_value={'hassos':'17.0', 'hostname':'my-ha',
                      'machine':'test-board', 'machine_id':'PRIVATE'}), \
         patch.object(core,'read_proc_arp',return_value=[dict(ROW,ip='192.0.2.99')]):
        assert list(neighbors(core)) == [IP]
        identity, = RegistryHints().lookup([IP],core)
        assert identity['local_host'] and identity['suggested_name']=='Home Assistant OS'
        assert identity['model']=='Lab board' and identity['platform']=='Home Assistant OS 17.0'
        assert identity['manufacturer']=='Test maker' and identity['suggested_group']=='שרתים'
        assert 'TEST_ONLY' not in str(identity) and 'PRIVATE' not in str(identity)
        result = discovery_identity({'devices':[HOST, dict(HOST,registered_mac='00:11:22:33:44:55')]},core)
        assert result['devices'][0]['name']=='Operator label'
        assert result['devices'][1]['identity_changed'] and not result['devices'][1].get('local_host')
    monkeypatch.delenv('HOMEII_BUNDLED_ZABBIX')
    assert not local_host.local_host()


def test_no_external_supervisor_redirect():
    from app.local_host import _system
    with patch('app.local_host.http.client.HTTPConnection') as conn:
        conn.return_value.getresponse.return_value.status = 302
        assert not _system('test')
        assert conn.return_value.request.call_count == 1
        conn.return_value.close.assert_called_once()

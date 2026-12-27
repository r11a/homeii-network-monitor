"""Offline acceptance checks for the security and service desk."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import time
import json

import pytest
from fastapi.testclient import TestClient

from app import api, core, engine_routes
from app.incident_desk import IncidentDesk
from app.zabbix import EngineError


@pytest.fixture()
def stack(tmp_path, monkeypatch):
    for module in (core, api):
        monkeypatch.setattr(module, 'BASE_DIR', tmp_path)
        monkeypatch.setattr(module, 'zabbix_enabled', lambda: True)
    monkeypatch.setattr(core, 'DB_PATH', tmp_path / 'test.db')
    core.init_db()
    engine = engine_routes.engine(tmp_path)
    current = {
        'id': '42',
        'ip': '192.0.2.2',
        'name': 'Camera 1',
        'groups': ['Cameras'],
        'status': 'online',
        'last_check': int(time.time()),
        'latency_ms': 5,
        'parent': '',
        'loss_percent': 0,
        'managed': True,
    }
    snapshot = {
        'devices': [current],
        'events': [],
        'stale': False,
        'updated_at': int(time.time()),
        'counts': {},
    }
    engine.snapshot = lambda **kw: snapshot
    actor = {'username': 'operator', 'role': 'admin'}
    monkeypatch.setattr(api, 'session_user', lambda _: actor)
    monkeypatch.setattr(api, 'log_audit', lambda *a: None)
    return SimpleNamespace(
        engine=engine, actor=actor, snap=snapshot, host=current, client=TestClient(api.app)
    )


def guard(stack):
    assert importlib.util.find_spec('app.guard'), 'Service checks are missing'
    from app.guard import Guard

    return Guard(IncidentDesk(core, stack.engine))


def test_grouping_preserves_raw_cases_and_filters_both_feeds_until_recovery(stack, monkeypatch):
    from app.incident_desk import correlate
    from app.guard_routes import guard_for
    g = guard_for(core)
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    rules = g.desk.rules(dict(enabled=True, minutes=1, recovery=True, severity=0))
    now = int(time.time())
    stack.host.update(status='offline')
    stack.snap['events'] = [dict(id='8', name='Camera unavailable by ICMP ping', hostids=['42'],
                                 severity=4, since=now-100, acknowledged=False)]
    correlate(stack.snap)
    with core.db() as db:
        for code in ('missing.latency', 'missing.loss', 'loss'):
            g._flag(db,g.source,rules,'42','Camera',code,'zabbix',now-90,True)
        g._flag(db,g.source,rules,'42','Camera','missing.loss','manual',now-90,True)
    g.desk.observe(stack.snap)
    assert len(g.desk.enrich(stack.snap,True)['notifications'])==3
    g.observe(stack.snap, now)
    g.triage(stack.snap, now)
    hidden = {e['id'] for e in stack.snap['service_events'] if e.get('related_to')=='8'}
    assert len(hidden) == stack.snap['grouped_count'] == 2
    assert stack.snap['guard_count'] == 4
    assert sum(bool(e.get('symptom')) for e in g.dashboard(stack.snap)['findings']) == 2
    for key, for_ha in [('browser_feed',False),('notifications',True)]:
        ids = {r['id'] for r in g.desk.enrich(stack.snap,for_ha)[key]}
        assert len(ids)==3 and '8' in ids and not hidden.intersection(ids)
    for change in ({'events_truncated':True},{'stale':True},{'events':[]},
                   {'events':[dict(stack.snap['events'][0],suppressed=True)]}):
        other = dict(stack.snap, **change)
        g.triage(other,now)
        assert not other['grouped_count']
    stack.host.update(status='online')
    g.observe(stack.snap,now+60)
    g.triage(stack.snap,now+60)
    assert stack.snap['grouped_count']==0 and stack.snap['guard_count']==4
    with core.db() as db:
        for code in ('missing.latency','missing.loss'):
            g._flag(db,g.source,rules,'42','Camera',code,'zabbix',now+60,False)
    assert len(g.dashboard(stack.snap)['closed'])==2
    assert not any(e['id'] in hidden for e in g.desk.enrich(stack.snap, True)['notifications'])


def test_health_counts_measured_outages_and_excludes_maintenance(stack):
    g = guard(stack)
    now = int(time.time())
    stack.host['status']='offline'
    stack.snap['devices'].append(dict(stack.host, id='43',status='maintenance'))
    g.desk.cycle('journal', now=now)
    g.desk.cycle('collector', now=now)
    health = g.monitor_health(stack.snap,now)
    assert health['state']=='ok' and health['rows'][0]['current']==health['rows'][0]['total']==1
    stack.host['status']='unknown'
    g.desk.cycle('collector',False,now+10)
    health = g.monitor_health(stack.snap,now+100)
    rows = {r['key']:r for r in health['rows']}
    assert rows['probes']['current']==0 and rows['journal']['state']=='late'
    assert rows['collector']['state']=='error' and rows['collector']['stamp']==now
    assert 'disk' not in rows and 'ha' not in rows and health['state']=='partial'
    stack.host['snmp_interface']=True
    (stack.engine.directory/'home-assistant-token.sha256').touch()
    rows = {r['key']:r for r in g.monitor_health(stack.snap,now+1000,admin=True)['rows']}
    assert rows['ha']['state']=='late' and rows['snmp']['current']==0 and 'disk' in rows


def test_address_check_resets_on_gap_and_blocks_inventory_collisions(stack, monkeypatch):
    g = guard(stack)
    now = int(time.time())-480
    mac = '00:11:22:33:44:55'
    stack.host.update(registered_mac=mac, ip='10.0.0.5')
    row = dict(ip='10.0.0.9',mac=mac)
    monkeypatch.setattr(core,'read_proc_arp',lambda:[row])
    monkeypatch.setattr(stack.engine,'update_host',lambda *a,**k:pytest.fail('unexpected write'))
    def check(offset):
        g.observe(stack.snap,now+offset)
        return g.dashboard(stack.snap,now+offset)['findings'][0]
    assert check(0)['move_state']=='seen' and check(0)['observations']==1
    assert check(60)['move_state']=='verified'
    assert check(360)['move_state']=='seen'
    stack.snap['devices'].append(dict(stack.host,id='51',ip='10.0.0.10'))
    case=check(420)
    assert case['move_state']=='conflict'
    with pytest.raises(EngineError):
        g.move(case['id'],'operator')
    stack.snap['devices'].pop()
    stack.engine.archived['51'] = dict(ip=row['ip'])
    with pytest.raises(EngineError):
        g.move(case['id'],'operator')


def test_address_move_is_remembered_deduplicated_and_rechecked(stack, monkeypatch):
    g = guard(stack)
    mac = '00:11:22:33:44:55'
    row = {'ip': stack.host['ip'], 'mac': mac, 'vendor': 'Lab'}
    g.desk.rules({'enabled': True, 'minutes': 10, 'recovery': True, 'severity': 4})
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    g.observe(stack.snap)
    row['ip'] = '192.0.2.90'
    stack.host['status'] = 'offline'
    for _ in range(2):
        guard(stack).observe(stack.snap, discovered=[row])
    (event,) = g.dashboard(stack.snap)['findings']
    assert (
        event['code'] == 'ip_changed' and event['new_ip'] == row['ip'] and event['old_ip'] == stack.host['ip']
    )
    path = '/api/engine/guard/' + str(event['id']) + '/move'
    (notice,) = g.desk.enrich(stack.snap, for_ha=True)['notifications']
    assert notice['old_ip'] == stack.host['ip'] and notice['new_ip'] == row['ip']
    assert g.pending_moves()['count'] == 1
    g.triage(stack.snap)
    move, = stack.snap['service_events']
    assert (move['old_ip'], move['new_ip']) == ('192.0.2.2', '192.0.2.90')
    stack.actor['role'] = 'user'
    assert stack.client.post(path, json={}).status_code == 403
    stack.actor['role'] = 'admin'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row, dict(row, ip='192.0.2.99')])
    assert stack.client.post(path, json={}).status_code == 400
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    updates = []
    stack.engine.update_host = lambda host, body, **kw: updates.append((host, body, kw))
    assert stack.client.post(path, json={}).status_code == 200
    assert updates == [('42', {'ip': row['ip']}, {'verified_mac': mac})]
    assert not g.dashboard(stack.snap)['findings']


def test_approved_address_move_keeps_alta_pairing_and_original_pin(stack, monkeypatch):
    from app import alta_poe

    g = guard(stack)
    mac, old, new = '00:11:22:33:44:55', '10.0.1.2', '10.0.1.3'
    stack.host.update(ip=old, registered_mac=mac, name='Main switch')
    row = {'ip': new, 'mac': mac, 'vendor': 'Alta'}
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    g.observe(stack.snap)
    event, = g.dashboard(stack.snap)['findings']
    path = '/api/engine/guard/' + str(event['id']) + '/move'
    model = 'S8-POE'
    paired = alta_poe._folder(stack.engine, g.source, stack.host, model)
    target = alta_poe._folder(stack.engine, g.source, dict(stack.host, ip=new), model)
    paired.mkdir(parents=True)
    (paired / 'identity').write_text('test-only')
    (paired / 'identity.pub').write_text('ssh-ed25519 ' + 'A' * 68 + ' HNM-PoE')
    (paired / 'known_hosts').write_text(old + ' ssh-rsa ' + 'A' * 140 + '\n')
    (paired / 'enabled').touch()
    original = alta_poe._status(paired)
    updates = []

    def update(host, data, verified_mac):
        updates.append((host, data, verified_mac))
        if len(updates) == 1:
            raise EngineError('identity_changed')
        stack.host.update(data)

    monkeypatch.setattr(stack.engine, 'update_host', update)
    row['mac'] = '00:11:22:33:44:56'
    assert stack.client.post(path, json={}).status_code == 400
    assert not updates and paired.exists() and not target.exists()
    row['mac'] = mac
    target.mkdir()
    assert stack.client.post(path, json={}).status_code == 400
    assert not updates and paired.exists() and target.exists()
    target.rmdir()
    assert stack.client.post(path, json={}).status_code == 400
    assert len(updates) == 1 and alta_poe._status(paired) == original and not target.exists()
    # A cold neighbor cache is refreshed only for the pending target. Ping alone is insufficient.
    fresh = []
    monkeypatch.setattr(core, 'read_proc_arp', lambda: fresh)
    monkeypatch.setattr(core, 'ping', lambda ip: ip == new)
    assert stack.client.post(path, json={}).status_code == 400
    assert len(updates) == 1
    def refresh(ip):
        assert ip == new
        fresh.append(row)
        return True
    monkeypatch.setattr(core, 'ping', refresh)
    assert stack.client.post(path, json={}).status_code == 200
    assert updates[-1] == ('42', {'ip': new}, mac) and stack.host['name'] == 'Main switch'
    assert not paired.exists() and alta_poe._status(target) == original
    assert (target / 'identity').read_text() == 'test-only'

    def read(args, timeout):
        assert args[0] == 'ssh' and args[-2] == 'root@' + new
        assert 'HostKeyAlias=' + old in args and 'StrictHostKeyChecking=yes' in args
        assert 'UserKnownHostsFile=' + str(target / 'known_hosts') in args
        return SimpleNamespace(returncode=1, stderr='Host key verification failed')

    monkeypatch.setattr(alta_poe, '_run', read)
    report = {'poe_model': model}
    assert alta_poe.poll(stack.engine, g.source, stack.host, report) == {'state': 'host_changed'}
    assert alta_poe.poll(stack.engine, g.source, dict(stack.host, ip=old), report) is None


def test_auto_ip_opt_in_only_follows_new_verified_moves_and_notifies(stack, monkeypatch):
    from app.guard_routes import guard_for
    g = guard_for(core)
    mac, old, new = '00:11:22:33:44:55', '10.0.1.2', '10.0.1.3'
    stack.host.update(ip=old, registered_mac=mac, name='Main switch')
    row = {'ip': '10.0.1.4', 'mac': mac}
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    updates = []

    def update(host, data, verified_mac):
        updates.append((host, data, verified_mac))
        stack.host.update(data)

    monkeypatch.setattr(stack.engine, 'update_host', update)
    monkeypatch.setattr(core, 'ping', lambda ip: ip == new)
    now = int(time.time()) - 240
    path = '/api/engine/rules'
    policy = stack.client.get(path).json()
    assert policy['follow_ip'] is False
    g.observe(stack.snap, now)
    stack.actor['role'] = 'user'
    assert stack.client.post(path, json=dict(policy, follow_ip=True)).status_code == 403
    stack.actor['role'] = 'admin'
    assert stack.client.post(path, json=dict(policy, follow_ip='yes')).status_code == 400
    policy.update(enabled=True, follow_ip=True, recovery=True)
    assert stack.client.post(path, json=policy).json() == policy
    assert 'follow_ip' not in g.desk.rules()
    g.observe(stack.snap, now+60)
    assert not updates and g.pending_moves()['count'] == 1
    row['ip'] = new
    g.observe(stack.snap, now+120)
    assert not updates
    # A routine settings save must not reset the opt-in boundary.
    assert stack.client.post(path, json=policy).json() == policy
    assert guard(stack).observe(stack.snap, now+180)
    g.observe(stack.snap, now+240)
    assert updates == [('42', {'ip': new}, mac)] and stack.host['name'] == 'Main switch'
    assert g.pending_moves()['count'] == 0
    item, = g.pending_moves()['recent']
    assert (item['host'], item['name'], item['old_ip'], item['new_ip']) == ('42', 'Main switch', old, new)
    assert any(e['actor'] == 'HNM' for e in g.desk.timeline('42', addresses=True)['entries'])
    alert = g.desk.enrich(stack.snap, for_ha=True)['notifications'][-1]
    assert alert['action'] == 'recovered' and alert['new_ip'] == new and 'automatically' in alert['detail']
    assert stack.client.post(path, json=dict(policy, follow_ip=False)).json()['follow_ip'] is False
    assert g.follow_ip() is None


def test_automatic_move_requires_stable_unique_registered_live_mac(stack, monkeypatch):
    g = guard(stack)
    g.follow_ip(True)
    now = int(time.time()) - 300
    mac = '00:11:22:33:44:55'
    stack.host.update(ip='10.0.0.2')
    row = {'ip': stack.host['ip'], 'mac': mac}
    rows = [row]
    monkeypatch.setattr(core, 'read_proc_arp', lambda: rows)
    monkeypatch.setattr(core, 'ping', lambda ip: True)
    monkeypatch.setattr(stack.engine, 'update_host', lambda *a, **k: pytest.fail('unexpected move'))
    g.observe(stack.snap, now)
    row['ip'] = '10.0.0.3'
    g.observe(stack.snap, now+60)
    g.observe(stack.snap, now+120)  # learned MAC only
    stack.host['registered_mac'] = mac
    rows.append(dict(row, ip='10.0.0.4'))
    g.observe(stack.snap, now+180)
    rows.pop()
    monkeypatch.setattr(core, 'ping', lambda ip: False)
    g.observe(stack.snap, now+240)
    def changed_before_write(ip):
        row['mac'] = '00:11:22:33:44:56'
        return True
    monkeypatch.setattr(core, 'ping', changed_before_write)
    g.observe(stack.snap, now+300)
    assert row['mac'] != mac and g.pending_moves()['count'] == 1


def test_address_move_requires_unique_unmonitored_destination(stack, monkeypatch):
    g = guard(stack)
    stack.host['registered_mac'] = '00:11:22:33:44:55'
    row = {'mac': stack.host['registered_mac'], 'ip': '192.0.2.90'}
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    stack.snap['devices'].append(dict(stack.host, id='52', ip=row['ip'], registered_mac=''))
    g.observe(stack.snap)
    assert not g.dashboard(stack.snap)['findings']


def test_move_from_enrollment_and_return_keeps_history(stack, monkeypatch):
    g = guard(stack)
    stack.host['registered_mac'] = '00:11:22:33:44:55'
    row = {'mac': stack.host['registered_mac'], 'ip': '192.0.2.50'}
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    g.observe(stack.snap)
    assert g.pending_moves()['count'] == 1
    row['ip'] = stack.host['ip']
    g.observe(stack.snap)
    assert g.pending_moves()['count'] == 0
    assert g.dashboard(stack.snap)['closed'][0]['new_ip'] == '192.0.2.50'
    row['ip'] = '192.0.2.60'
    g.observe(stack.snap)
    assert g.dashboard(stack.snap)['findings'][0]['new_ip'] == '192.0.2.60'


def test_local_listener_handles_port_conflict_and_ignores_other_subnets(monkeypatch):
    import ipaddress
    import threading
    from unittest.mock import MagicMock
    from app import video_signals as signals

    inbox = signals.VideoSignals()
    stop = threading.Event()
    link = ipaddress.IPv4Interface('192.168.10.1/24')
    monkeypatch.setattr(signals, 'interfaces', lambda: [link])
    packet = b'<Hello><Scopes>onvif://www.onvif.org/type/video_encoder</Scopes></Hello>'
    sock = MagicMock()
    sock.__enter__.return_value = sock
    sock.recvfrom.side_effect = [(packet, ('192.168.11.4', 1)), (packet, ('192.168.10.4', 1))]
    monkeypatch.setattr(signals.socket, 'socket', MagicMock(side_effect=[sock, OSError()]))

    def ready(*args):
        if sock.recvfrom.call_count == 1:
            assert inbox.active == {'ONVIF'}
            stop.set()
        return [sock], [], []

    monkeypatch.setattr(signals.select, 'select', ready)
    inbox.run(stop)
    assert list(inbox.snapshot()[0]) == ['192.168.10.4']
    assert not inbox.active
    sock.sendto.assert_not_called()
    sock.__exit__.assert_called_once()


def test_manual_video_discovery_is_local_correlated_and_persists_only_matched_hardware(stack, monkeypatch):
    import ipaddress
    import socket
    from unittest.mock import MagicMock
    from app import video_signals as signals

    c = stack.client
    path = '/api/engine/discovery/video'
    stack.host.update(registered_mac='02:00:00:00:01:22', ip='192.168.10.22', critical=False, icon='dome')
    stack.engine.discoveries = lambda **kw: {'rules': [], 'devices': []}
    stack.snap['devices'].append(
        dict(stack.host, id='43', registered_mac='', ip='192.168.10.10', name='Lobby')
    )
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'mac': '02:00:00:00:01:10', 'ip': '192.168.10.10'}])
    link = ipaddress.IPv4Interface('192.168.10.1/24')
    monkeypatch.setattr(
        signals, 'interfaces', lambda **kw: [link, link, ipaddress.IPv4Interface('203.0.113.1/24')]
    )
    monkeypatch.setattr(signals.uuid, 'uuid4', MagicMock(side_effect=['first', 'second']))
    onvif, sadp = MagicMock(), MagicMock()
    onvif.__enter__.return_value = onvif
    sadp.__enter__.return_value = sadp
    hello = b'<Hello><Scopes>onvif://www.onvif.org/type/video_encoder</Scopes></Hello>'
    stack.engine.video.accept(hello, 'ONVIF', '192.168.10.80', int(time.time()))
    reply = b"""<Envelope><Header><RelatesTo>urn:uuid:first</RelatesTo></Header><Body>
    <ProbeMatches><ProbeMatch><Types>tds:Device</Types><Scopes>onvif://www.onvif.org/type/video_encoder
    onvif://www.onvif.org/hardware/P3265-LVE onvif://www.onvif.org/manufacturer/AXIS
    onvif://www.onvif.org/name/West</Scopes></ProbeMatch></ProbeMatches></Body></Envelope>"""
    recorder = b"""<ProbeMatch><Uuid>SECOND</Uuid><MAC>02-00-00-00-01-22</MAC>
    <IPv4Address>192.168.10.22</IPv4Address><DeviceDescription>DS-7608NI-K2</DeviceDescription>
    <DeviceSN>private</DeviceSN></ProbeMatch>"""
    onvif.recvfrom.side_effect = [
        (reply, ('192.168.11.7', 1)),
        (reply.replace(b'first', b'old'), ('192.168.10.7', 1)),
        (reply, ('192.168.10.10', 1)),
        (reply, ('192.168.10.10', 1)),
        (reply, ('192.168.10.30', 1)),
    ]
    sadp.recvfrom.return_value = (recorder, ('192.168.10.22', 1))
    sock = MagicMock(side_effect=[onvif, sadp])
    selector = MagicMock(side_effect=[([onvif, sadp], [], [])] + [([onvif], [], [])] * 4 + [([], [], [])])
    stack.actor['role'] = 'user'
    assert c.post(path, json={}).status_code == 403
    stack.actor['role'] = 'admin'
    with monkeypatch.context() as m:
        m.setattr(signals.socket, 'socket', sock)
        m.setattr(signals.select, 'select', selector)
        report, sent = stack.engine.video.discover()
    assert sent == {'ONVIF': 1, 'SADP': 1} and len(report) == 3
    for device, port in [(onvif, 3702), (sadp, 37020)]:
        device.sendto.assert_called_once()
        packet, address = device.sendto.call_args.args
        assert address == (signals.MULTICAST, port)
        assert b'Probe' in packet
        device.setsockopt.assert_any_call(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        device.__exit__.assert_called_once()
    assert b'inquiry' in sadp.sendto.call_args.args[0]
    assert c.post(path, json={}).status_code == 429
    monkeypatch.setattr(stack.engine.video, 'discover', lambda: (report, sent))
    response = c.post(path, json={})
    assert response.status_code == 200 and 'private' not in response.text
    assert response.json()['updated'] == 2 and response.json()['new'] == 1
    assert c.post(path, json={}).json()['updated'] == 0
    stack.engine.video = signals.VideoSignals()
    stored = c.get('/api/engine/devices').json()['devices']
    items = {d['id']: d for d in stored}
    assert items['42']['manufacturer'] == 'Hikvision' and items['42']['manufacturer_inferred']
    assert items['42']['model'] == 'DS-7608NI-K2' and items['42']['device_type'] == 'recorder'
    assert items['42']['icon'] == 'dome' and items['42']['groups'] == ['Cameras']
    assert items['43']['manufacturer'] == 'AXIS' and items['43']['model'] == 'P3265-LVE'
    assert items['43']['name'] == 'Lobby' and items['43']['reported_name'] == 'West'
    saved = next(stack.engine.directory.glob('video-*.json')).read_text(encoding='utf8')
    assert 'private' not in saved and len(json.loads(saved)) == 2


def test_focused_recheck_only_saves_selected_device_and_checks_all_replies(stack, monkeypatch):
    path = '/api/engine/discovery/video?focus='
    stack.host.update(registered_mac='00:11:22:33:44:55', manual_identity={'model': 'Custom'})
    other = dict(stack.host, id='43', ip='192.0.2.3', registered_mac='00:11:22:33:44:66', manual_identity={})
    stack.snap['devices'].append(other)
    replies = {d['ip']: dict(ip=d['ip'], mac=d['registered_mac'], protocol='ONVIF',
                            model='P3265-LVE', manufacturer='AXIS', type='camera') for d in (stack.host, other)}
    monkeypatch.setattr(stack.engine.video, 'discover', lambda: (replies, {'ONVIF': 1}))
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    stack.engine.discoveries = lambda **kw: {'devices': []}
    assert stack.client.post(path+'99', json={}).json()['error'] == 'host_not_found'
    replies['192.0.2.9'] = dict(replies[stack.host['ip']], ip='192.0.2.9')
    assert stack.client.post(path+'42', json={}).json()['devices'][0]['state'] == 'conflict'
    del replies['192.0.2.9']
    result = stack.client.post(path+'42', json={}).json()
    assert result['updated'] == 1 and [r['id'] for r in result['devices']] == ['42']
    rows = stack.client.get('/api/engine/identity-review').json()['rows']
    assert rows[0]['model'] == 'Custom' and rows[0]['manufacturer'] == 'AXIS'
    assert not rows[1]['model'] and not rows[1]['manufacturer']


def test_manual_video_discovery_does_not_bind_conflicting_addresses(stack, monkeypatch):
    path = '/api/engine/discovery/video'
    mac = '02:00:00:00:01:12'
    report = {
        'protocol': 'SADP',
        'ip': stack.host['ip'],
        'mac': mac,
        'manufacturer': 'Hikvision',
        'model': 'DS-7608NI-K2',
        'type': 'recorder',
        'name': 'NVR',
    }
    records = {report['ip']: report}
    monkeypatch.setattr(stack.engine.video, 'discover', lambda: (records, {'ONVIF': 0, 'SADP': 1}))
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])

    def check():
        result = stack.client.post(path, json={}).json()
        assert result['updated'] == 0 and result['review'] > 0
        assert not list(stack.engine.directory.glob('video-*.json'))
        return result['devices'][0]['state']

    assert check() == 'review'
    stack.host['registered_mac'] = '02:00:00:00:01:13'
    assert check() == 'conflict'
    stack.host.update(registered_mac=mac, equipment={'model': 'Different'})
    assert check() == 'conflict'
    stack.host['equipment'] = {}
    stack.snap['devices'].append(dict(stack.host, id='99', ip='192.0.2.99'))
    assert check() == 'review'
    stack.snap['devices'].pop()
    records['192.0.2.99'] = dict(report, ip='192.0.2.99')
    assert check() == 'conflict'
    stack.snap['stale'] = True
    assert stack.client.post(path, json={}).status_code == 502


def test_video_discovery_merges_dual_reports_and_preserves_manual_metadata(stack, monkeypatch):
    import copy
    from app.video_inventory import load
    from app.video_signals import VideoSignals

    path = '/api/engine/discovery/video'
    mac = '02:00:00:00:01:12'
    stack.host.update(registered_mac=mac, groups=['Front'], name='My camera')
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    uploaded = {'mac': mac, 'name': 'Installer label', 'model': 'DS-2CD1234', 'firmware': '1.0'}
    assert (
        stack.client.post(
            '/api/engine/video-inventory',
            json={'source': 'onvif', 'text': json.dumps(uploaded), 'commit': True},
        ).status_code
        == 200
    )
    sadp = {
        'ip': stack.host['ip'],
        'mac': mac,
        'type': 'camera',
        'name': 'Camera',
        'model': 'DS-2CD1234',
        'manufacturer': 'Hikvision',
        'inferred_maker': True,
        'stamp': 50,
        'protocol': 'SADP',
    }
    onvif = dict(sadp, mac='', protocol='ONVIF', inferred_maker=False)
    merged = VideoSignals.merge([sadp, onvif, sadp])
    (row,) = merged.values()
    assert row['protocol'] == 'SADP + ONVIF' and not row['inferred_maker']
    monkeypatch.setattr(stack.engine.video, 'discover', lambda: (merged, {'ONVIF': 1, 'SADP': 1}))
    reply = stack.client.post(path, json={}).json()
    assert reply['updated'] == 1 and len(reply['devices']) == 1
    record = load(stack.engine, guard(stack).source)[mac]
    assert record['name'] == 'Installer label' and record['firmware'] == '1.0' and record['type'] == 'camera'
    assert not record['manufacturer_inferred']
    before = copy.deepcopy(record)
    merged.update(VideoSignals.merge([onvif, dict(sadp, model='Different')]))
    assert stack.client.post(path, json={}).json()['review'] == 1
    assert before == load(stack.engine, guard(stack).source)[mac]


def test_manual_video_discovery_reports_no_interfaces_and_no_replies(stack, monkeypatch):
    from app import video_signals

    path = '/api/engine/discovery/video'
    monkeypatch.setattr(video_signals, 'interfaces', lambda **kw: [])
    assert stack.client.post(path, json={}).json()['error'] == 'video_discovery_unavailable'
    monkeypatch.setattr(stack.engine.video, 'discover', lambda: ({}, {'ONVIF': 1, 'SADP': 0}))
    assert stack.client.post(path, json={}).json()['devices'] == []


def test_video_announcements_are_merged_with_discovery(stack, monkeypatch):
    from app.video_signals import TTL

    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    stack.engine.discoveries = lambda **kw: {
        'rules': [],
        'devices': [{'ip': '192.0.2.7', 'name': '192.0.2.7'}],
    }
    video = stack.engine.video
    now = int(time.time())
    hello = b"""<Envelope><Hello><Types>dn:NetworkVideoTransmitter</Types>
    <Scopes>onvif://www.onvif.org/hardware/P3265-LVE onvif://www.onvif.org/name/Front%20Door
    onvif://www.onvif.org/manufacturer/AXIS</Scopes><XAddrs>http://user:secret@example.test/</XAddrs>
    </Hello></Envelope>"""
    sadp = b"""<ProbeMatch><MAC>02-00-00-00-00-12</MAC><IPv4Address>192.0.2.12</IPv4Address>
    <DeviceDescription>DS-7608NI-K2</DeviceDescription><DeviceSN>secret</DeviceSN></ProbeMatch>"""
    video.accept(hello, 'ONVIF', '192.0.2.7', now)
    video.accept(hello, 'ONVIF', stack.host['ip'], now)
    video.accept(sadp, 'SADP', '192.0.2.12', now)
    video.accept(sadp, 'SADP', '192.0.2.13', now)
    video.accept(hello, 'ONVIF', '192.0.2.14', now - TTL)
    video.accept(b'<!DOCTYPE a>' + hello, 'ONVIF', '192.0.2.15', now)
    video.accept(hello * 250, 'ONVIF', '192.0.2.16', now)
    path = '/api/engine/discovery'
    result = stack.client.get(path).json()
    assert 'secret' not in str(result)
    assert result['video_listeners']['ONVIF']['count'] == 2
    assert result['video_listeners']['SADP']['count'] == 1
    monitored = stack.client.get(path + '?video=true').json()['video_monitored']
    assert [(d['id'], d['protocol']) for d in monitored] == [('42', 'ONVIF')]
    review = stack.client.get('/api/engine/identity-review').json()['rows'][0]
    assert not review['changes'] and review['video_hint']['model'] == 'P3265-LVE'
    camera, recorder = result['devices']
    assert camera['suggested_name'] == 'Front Door' and camera['suggested_group'] == 'מצלמות'
    assert camera['model'] == 'P3265-LVE' and camera['manufacturer'] == 'AXIS'
    assert recorder['manufacturer_inferred'] and recorder['manufacturer'] == 'Hikvision'
    assert recorder['suggested_group'] == 'מקליטים'
    assert (
        stack.client.post(
            '/api/engine/hosts', json={'ip': recorder['ip'], 'expected_video': {'model': 'different'}}
        ).json()['error']
        == 'identity_changed'
    )
    assert stack.client.get(path + '?summary=true').json()['pending'] == 2
    assert stack.client.get('/api/engine/identity?ip=192.0.2.12').json()['device_type'] == 'recorder'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip': '192.0.2.12', 'mac': '02:00:00:00:00:19'}])
    assert stack.client.get('/api/engine/identity?ip=192.0.2.12').json()['video_conflict']
    assert stack.client.get('/api/engine/identity-review').json()['rows'][0]['changes'] == {}


def test_equipment_updates_require_approved_inventory(stack, monkeypatch):
    c = stack.client
    mac = '00:11:22:33:44:55'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip': stack.host['ip'], 'mac': mac}])
    key = c.post('/api/engine/guard/keys', json={'kind': 'equipment', 'label': 'Bridge'}).json()
    headers = {'Authorization': 'Bearer ' + key['token']}
    path = '/api/guard/receive'
    batch = {'source': 'onvif', 'rows': [{'mac': mac, 'firmware': '2.0'}]}
    assert c.post(path, headers=headers, json=batch).status_code == 400
    assert c.get('/api/ha/dashboard', headers=headers).status_code == 403
    data = {
        'source': 'axis',
        'text': f'MAC,Manufacturer,Model,Firmware\n{mac},AXIS,P3265-LVE,1.0',
        'commit': True,
    }
    assert c.post('/api/engine/video-inventory', json=data).json()['saved'] == 1
    mixed = dict(batch, rows=batch['rows'] + [{'mac': '00:11:22:33:44:66', 'firmware': '3.0'}])
    assert c.post(path, headers=headers, json=mixed).status_code == 400
    url = '/api/engine/identity?ip=' + stack.host['ip']
    assert c.get(url).json()['firmware'] == '1.0'
    assert c.post(path, headers=headers, json=batch).json() == {'saved': 1}
    item = c.get(url).json()
    assert item['shape'] == 'Dome' and item['firmware'] == '2.0'
    assert item['video_history'][0]['from'] == '1.0'
    c.post('/api/engine/guard/keys/' + key['id'] + '/revoke', json={})
    assert c.post(path, headers=headers, json=batch).status_code == 403


def test_analytics_key_is_read_only_and_independent(stack):
    c = stack.client
    token = c.post('/api/engine/ha-token?identities=true').json()['token']
    key = c.post('/api/engine/guard/keys', json={'kind': 'analytics', 'label': 'Analytics'}).json()
    headers = {'Authorization': 'Bearer ' + key['token']}
    ha = {'Authorization': 'Bearer ' + token}
    with pytest.MonkeyPatch.context() as m:
        m.setattr(api, 'session_user', lambda _: None)
        report = c.get('/api/ha/dashboard', headers=headers).json()
        assert report['devices'][0]['id'] == '42' and report['status']['engine'] == 'zabbix'
        assert 'identity_targets' not in report and 'notifications' not in report
        assert c.post('/api/guard/receive', json={}, headers=headers).status_code == 403
        assert c.post('/api/ha/identities', json={}, headers=headers).status_code == 403
        assert c.get('/api/guard/export', headers=headers).status_code == 403
        assert c.get('/api/engine/devices', headers=headers).status_code == 401
    c.post('/api/engine/guard/keys/' + key['id'] + '/revoke', json={})
    with pytest.MonkeyPatch.context() as m:
        m.setattr(api, 'session_user', lambda _: None)
        assert c.get('/api/ha/dashboard', headers=headers).status_code in (401, 403)
        assert c.get('/api/ha/dashboard', headers=ha).status_code == 200


def test_video_import_bound_to_mac_and_preserves_edits(stack, monkeypatch):
    mac = '00:11:22:33:44:55'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip': stack.host['ip'], 'mac': mac}])
    stack.host.update(name='Office', groups=['Private'])
    stack.engine.discoveries = lambda **kw: {'devices': []}
    path = '/api/engine/video-inventory'
    data = {
        'source': 'axis',
        'text': 'MAC Address,Model,Name,Firmware,Serial Number,Switch,Port,Recorder,Password\n'
        + mac
        + ',AXIS P3265-LVE,Lobby,v1,SN1,SW1,7,NVR1,secret',
    }
    c = stack.client
    preview = c.post(path, json=data).json()
    assert preview['rows'][0]['model'] == 'AXIS P3265-LVE' and 'secret' not in str(preview)
    assert 'AXIS' not in c.get('/api/engine/identity-review').text
    assert c.post(path, json=dict(data, commit=True)).json()['saved'] == 1
    item = c.get('/api/engine/identity?ip=' + stack.host['ip']).json()
    assert item['suggested_group'] == 'מצלמות' and item['serial'] == 'SN1' and item['port'] == '7'
    stack.actor['role'] = 'viewer'
    assert 'SN1' not in c.get('/api/engine/identity?ip=' + stack.host['ip']).text
    assert 'SN1' not in c.get('/api/engine/guard').text
    stack.actor['role'] = 'admin'
    assert c.get('/api/engine/identity-review').json()['rows'][0]['changes'] == {}
    assert c.get('/api/engine/guard').json()['devices'][0]['kind'] == 'camera'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip': stack.host['ip'], 'mac': '00:11:22:33:44:66'}])
    assert not c.get('/api/engine/identity?ip=' + stack.host['ip']).json()['model']


def test_vendor_change_raises_one_firmware_event(stack, monkeypatch):
    g = guard(stack)
    mac = '00:11:22:33:44:55'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'mac': mac, 'ip': stack.host['ip']}])
    c = stack.client
    for version in ['1.0', '2.0', '2.0']:
        row = {'mac': mac, 'model': 'IPC-123', 'firmware': version}
        import json

        response = c.post(
            '/api/engine/video-inventory', json={'source': 'onvif', 'text': json.dumps([row]), 'commit': True}
        )
        assert response.status_code == 200
        g.observe(stack.snap)
    (event,) = g.dashboard(stack.snap)['findings']
    assert event['code'] == 'firmware_changed' and '2.0' in event['name']
    item = c.get('/api/engine/identity?ip=' + stack.host['ip']).json()
    assert len(item['video_history']) == 1 and item['video_history'][0]['from'] == '1.0'


def test_video_invalid_duplicates_rejected_and_permissions(stack):
    c = stack.client
    path = '/api/engine/video-inventory'
    stack.actor['role'] = 'viewer'
    assert c.post(path, json={}).status_code == 403
    stack.actor['role'] = 'admin'
    for bad in ['ip,name\n192.0.2.2,cam', 'mac,name\n00:11:22:33:44:55,a\n00:11:22:33:44:55,b']:
        assert c.post(path, json={'source': 'onvif', 'text': bad, 'commit': True}).status_code == 400


def point(stamp, **values):
    return {'ip': '192.0.2.2', 'stamp': stamp, 'values': values}


def test_reference_review_is_read_only_and_counts_missing_and_conflicting_equipment(stack, monkeypatch):
    c = stack.client
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    mac = '02:00:00:00:00:42'
    stack.host.update(
        name='Manual',
        registered_mac=mac,
        equipment={'model': 'Tab 4', 'name': 'Lobby', 'vendor': 'Acme', 'type': 'tablet'},
    )
    stack.engine.discoveries = lambda **kw: {'devices': []}
    path = '/api/engine/identity-review/check'
    csv = 'MAC,Name,Category,Manufacturer,Model\n' + mac + ',Lobby,טאבלטים,Acme,Tab 4\n'

    def check(text):
        return c.post(path, json={'text': text})

    stack.actor['role'] = 'viewer'
    assert check(csv).status_code == 403
    stack.actor['role'] = 'admin'
    result = check(csv + '02:00:00:00:00:44,Office,טאבלטים,Acme,Tab 4').json()
    assert result['total'] == 2 and result['matched'] == 1 and result['differences'][0]['reason'] == 'missing'
    assert check(csv.replace('Lobby', 'Manual')).json()['differences'][0]['fields'] == {
        'name': ['Manual', 'Lobby']
    }
    assert check(csv + csv.splitlines()[1]).status_code == 400
    assert check(csv.replace('Acme', '')).status_code == 400
    stack.snap['devices'].append(dict(stack.host, id='99', ip='192.0.2.99'))
    assert check(csv).json()['differences'][0]['reason'] == 'conflict'
    assert not list(stack.engine.directory.glob('video-*.json')) and stack.host['name'] == 'Manual'


def test_switch_advice_requires_unique_live_reference_and_explicit_confirmation(stack, monkeypatch):
    c = stack.client
    mac = '02:00:00:00:00:42'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    switch = dict(stack.host, name='SW1', id='43', ip='192.0.2.3', groups=['Switches'])
    stack.snap['devices'].append(switch)
    stack.host.update(registered_mac=mac)
    stack.engine.discoveries = lambda **kw: {'devices': []}
    writes = []
    stack.engine.update_host = lambda key, edit: writes.append((key, edit)) or {'ok': True}

    def upload(port):
        row = {'mac': mac, 'type': 'camera', 'switch': 'SW1', 'switchport': port}
        assert (
            c.post(
                '/api/engine/video-inventory',
                json={'text': json.dumps(row), 'source': 'unifi', 'commit': True},
            ).status_code
            == 200
        )

    def proposal():
        return c.get('/api/engine/identity-review').json()['rows'][0]

    upload('01')
    r = proposal()
    assert r['link']['id'] == '43' and not writes
    data = {'expected': {k: r[k] for k in ('ip', 'name', 'mac', 'groups')}, 'parent': '43', 'link': r['link']}
    path = '/api/engine/hosts/42/update'
    upload('02')
    assert c.post(path, json=data).json()['error'] == 'identity_changed' and not writes
    data['link'] = proposal()['link']
    assert c.post(path, json=data).json()['ok'] and writes == [('42', {'parent': '43'})]
    stack.host['parent'] = '43'
    assert 'link' not in proposal() and c.post(path, json=data).status_code == 400
    stack.host['parent'] = ''
    switch['parent'] = '42'
    assert 'link' not in proposal()
    switch['parent'] = ''
    stack.snap['devices'].append(dict(switch, id='44', ip='192.0.2.4'))
    assert 'link' not in proposal()


def test_triage_respects_roles_current_ports_and_device_page(stack, monkeypatch):
    import copy

    now = int(time.time())
    c = stack.client
    mac = '02:00:00:00:00:42'
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    stack.snap['devices'].extend(
        [
            dict(stack.host, id='43', ip='192.0.2.3', name='Switch'),
            dict(stack.host, id='44', ip='192.0.2.4', name='NVR'),
        ]
    )
    stack.host.update(registered_mac=mac, parent='43', critical=False)
    stack.engine.snapshot = lambda **kw: copy.deepcopy(stack.snap)
    row = {
        'mac': mac,
        'type': 'camera',
        'switch': 'Switch',
        'switchport': '01',
        'recorder': 'NVR',
        'channel': 7,
    }
    assert (
        c.post(
            '/api/engine/video-inventory', json={'text': json.dumps(row), 'source': 'unifi', 'commit': True}
        ).status_code
        == 200
    )
    g = guard(stack)
    g.ingest('vms', [point(now, video_ok=0)], stack.snap, now)
    g.ingest(
        'switch',
        [
            {
                'id': '43',
                'stamp': now,
                'ports': [{'port': '01', 'required': False, 'up': 0, 'watts': 0, 'errors': 0}],
            }
        ],
        stack.snap,
        now,
    )

    def overview():
        return c.get('/api/engine/devices?limit=1&group=empty').json()

    report = overview()
    assert not report['devices'] and report['guard_count'] == 1
    affected = c.get('/api/engine/devices?state=affected').json()
    assert [d['id'] for d in affected['devices']] == ['42']
    assert affected['groups'][0]['affected'] == 1
    (case,) = report['service_events']
    assert case['network_status'] == 'online' and case['service'] == 'video_ok'
    assert (
        case['uplink']['up'] is False and case['recorder']['id'] == '44' and case['recorder']['port'] == '7'
    )
    stack.actor['role'] = 'viewer'
    assert 'service_events' not in overview()
    assert not c.get('/api/engine/devices?state=affected').json()['devices']
    stack.actor.update(role='user', can_manage_alerts=True)
    assert 'uplink' in overview()['service_events'][0]
    stack.host['parent'] = ''
    assert 'uplink' not in overview()['service_events'][0]
    stack.host['parent'] = '43'
    with core.db() as conn:
        conn.execute('UPDATE guard_ports SET stamp=?', (now - 601,))
    assert 'uplink' not in overview()['service_events'][0]
    g.ingest('vms', [point(now + 1, video_ok=1)], stack.snap, now + 1)
    assert not overview()['service_events']


def test_ping_does_not_prove_recording_or_compliance(stack):
    g = guard(stack)
    report = g.dashboard(stack.snap)
    assert report['scores']['network']['value'] == 100
    assert report['scores']['video']['value'] is None
    assert report['scores']['policy']['known'] == 0
    assert report['devices'][0]['kind'] == 'camera'
    stack.snap['stale'] = True
    assert g.dashboard(stack.snap)['scores']['network']['value'] is None


def test_stale_recording_never_clears_a_failure_and_recovery_is_recorded(stack):
    g = guard(stack)
    now = int(time.time())
    rows = [point(now, video_ok=1, recording_age=900)]
    assert g.ingest('vms', rows, stack.snap, now)['accepted'] == 2
    assert g.ingest('vms', rows, stack.snap, now)['accepted'] == 0
    report = g.dashboard(stack.snap, now=now)
    assert report['scores']['video']['value'] == 50
    (case,) = report['findings']
    assert case['code'] == 'recording_age'
    g.review(case['id'], 'operator', {'action': 'accept', 'note': 'Checking storage'})
    later = g.dashboard(stack.snap, now=now + 901)
    assert later['scores']['video']['known'] == 0 and later['findings'][0]['owner'] == 'operator'
    g.ingest('vms', [point(now + 902, recording_age=2)], stack.snap, now + 902)
    fixed = g.dashboard(stack.snap, now=now + 902)
    assert not fixed['findings'] and fixed['closed'][0]['id'] == case['id']
    assert any(
        r['detail'] == 'Checking storage' for r in g.desk.journal('guard-' + str(case['id']))['entries']
    )


def test_cold_start_and_two_consecutive_deviations(stack):
    g = guard(stack)
    now = int(time.time())
    for n in range(14, 0, -1):
        stamp = now - n * 86400
        g.ingest('zeek', [point(stamp, out=100000)], stack.snap, stamp)
    g.ingest('zeek', [point(now, out=800000)], stack.snap, now)
    assert not g.dashboard(stack.snap, now=now)['findings']
    g.ingest('zeek', [point(now + 60, out=820000)], stack.snap, now + 60)
    (case,) = g.dashboard(stack.snap, now=now + 60)['findings']
    assert case['code'] == 'anomaly.out' and case['baseline'] == 100000
    assert case['value'] == 820000


def test_wrong_scope_invalid_timestamp_and_unmonitored_ips_are_rejected_atomically(stack):
    g = guard(stack)
    now = int(time.time())
    for bad in [
        point(now, out=1),
        point(now, video_ok=3),
        point(now - 86400, video_ok=0),
        point(now + 700, video_ok=0),
        point(now, fps=float('nan')),
        dict(point(now, video_ok=0), ip='192.0.2.77'),
    ]:
        with pytest.raises(EngineError):
            g.ingest('vms', [point(now, recording_age=800), bad], stack.snap, now)
    assert not g.dashboard(stack.snap)['findings']


def test_per_source_tokens_and_role_boundaries(stack):
    c = stack.client
    path = '/api/engine/guard/keys'
    data = {'kind': 'ids', 'label': 'sensor'}
    stack.actor['role'] = 'viewer'
    assert c.post(path, json=data).status_code == 403
    assert c.post('/api/guard/receive', json={}).status_code == 403
    stack.actor['role'] = 'admin'
    result = c.post(path, json=data)
    assert result.status_code == 200
    key = result.json()
    headers = {'Authorization': 'Bearer ' + key['token']}
    payload = {'rows': [point(int(time.time()), ids_alert=1)]}
    assert c.post('/api/guard/receive', json=payload, headers=headers).json()['accepted'] == 1
    assert c.get('/api/guard/export', headers=headers).status_code == 403
    stack.actor['role'] = 'viewer'
    summary = c.get('/api/engine/guard').json()
    assert not summary['findings'] and 'keys' not in summary
    stack.actor['role'] = 'user'
    stack.actor['can_manage_alerts'] = True
    (case,) = c.get('/api/engine/guard').json()['findings']
    url = '/api/engine/guard/' + str(case['id']) + '/acknowledge'
    assert c.post(url, json={'action': 'accept'}).status_code == 200
    stack.actor['can_manage_alerts'] = False
    assert c.post(url, json={'action': 'close', 'note': 'ok'}).status_code == 403
    stack.actor['role'] = 'admin'
    assert c.post(path + '/' + key['id'] + '/revoke', json={}).status_code == 200
    assert c.post('/api/guard/receive', json=payload, headers=headers).status_code == 403


def test_remote_branch_visibility_and_sla_gaps(stack):
    g = guard(stack)
    now = int(time.time())
    key = g.issue(
        {'kind': 'site', 'label': 'Branch A', 'customer': 'Lab', 'readers': ['ops'], 'target': 99.8}
    )
    g.branch(key['id'], {'stamp': now, 'online': 3, 'offline': 1, 'unknown': 0, 'issues': 2, 'total': 4}, now)
    assert not g.sites('guest', False, now)
    (site,) = g.sites('ops', False, now)
    assert site['availability'] == 75 and site['issues'] == 2 and site['coverage'] < 1
    assert g.sites('admin', True, now + 1200)[0]['late']
    with pytest.raises(EngineError):
        g.branch(
            key['id'], {'stamp': now, 'online': 8, 'offline': 1, 'unknown': 0, 'issues': 0, 'total': 4}, now
        )


def test_ha_discloses_allowed_measurements_for_setup(stack):
    data = engine_routes.ha_dashboard(core.BASE_DIR, core)
    assert 'battery' in data['service_fields']
    assert 'policy_ok' not in data['service_fields']


def test_profile_thresholds_and_source_loss(stack):
    g = guard(stack)
    now = int(time.time())
    g.profile('42', {'kind': 'iot', 'firmware': '2.0', 'limits': {'battery': 30}}, stack.snap)
    g.ingest('ha', [point(now, battery=25, automation_ok=1)], stack.snap, now)
    view = g.dashboard(stack.snap, now=now)
    assert view['devices'][0]['firmware'] == '2.0'
    assert view['findings'][0]['code'] == 'battery'
    assert view['scores']['home']['value'] == 50
    g.observe(stack.snap, now + 1800)
    assert any(e['code'].startswith('missing.') for e in g.dashboard(stack.snap, now=now + 1800)['findings'])


def test_snmpv3_requires_privacy_and_uses_strong_authentication():
    from app import device_metrics

    assert hasattr(device_metrics, 'interface_details')
    details = device_metrics.interface_details(
        {'version': 3, 'username': 'ro', 'auth': 'test-password', 'privacy': 'other-password'}
    )
    assert (
        details['version'],
        details['securitylevel'],
        details['authprotocol'],
        details['privprotocol'],
    ) == (3, 2, 3, 1)
    with pytest.raises(EngineError):
        device_metrics.interface_details({'version': 3, 'username': 'ro', 'auth': 'too-short'})


def test_relay_limits_output_to_mapped_numeric_fields():
    assert importlib.util.find_spec('deploy.homeii_relay')
    from deploy.homeii_relay import convert

    now = int(time.time())
    ip = '192.0.2.10'
    assert convert(
        'suricata',
        [{'timestamp': now, 'event_type': 'alert', 'src_ip': ip, 'payload': 'private'}],
        {ip: ip},
        now,
    )[0]['values'] == {'ids_alert': 1}
    assert convert('zeek', [{'ts': now, 'id.orig_h': ip, 'orig_bytes': 1200}], {ip: ip}, now, interval=60)[0][
        'values'
    ] == {'out': 160}
    assert (
        convert(
            'suricata', [{'timestamp': now, 'event_type': 'alert', 'src_ip': '192.0.2.50'}], {ip: ip}, now
        )
        == []
    )


def test_snapshot_of_ports_counts_only_required_links(stack):
    g = guard(stack)
    now = int(time.time())
    data = point(now, poe=30)
    data['ports'] = [
        {'port': '01', 'up': 0, 'required': True, 'watts': 0, 'errors': 0},
        {'port': '02', 'up': 0, 'required': False, 'watts': 0, 'errors': 0},
    ]
    g.ingest('switch', [data], stack.snap, now)
    view = g.dashboard(stack.snap)
    assert len(view['devices'][0]['ports']) == 2
    (case,) = view['findings']
    assert case['code'] == 'ports_down' and case['value'] == 1
    assert not g.dashboard(stack.snap, now=now + 1000)['devices'][0]['ports']


def test_zabbix_items_produce_dashboard_metrics_without_manual_fetch(stack):
    g = guard(stack)
    now = int(time.time())
    item = {'hostid': '42', 'key_': 'homeii.snmp.poe', 'state': '0', 'lastclock': str(now), 'lastvalue': '90'}
    stack.engine.client = lambda: SimpleNamespace(
        call=lambda method, params: [item] if item['key_'] in params['filter']['key_'] else []
    )
    g.poll(stack.snap, now)
    assert g.history('42', 'poe')['points'][0][1] == 90
    assert g.dashboard(stack.snap)['findings'][0]['code'] == 'poe'


def test_network_overview_is_fresh_and_admin_only(stack,monkeypatch):
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    stack.host.update(name='West',hostname='Alta-AP6',ip='10.8.0.16')
    path='/api/engine/network-overview'
    for role in ('user','viewer','control'):
        stack.actor['role']=role
        assert stack.client.get(path).status_code==403
    stack.actor['role']='admin'
    response=stack.client.get(path)
    assert response.status_code==200 and response.headers['cache-control']=='no-store'
    ap,=response.json()['equipment']
    assert ap['kind']=='wifi' and ap['model']=='AP6' and ap['stamp'] is None
    stack.snap['stale']=True
    assert stack.client.get(path).json()['error']=='engine_unavailable'


def test_network_replay_keeps_real_samples_routes_and_privacy(stack, monkeypatch):
    from app.guard_routes import guard_for
    from app import network_replay
    g = guard_for(core)
    now = int(time.time()) - 300
    stack.host.update(ip='10.0.1.2', name='Main', groups=['HOMEii'], critical=False, location='', snmp_interface=True)
    ap = dict(stack.host, id='43', name='Roof', ip='10.0.1.3', registered_mac='00:11:22:33:44:55')
    stack.snap['devices'].append(ap)
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    items = []
    stack.engine.client = lambda: SimpleNamespace(call=lambda method, params: items)
    def poll(stamp, up, load=78, channel=6):
        items.clear()
        def table(host,key, index, **fields):
            row = {'{#SNMPINDEX}':index, **{'{#'+k.upper()+'}':str(v) for k,v in fields.items()}}
            items.append({'key_':'homeii.network.'+key, 'lastvalue':json.dumps([row]),
                          'state':'0','lastclock':str(stamp),'hostid':host})
        table('42','system','0',description='Alta S8-POE')
        table('42','interfaces','10003',label='Port 3',type=6,up=1 if up else 2)
        table('42','local','3',id='Port 3')
        if up:
            table('42','neighbors','9.3.1',mac=ap['registered_mac'],subtype=4)
        table('43','system','0',description='Alta AP6')
        table('43','alta_radio','1',band=2,load=load,channel=channel)
        table('43','alta_stations','3',mac='00:11:22:00:00:88',mhz=2437,signal=-83,ip='10.0.1.40')
        ap['status']='online' if up else 'offline'
        g.poll(stack.snap,stamp)
    for i in range(3):
        poll(now+i*60,True)
    poll(now+120,True)
    poll(now+180,False)
    poll(now+240,True,load=8,channel=11)
    path = '/api/engine/network-replay?host=43'
    stack.actor['role']='user'
    assert stack.client.get(path).status_code == 403
    stack.actor['role']='admin'
    assert stack.client.get(path+'&hours=25').status_code==422
    assert stack.client.get(path+'0').status_code==400
    data = stack.client.get(path)
    assert '00:11:22' not in data.text and '10.0.1.40' not in data.text
    samples = data.json()['samples']
    assert len(samples)==5 and samples[2]['radios'][0]['streak']==3
    assert samples[0]['radios'][0]['median']==-83 and samples[0]['radios'][0]['weak']==1
    assert samples[0]['route']['via']=='LLDP' and samples[0]['uplink']['up']==1
    assert samples[3]['route']['previous'] and samples[3]['uplink']['up']==0 and not samples[3]['radios']
    assert samples[4]['radio_stamp']==now+240
    switch=stack.client.get('/api/engine/network-replay?host=42&port=Port%203').json()
    assert switch['samples'][3]['link']['up']==0 and 'watts' not in switch['samples'][3]['link']
    assert switch['samples'][3]['link']['ap']=='43' and switch['samples'][3]['link']['previous']
    assert not switch['samples'][4]['link']['previous']
    overview = stack.client.get('/api/engine/network-overview').json()
    assert {e['code'] for e in overview['changes']} >= {'busy','offline','online','link_down','link_up'}
    assert not network_replay.changes(samples[0],samples[-1])
    with core.db() as db:
        assert network_replay.history(db,'other','43',now+300,1,'')['samples']==[]
        assert not network_replay.history(db,g.source,'43',now+87000,24,'')['samples']
        monkeypatch.setattr(network_replay,'MAX_BYTES',1)
        network_replay.trim(db)
        assert db.execute('SELECT COUNT(*) FROM network_frames').fetchone()[0]==0


def test_local_alta_discovery_and_review_without_snmp(stack, monkeypatch):
    import http.client
    import socket
    from unittest.mock import Mock

    ips = ['10.8.0.11','10.8.0.12','10.8.0.13']
    names = dict(zip(ips, ('UpperFloor.lan','StudioAP.lan','CoreSwitch-2.lan')))
    rows = [{'ip':ip, 'mac':f'bc:b9:23:00:00:{i:02x}', 'vendor':'Alta Networks'}
            for i, ip in enumerate(ips, 1)]
    monkeypatch.setattr(core, 'read_proc_arp', lambda: rows)
    stack.engine.discoveries = lambda **kw: {'devices':[], 'rules':[]}
    dns = Mock(side_effect=lambda ip: (names[ip], [], []))
    monkeypatch.setattr(socket, 'gethostbyaddr', dns)
    connection = Mock()
    monkeypatch.setattr(http.client, 'HTTPConnection', connection)
    response = connection.return_value.getresponse.return_value
    response.status = 307
    response.getheader.return_value = 'http://10-8-0-11.localid.ddns.manage.alta.inc/hotspot.html'
    c = stack.client
    path = '/api/engine/discovery'
    assert c.get(path+'?summary=true').json()['pending'] >= 3
    stack.actor['role'] = 'viewer'
    assert c.get(path).status_code == 200
    assert not dns.called and not connection.called
    stack.actor['role'] = 'admin'
    found = {d['ip']:d for d in c.get(path).json()['devices']}
    assert [found[ip]['device_type'] for ip in ips] == ['wifi','wifi','switch']
    assert all(found[ip]['network_vendor']=='Alta Labs' and not found[ip]['model'] for ip in ips)
    assert found[ips[0]]['suggested_name'] == 'UpperFloor'
    assert 'localid' not in str(found)
    connection.assert_called_once_with(ips[0], timeout=1)
    connection.return_value.request.assert_called_once_with('GET','/')
    connection.return_value.close.assert_called_once()
    assert c.get(path+'?summary=true').status_code == 200
    identity = '/api/engine/identity?ip='+ips[0]
    assert c.get(identity).json()['device_type'] == 'wifi'
    stack.host.update(ip=ips[0], name='Manual', groups=['HOMEii'])
    review = c.get('/api/engine/identity-review?focus=42&refresh=true').json()['rows'][0]
    assert review['changes'] == {'group':'נקודות גישה'}
    assert connection.call_count == 1
    rows[0]['mac'] = 'bc:b9:23:00:ff:00'
    changed = c.get(identity).json()
    assert not changed['device_type'] and not changed['suggested_name']


def test_network_profile_enrollment_discovery_and_access_control(stack, monkeypatch):
    stack.host.update(ip='192.168.1.45', name='Office', hostname='Alta-AP6-Pro', groups=['HOMEii'])
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [
        {'ip':'192.168.1.46','mac':'00:11:22:33:44:55','vendor':'Aruba Networks'}])
    stack.engine.discoveries = lambda **kw: {'devices':[],'rules':[]}
    entries, interfaces, calls = [], [], []

    def call(method, params):
        calls.append((method, params))
        if method == 'item.get':
            return entries if 'key_' in params['filter'] else []
        if method == 'hostinterface.get':
            if interfaces and 'selectItems' in params:
                return [{**interfaces[0], 'items':[{'itemid':row['itemid']} for row in entries]+shared}]
            return list(interfaces)
        if method == 'hostinterface.create':
            interfaces.append({'ip':params['ip'],'useip':'1','interfaceid':'51'})
            stack.host['snmp_interface'] = True
            return {'interfaceids':['51']}
        if method == 'item.create':
            entries.extend({**data,'itemid':str(i),'status':'0'} for i,data in enumerate(params))
        elif method == 'item.update':
            for row in params:
                entries[int(row['itemid'])]['status'] = row['status']
        elif method == 'hostinterface.update':
            return {'interfaceids':['51']}
        else:
            pytest.fail(method)
    stack.engine.client = lambda: SimpleNamespace(call=call)
    c = stack.client
    found = c.get('/api/engine/discovery').json()['devices']
    assert any(d['ip'] == '192.168.1.46' and d['network_vendor'] == 'Aruba' and not d['model'] for d in found)
    profile = {'network':True,'expected_ip':stack.host['ip'],'version':2,'community':'test-read-only'}
    path = '/api/engine/hosts/42/metrics'
    stack.actor['role'] = 'viewer'
    assert c.post(path,json=profile).status_code == 403 and not calls
    stack.actor['role'] = 'admin'
    assert c.post(path,json={**profile,'expected_ip':'192.168.1.70'}).json()['error'] == 'identity_changed'
    stack.host['ip'] = '8.8.8.8'
    assert c.post(path,json={**profile,'expected_ip':stack.host['ip']}).json()['error'] == 'network_local_only'
    stack.host['ip'] = profile['expected_ip']
    assert not calls
    assert c.post(path,json=profile).json()['ok'] and c.post(path,json=profile).json()['ok']
    assert sum(m=='hostinterface.create' for m,p in calls) == sum(m=='item.create' for m,p in calls) == 1
    assert any(r['key_']=='homeii.network.alta_radio' for r in entries)
    assert not any(r['key_']=='homeii.network.aps' for r in entries)
    assert 'test-read-only' not in c.get(path).text
    assert c.get(path).json()['network']['state'] == 'pending'
    assert c.get(path).json()['network']['owns_interface']
    shared = [{'itemid':'1000'}]
    correction = {**profile,'replace_credentials':True,'community':'updated-read-only'}
    assert c.post(path,json=correction).json()['error'] == 'network_interface_shared'
    assert not any(method == 'hostinterface.update' for method, _ in calls)
    shared.clear()
    assert c.post(path,json=correction).json()['ok']
    assert calls[-1] == ('hostinterface.update', {'interfaceid':'51','details':{'version':2,'community':'updated-read-only'}})
    assert c.post(path,json={'network':False,'expected_ip':stack.host['ip']}).json()['ok']
    assert c.get(path).json()['network']['state'] == 'disabled'
    assert c.post(path,json={'network':True,'expected_ip':stack.host['ip']}).json()['ok']
    interfaces[0]['ip'] = '10.10.10.10'
    assert c.post(path,json=profile).json()['error'] == 'network_interface_mismatch'


def test_rf_ranking_uses_width_and_ignores_unmeasured_channels():
    from app import radio_scan
    rows = '\n'.join(f'ALLOW phy1 * {5000+5*n} MHz [{n}]' for n in (36,40,44,48,149,153,157,161))
    sample = rows+"""
RADIO phy1 channel 153 (5765 MHz), width: 80 MHz, center1: 5775 MHz
CELL
freq: 5745
signal: -49.00 dBm
* channel width: 1 (80 MHz)
* center freq segment 1: 155
RESULT 0
"""
    r = radio_scan.parse(sample)['radios'][0]
    assert r['seen']==1 and r['channels'][1]['current']
    def history(r,step=21600):
        return [radio_scan.history({'stamp':i*step,'radios':[r]},i*step)[0] for i in range(1,6)]
    scans=history(r)
    assert radio_scan.recommend(r,[],scans)['suggested']==36
    assert radio_scan.recommend(r,[dict(r,center=5210)],scans)['decision']=='keep'
    for partial in [scans[1:],history(r,3600),history(r,18000),history(r,36000)]:
        assert radio_scan.recommend(r,[],partial)['decision']=='collecting'
    for key,value in [('channel',149),('width',20),('center',5755)]:
        broken=history(r)
        broken[2]['bands']['5'][key]=value
        assert radio_scan.recommend(r,[],broken)['decision']=='collecting'
    for base,other in [(10,0),(100,80),(50,60)]:
        mixed=history(r)
        mixed[1]['bands']['5']['scores']={'5775':base,'5210':other}
        assert radio_scan.recommend(r,[],mixed)['decision']=='keep'
    cached=history(r)
    cached[3]['bands']={}
    assert radio_scan.recommend(r,[],cached)['votes']==1
    assert not radio_scan.history({'history':scans},32*86400)
    # Old firmware didn't mark the DFS range. Re-check live and previously stored scans.
    unmarked = sample.replace('RADIO phy1','\n'.join(
        f'ALLOW phy1 * {5000+n*5} MHz [{n}]' for n in (52,56,60,64,100,104,108,112))+'\nRADIO phy1')
    assert [c['channel'] for c in radio_scan.parse(unmarked)['radios'][0]['channels']]==[36,153]
    r.update(stale=False)
    r['channels'].insert(0,dict(r['channels'][0],channel=52,center=5290))
    peer = dict(r,channels=[dict(c) for c in r['channels']])
    peer['channels'][-1]['penalty']+=18
    radio_scan.plan([{'id':'a','rf':{'radios':[r]}},{'id':'b','rf':{'radios':[peer]}}],
                    {'a':history(r),'b':history(peer)})
    assert r['overlap'] and peer['overlap'] and r['decision']=='keep' and peer['suggested']==36
    assert [c['channel'] for c in r['channels']]==[36,153]
    for partial in (sample.replace('[36]','[36] (no IR)'),sample.replace('RESULT 0','RESULT 1'),
                    sample.replace('signal:', 'last seen: 99000 ms ago\nsignal:')):
        assert radio_scan.recommend(radio_scan.parse(partial)['radios'][0],[])['decision']=='insufficient'


def test_rf_alert_tracks_each_band_and_rearms_after_advantage_ends(stack):
    from app.guard_routes import guard_for
    g=guard_for(core)
    now=int(time.time())-120
    rules=g.desk.rules()
    low={'channel':6,'band':2.4,'decision':'consider','suggested':1}
    high={'channel':153,'band':5,'decision':'consider','suggested':36}
    def report(db,ts,decision):
        equipment=[{'id':'42','name':'Office','rf':{'stamp':ts,'radios':[dict(low,decision=decision),high]}}]
        g._rf_events(db,g.source,rules,equipment,ts)
    with core.db() as db:
        report(db,now,'consider')
        report(db,now+30,'keep')
        rows=db.execute("SELECT * FROM guard_cases WHERE code='rf_channel' ORDER BY id").fetchall()
        assert len(rows)==2 and rows[0]['closed']==now+30 and rows[1]['closed'] is None
        report(db,now+60,'consider')
        report(db,now+90,'consider')
        assert db.execute("SELECT COUNT(*) FROM guard_cases WHERE code='rf_channel'").fetchone()[0]==3
        assert db.execute("SELECT COUNT(*) FROM engine_log WHERE action='open' AND notify=1").fetchone()[0]==0
        g._rf_events(db,g.source,rules,[],now+86400)
        assert not db.execute("SELECT * FROM guard_cases WHERE code='rf_channel' AND closed IS NULL").fetchone()


def test_independent_mobile_key_keeps_primary_and_cannot_write(stack, monkeypatch):
    c = stack.client
    path = '/api/ha/dashboard'
    primary = c.post('/api/engine/ha-token?identities=true').json()['token']
    body = {'kind':'ha_read','label':'Local'}
    stack.actor['role'] = 'user'
    assert c.post('/api/engine/guard/keys',json=body).status_code == 403
    stack.actor['role'] = 'admin'
    key = c.post('/api/engine/guard/keys',json=body).json()
    headers = {'Authorization':'Bearer '+key['token']}
    with monkeypatch.context() as m:
        m.setattr(api,'session_user',lambda _:None)
        data = c.get(path,headers=headers).json()
        assert 'rf_5ghz' in data and 'identity_targets' not in data
        assert c.post('/api/ha/identities',headers=headers,json={}).status_code==403
        assert c.post('/api/guard/receive',headers=headers,json={}).status_code==403
        assert c.get('/api/guard/export',headers=headers).status_code==403
        assert c.post('/api/engine/ha-token',headers=headers).status_code==401
    assert c.post('/api/engine/guard/keys/'+key['id']+'/revoke').status_code==200
    monkeypatch.setattr(api,'session_user',lambda _:None)
    assert c.get(path,headers=headers).status_code==403
    assert c.get(path,headers={'Authorization':'Bearer '+primary}).status_code==200


def test_rf_mobile_read_only_5ghz_and_dismissal(stack):
    from app.guard_routes import guard_for
    g = guard_for(core)
    now = int(time.time())-2
    low = dict(channel=6,band=2.4,decision='consider',suggested=1)
    high = dict(channel=149,band=5,decision='consider',suggested=36,percent=48,votes=5,
                width=80,channels=['secret-neighbor'])
    rf = dict(auto=True,paired=True,stamp=now,radios=[low, high])
    with core.db() as db:
        g._rf_events(db,g.source,g.desk.rules(),[dict(stack.host,rf=rf)],now)
    path = '/api/ha/dashboard'
    token = stack.client.post('/api/engine/ha-token').json()['token']
    assert 'rf_5ghz' not in stack.client.get(path).json()
    dashboard = stack.client.get(path,headers={'Authorization':'Bearer '+token}).json()
    assert not dashboard['notifications']
    report, = dashboard['rf_5ghz']
    assert report['channel']==149 and report['percent']==48 and report['suggested']==36
    assert 'secret-neighbor' not in str(report)
    assert g.rf_5ghz([stack.host],now+400)[0]['decision']=='stale'
    assert 'incident' not in g.rf_5ghz([dict(stack.host,status='offline')],now)[0]
    g.review(report['incident'],'test',{'action':'close','note':'Read'})
    assert 'incident' not in g.rf_5ghz([stack.host],now)[0]


def test_alta_rf_scan_requires_ap_pin_and_site_key(stack,monkeypatch):
    from app import alta_poe, alta_rf
    from app.guard_routes import guard_for
    g = guard_for(core)
    now = int(time.time())
    stack.host.update(ip='10.0.1.2',name='Main',groups=['HOMEii'],critical=False,location='',snmp_interface=True)
    ap = dict(stack.host,id='43',name='Roof',ip='10.0.1.3',registered_mac='00:11:22:33:44:55')
    stack.snap['devices'].append(ap)
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    rows=[]
    for host,key,cols in [('42','system',{'DESCRIPTION':'Alta S8-POE'}),('43','system',{'DESCRIPTION':'Alta AP6 2.2'}),
                          ('43','alta_radio',{'CHANNEL':'6','BAND':'2','LOAD':'20'})]:
        rows.append({'key_':'homeii.network.'+key,'hostid':host,'lastclock':str(now),'state':'0',
                     'lastvalue':json.dumps([{'{#SNMPINDEX}':'0',**{'{#'+k+'}':v for k,v in cols.items()}}])})
    stack.engine.client=lambda:SimpleNamespace(call=lambda method,params:rows)
    g.poll(stack.snap,now)
    pair=alta_poe._folder(stack.engine,g.source,stack.host,'S8-POE')
    pair.mkdir(parents=True)
    (pair/'enabled').touch()
    calls=[]
    def run(args,timeout):
        if args[0]=='ssh-keyscan':
            return SimpleNamespace(stdout=ap['ip']+' ssh-rsa '+'A'*140)
        assert args[0]=='ssh' and args[-2]=='root@'+ap['ip'] and 'StrictHostKeyChecking=yes' in args
        assert 'scan passive' in args[-1] and 'set channel' not in args[-1]
        calls.append(args)
        return SimpleNamespace(returncode=0,stdout="""TOOL iw
ALLOW phy0 * 2412 MHz [1]
ALLOW phy0 * 2437 MHz [6]
ALLOW phy0 * 2462 MHz [11] (disabled)
RADIO phy0 channel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
CELL
SSID: secret-name
freq: 2437
signal: -41.00 dBm
RESULT 0
""")
    monkeypatch.setattr(alta_poe,'_run',run)
    def post(action,**opts):
        return stack.client.post('/api/engine/hosts/43/alta-rf',json={
            'expected_ip':ap['ip'],'action':action,'switch':'42',**opts})
    stack.actor['role']='user'
    assert post('prepare').status_code==403
    stack.actor['role']='admin'
    assert post('scan',fingerprint='invalid').status_code==400
    assert post('channel').status_code==400 and post('scan',command='x').status_code==400 and not calls
    pin=post('prepare').json()['fingerprint']
    assert post('scan',fingerprint=pin).json()['state']=='ok' and len(calls)==1
    assert post('schedule').json()['auto']
    data=stack.client.get('/api/engine/network-overview')
    rf=next(d['rf'] for d in data.json()['equipment'] if d['id']=='43')
    assert rf['radios'][0]['decision']=='collecting' and rf['auto'] and rf['sources']==['42']
    assert 'secret-name' not in data.text and 'ssh-rsa' not in data.text
    folder=alta_rf._folder(stack.engine,g.source,'43')
    assert 'secret-name' not in (folder/'state.json').read_text()
    path='/api/engine/hosts/43/alta-rf/history'
    stack.actor['role']='user'
    assert stack.client.get(path).status_code==403
    stack.actor['role']='admin'
    first=stack.client.get(path)
    assert len(first.json()['samples'])==1 and first.headers['cache-control']=='no-store'
    assert 'ssh-rsa' not in first.text and 'secret-name' not in first.text and '00:11' not in first.text
    saved=alta_rf._read(folder)
    saved['stamp']-=86400
    saved.pop('history',None)  # last scan persisted by 9.1.1
    for i in range(4):
        alta_rf._save(folder,saved)
        ts=saved['stamp']+21600
        with monkeypatch.context() as m:
            m.setattr(alta_rf,'time',SimpleNamespace(time=lambda:ts))
            assert alta_rf._scan(folder,saved,pair,ap['ip'])['state']=='ok'
        saved=alta_rf._read(folder)
    assert len(stack.client.get(path).json()['samples'])==5
    rf=next(d['rf'] for d in stack.client.get('/api/engine/network-overview').json()['equipment'] if d['id']=='43')
    assert rf['radios'][0]['suggested']==1 and rf['radios'][0]['votes']==5
    g.desk.rules({'enabled':True,'minutes':10,'severity':0,'recovery':True})
    # A scan is enough for the background worker. No browser session is necessary.
    monkeypatch.setattr(alta_poe,'poll',lambda *a:None)
    g.poll(stack.snap,now+15)
    g.poll(stack.snap,now+25)
    with core.db() as db:
        cases=db.execute("SELECT * FROM guard_cases WHERE code='rf_channel'").fetchall()
        assert len(cases)==1 and '6 → 1' in cases[0]['name']
        feed=[e for e in g.desk.feed(db,g.source,True) if '6 → 1' in e['detail']]
        assert len(feed)==1 and feed[0]['action']=='open'
    g.review(cases[0]['id'],'test',{'action':'close','note':'Seen'})
    g.poll(stack.snap,now+40)
    with core.db() as db:
        assert not db.execute("SELECT * FROM guard_cases WHERE code='rf_channel' AND closed IS NULL").fetchone()
    saved['radios'][0]['channels'][0]['penalty']=100
    alta_rf._save(folder,saved)
    g.poll(stack.snap,now+50)
    with core.db() as db:
        assert db.execute('SELECT COUNT(*) FROM guard_rf_advice').fetchone()[0]==0
    assert not post('pause').json()['auto']
    (pair/'enabled').unlink()
    assert post('scan').json()['error']=='key' and len(calls)==5


def test_switch_control(stack,monkeypatch):
    from app import switch_control as sc
    ip, mac, peer = '10.0.1.2','02:00:00:00:00:02','02:00:00:00:00:03'
    stack.host.update(ip=ip,registered_mac=mac,name='Main',groups=['HOMEii'],device_type='switch')
    monkeypatch.setattr(core,'read_proc_arp',lambda:[dict(ip=ip,mac=mac)])
    monkeypatch.setattr(sc.alta_poe,'_status',lambda folder:dict(state='enabled',fingerprint='pin'))
    commands, audits = [], []
    monkeypatch.setattr(core,'log_audit',lambda *args:audits.append(args[5]))
    def ssh(folder,hosts,ip,command,timeout):
        commands.append(command)
        return 'ok','Enabled=1'
    monkeypatch.setattr(sc.alta_poe,'_ssh',ssh)
    now = int(time.time())
    report = dict(stamp=now,expires=now+300,port_stamp=now,description='Alta S8-POE',poe_model='S8-POE',
        ports=[dict(port='Desk',poe_slot=2,up=1,watts=7),dict(port='Uplink',up=1,watts=None)],
        forwarding={'Desk':[peer]},direct={})
    stack.engine.network.reports[('42',ip)]=report
    path='/api/engine/hosts/42/switch-control'
    def post(**extra):
        return stack.client.post(path,headers={'X-HNM-Control':'1'},
            json=dict({'expected_ip':ip,'action':'poe_cycle','port':'Desk'},**extra))
    assert post().status_code==400
    cfg = stack.engine.directory/'switch-control.json'
    cfg.write_text(json.dumps({mac:dict(model='S8-POE',ip=ip,ports={'Desk':['poe:2']},protected=['Uplink'])}))
    cfg.chmod(0o600)
    stack.actor['role']='viewer'
    assert post().status_code==403
    stack.actor['role']='admin'
    assert post(port='Uplink').status_code==400
    assert post(action='port_off').status_code==400
    report['ports'][0]['poe_slot']=1
    assert post().status_code==400
    report['ports'][0]['poe_slot']=2
    monkeypatch.setattr(sc,'local_host',lambda:dict(mac=peer))
    assert post().status_code==400
    monkeypatch.setattr(sc,'local_host',lambda:{})
    assert not commands
    view=stack.client.get('/api/engine/network-overview').json()
    assert view['equipment'][0]['ports'][0]['control'][0]=='poe_cycle'
    assert 'control' not in report['ports'][0]
    preview=post().json()
    assert preview['impact'][0]['mac']==peer
    assert commands==['poe -p 1']
    report['forwarding']['Desk']=[]
    assert post(ticket=preview['ticket']).status_code==400
    assert post(ticket=preview['ticket']).status_code==400
    other=post().json()
    stack.actor['username']='admin2'
    assert post(ticket=other['ticket']).status_code==400
    assert all(c=='poe -p 1' for c in commands)
    token=post().json()['ticket']
    assert post(ticket=token).json()==dict(enabled=True,verified=True,recovery='unknown')
    assert audits[-2:]==['requested','verified']
    assert post(ticket=token).status_code==400
    assert sum('poe -d 1 && sleep 5 && poe -e 1' in c for c in commands)==1
    assert post(ticket=post(action='poe_off').json()['ticket'],action='poe_off').json()['error']=='control_unconfirmed'
    assert audits[-1]=='unconfirmed'
    expired=post().json()['ticket']
    sc._pending[expired]=(0,sc._pending[expired][1])
    assert post(ticket=expired).status_code==400
    report['port_stamp']=now-120
    assert post().status_code==400


def test_idle_port_diagnostic(stack,monkeypatch):
    from app import switch_control as sc
    ip,mac='10.0.1.2','02:00:00:00:00:02'
    stack.host.update(ip=ip,registered_mac=mac,name='Main',groups=['HOMEii'],device_type='switch')
    monkeypatch.setattr(core,'read_proc_arp',lambda:[dict(ip=ip,mac=mac)])
    monkeypatch.setattr(sc.alta_poe,'_status',lambda folder:dict(state='enabled',fingerprint='pin'))
    now=int(time.time())
    p=dict(port='Port 4',slot=4,poe_slot=4,up=0,watts=0,in_bps=0,out_bps=0,ssh_poe_enabled=True)
    report=dict(stamp=now,expires=now+180,port_stamp=now,poe_stamp=now,poe_model='S8-POE',
                description='Alta S8-POE',ports=[p],direct={},forwarding={})
    stack.engine.network.reports[('42',ip)]=report
    commands=[]
    live='Enabled=1\nPower: 0 W'
    off='Enabled=0\nHNM_TIME 115.20 120.21'
    def ssh(folder,hosts,address,command,timeout):
        commands.append(command)
        return 'ok',live if command=='poe -p 3' else off
    monkeypatch.setattr(sc.alta_poe,'_ssh',ssh)
    def post(**args):
        return stack.client.post('/api/engine/hosts/42/switch-control',headers={'X-HNM-Control':'1'},
            json={'expected_ip':ip,'action':'poe_test','port':'Port 4',**args})
    assert post(action='poe_off').status_code==400
    assert post(action='poe_cycle').status_code==400
    for field,value in [('up',1),('watts',1),('in_bps',1),('out_bps',None),('slot',3),('required',True)]:
        report['ports']=[dict(p,**{field:value})]
        assert post().status_code==400
    report['ports']=[p]
    token=post().json()['ticket']
    report['forwarding']={'Port 4':['02:00:00:00:00:03']}
    assert post(ticket=token).status_code==400
    report['forwarding']={}
    token=post().json()['ticket']
    live='Enabled=1\nPower: 0.1 W'
    assert post(ticket=token).status_code==400
    assert set(commands)=={'poe -p 3'}
    live='Enabled=1\nPower: 0 W'
    token=post().json()['ticket']
    assert post(ticket=token).json()==dict(verified=True,off_observed=True,enabled=True,seconds=5.01)
    assert post(ticket=token).status_code==400
    assert 'poe -d 3' in commands[-2] and 'sleep 5' in commands[-2] and 'poe -e 3' in commands[-2]
    off='Enabled=1\nHNM_TIME 100.00 105.00'
    assert post(ticket=post().json()['ticket']).json()['error']=='control_unconfirmed'
    (stack.engine.directory/'switch-control.json').write_text('{}')
    assert post().status_code==400


def test_cycle_recovery_requires_same_neighbor(monkeypatch):
    from app import switch_control as sc
    monkeypatch.setattr(sc,'time',SimpleNamespace(sleep=lambda _:None))
    peer=dict(direct=True,ip='10.0.1.2',mac='02:00:00:00:00:03')
    monkeypatch.setattr(core,'ping',lambda _:True)
    monkeypatch.setattr(sc,'neighbors',lambda _:{peer['ip']:{'mac':'02:00:00:00:00:04'}})
    assert sc.recovery(core,[peer])=='unknown'
    monkeypatch.setattr(sc,'neighbors',lambda _:{peer['ip']:peer})
    assert sc.recovery(core,[peer])=='online'


@pytest.mark.parametrize('action,key,initial,expected',[
    ('port_off','admin','up','down'),
    ('poe_off','config',{'admin_disable':False,'priority':'high'},{'admin_disable':True,'priority':'high'})])
def test_cx_control(monkeypatch,action,key,initial,expected):
    from app import switch_control as sc
    calls=[]
    class Fake:
        status=200
        def request(self,method,path,body,headers):
            calls.append((method,path,body,headers.copy()))
        def getresponse(self): return self
        def getheader(self,key): return 'id=test; Secure' if key=='Set-Cookie' else 'csrf'
        def read(self,size): return json.dumps({key:initial}).encode()
        def close(self): pass
    monkeypatch.setattr(sc.http.client,'HTTPSConnection',lambda *args,**kwargs:Fake())
    driver=sc.CX(dict(rule=dict(ip='10.0.1.2',user='local',password='test')),'1/1/2',action)
    assert driver.read()
    driver.write(action)
    driver.close()
    assert [c[0] for c in calls]==['POST','GET','PATCH','POST']
    assert calls[2][1].endswith('/1%2F1%2F2'+('/poe_interface' if key=='config' else ''))
    assert json.loads(calls[2][2])=={key:expected}
    assert calls[2][3]['X-CSRF-Token']=='csrf'


def test_alta_pairing_is_admin_only_pinned_and_overlays_power_on_live_snmp(stack,monkeypatch):
    from app import alta_poe
    from app.guard_routes import guard_for
    now=int(time.time())
    ip='10.0.1.2'
    stack.host.update(ip=ip,name='Original switch',groups=['HOMEii'],critical=False,location='')
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    def item(table,rows):
        return {'hostid':'42','key_':'homeii.network.'+table,'state':'0','lastclock':str(now),
                'lastvalue':json.dumps([{'{#SNMPINDEX}':k,**{'{#'+n.upper()+'}':v for n,v in r.items()}}
                                        for k,r in rows.items()])}
    items=[item('system',{'0':{'description':'Alta S8-POE 2.5h'}}),
           item('interfaces',{str(10000+i):{'label':'Desk' if i==2 else f'Port {i}','type':6,'up':1}
                              for i in range(1,9)})]
    stack.engine.client=lambda:SimpleNamespace(call=lambda method,params:items)
    stack.engine.discoveries=lambda **kw:{'devices':[]}
    calls=[]
    def run(args,timeout):
        calls.append(args[0])
        if args[0]=='ssh-keyscan':
            return SimpleNamespace(stdout=ip+' ssh-rsa '+'A'*140)
        if args[0]=='ssh-keygen':
            Path(args[-1]).write_text('test-only-private')
            Path(args[-1]+'.pub').write_text('ssh-ed25519 '+'A'*68+' HNM-PoE')
            return SimpleNamespace(returncode=0)
        return SimpleNamespace(returncode=0,stdout=''.join(
            f'HOMEII_POE_PORT_{i}\nConsumption: {n} W\n' for i,n in enumerate((8,2.5,7.5,0))))
    monkeypatch.setattr(alta_poe,'_run',run)
    g=guard_for(core)
    g.poll(stack.snap,now)
    def power(action,**data):
        return stack.client.post('/api/engine/hosts/42/alta-poe',json={'expected_ip':ip,'action':action,**data})
    def device():
        return stack.client.get('/api/engine/network-overview').json()['equipment'][0]
    assert device()['poe_model']=='S8-POE'
    stack.actor['role']='user'
    assert power('prepare').status_code==403
    stack.actor['role']='admin'
    assert power('prepare',expected_ip='10.0.1.3').status_code==400
    assert power('prepare',command='unwanted').status_code==400
    assert not calls
    response=power('prepare')
    assert 'test-only-private' not in response.text
    key=response.json()
    assert key['public_key'].startswith('ssh-ed25519 ') and power('prepare').json()==key
    assert power('enable',fingerprint='wrong').status_code==400
    g.poll(stack.snap,now)
    assert calls==['ssh-keyscan','ssh-keygen']
    assert power('enable',fingerprint=key['fingerprint']).json()['state']=='enabled'
    assert device()['poe_w']==18
    g.poll(stack.snap,now+60)
    d=device()
    assert d['name']=='Original switch' and d['ports'][1]['port']=='Desk'
    assert [p['watts'] for p in d['ports']]==[8,2.5,7.5,0,None,None,None,None]
    assert g.history('42','poe_w')['points'][0][1]==18
    assert g.history('42','poe')['points'][0][1]==30
    assert power('disable',fingerprint=key['fingerprint']).json()['state']=='ready'
    assert device()['poe_w'] is None
    g.poll(stack.snap,now+120)
    assert calls.count('ssh')==2 and device()['poe_w'] is None


def test_local_snmp_to_port_alert_history_and_approved_ap_link(stack, monkeypatch):
    from app.guard_routes import guard_for
    g = guard_for(core)
    now = int(time.time())
    stack.host.update(ip='10.0.1.2', name='Main', groups=['HOMEii'], critical=False, location='')
    stack.snap['devices'].append(dict(stack.host, id='43', name='Hall', ip='10.0.1.3', registered_mac='00:11:22:33:44:55'))
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    def table(key, index, **columns):
        row = {'{#SNMPINDEX}':index, **{'{#'+k.upper()+'}':str(v) for k,v in columns.items()}}
        return {'key_':'homeii.network.'+key, 'lastvalue':json.dumps([row]),'state':'0','lastclock':str(now),'hostid':'42'}
    items = [
        table('system','0',description='Aruba Instant On 1930',name='SW1'),
        table('interfaces','12',label='12',type=6,up=1),
        table('power','1',watts=90,capacity=120),
        table('local','12',id='12'),
        table('neighbors','9.12.1',mac='00:11:22:33:44:55',subtype=4,description='Aruba Instant On AP22',name='North'),
        {'hostid':'42','key_':'homeii.snmp.poe','state':'0','lastclock':str(now),'lastvalue':'65'},
    ]
    stack.engine.client = lambda: SimpleNamespace(call=lambda method, params: items)
    stack.engine.discoveries = lambda **kw: {'devices':[]}
    g.profile('42',{'kind':'switch','required_ports':['12']},stack.snap)
    g.poll(stack.snap, now)
    c = stack.client
    hosts = sorted(c.get('/api/engine/devices').json()['devices'], key=lambda d:d['id'])
    assert hosts[0]['model']=='1930' and hosts[0]['name']=='Main'
    assert hosts[1]['model']=='AP22' and hosts[1]['device_type']=='wifi' and hosts[1]['port']=='12'
    assert c.get('/api/engine/topology').json()['nodes'][1]['suggested']=='42'
    assert g.history('42','poe')['points'][0][1] == 65
    assert g.history('42','poe_w')['points'][0][1] == 90
    assert g.dashboard(stack.snap,now)['devices'][0]['ports'][0]['peer']=='North'
    assert not g.dashboard(stack.snap,now+181)['devices'][0]['ports']
    assert not g.dashboard(stack.snap,now,details=False)['devices'][0]['ports']
    proposal = c.get('/api/engine/identity-review').json()['rows'][1]
    writes = []
    stack.engine.update_host = lambda host, data, **kw: writes.append((host,data,kw)) or {'ok':True}
    payload = {'parent':'42','link':proposal['link'],'expected':{k:proposal[k] for k in ('ip','name','mac','groups')}}
    assert c.post('/api/engine/hosts/43/update',json=payload).json()['ok']
    assert writes == [('43',{'parent':'42'},{'verified_port':'12'})]
    stack.snap['devices'][1].update(parent='42',confirmed_port='12',status='offline')
    now += 60
    items[:] = [table('interfaces','12',label='12',type=6,up=2)]
    g.poll(stack.snap,now)
    snap = {**stack.snap, 'events':[{'hostids':['43']}]}
    from app.device_identity import discovery_identity
    snap = discovery_identity(snap, core)
    g.triage(snap,now)
    assert snap['events'][0]['uplink']['up'] is False and snap['events'][0]['uplink']['watts'] is None
    assert g.dashboard(snap,now)['findings'][0]['code'] == 'ports_down'
    g.stop_network('42')
    assert not g.dashboard(snap,now)['findings']
    assert g.dashboard(snap,now)['devices'][0]['checks']['poe']['value']==65
    assert g.history('42','poe_w')['points'][0][1]==90


def test_relay_reads_assessed_kev_and_refuses_stale_measurements():
    assert importlib.util.find_spec('deploy.homeii_relay')
    from deploy.homeii_relay import convert, policy, watch

    now = int(time.time())
    assert policy(
        {'vulnerabilities': [{'cveID': 'CVE-TEST'}]},
        [{'ip': '192.0.2.1', 'confirmed': ['CVE-TEST'], 'stamp': now}],
    )[0]['values'] == {'kev': 1}
    assert not convert(
        'metrics',
        [{'device': 'a', 'stamp': now - 900, 'frames': 12}],
        {'a': '192.0.2.1'},
        now,
        fields={'fps': 'frames'},
    )
    assert convert(
        'metrics',
        [{'device': 'a', 'stamp': now, 'frames': 12}],
        {'a': '192.0.2.1'},
        now,
        fields={'fps': 'frames'},
    )[0]['values'] == {'fps': 12}
    state = {}
    assert not watch(state, False, 2)
    assert watch(state, False, 2) == 'offline'
    assert not watch(state, False, 2)
    assert watch(state, True, 2) == 'recovered'


def test_ha_explicit_entity_mapping_never_sends_unselected_values():
    path = Path(__file__).parents[1] / 'custom_components/homeii_network_monitor/telemetry.py'
    assert path.exists()
    spec = importlib.util.spec_from_file_location('telemetry', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    now = int(time.time())
    states = {
        'sensor.charge': SimpleNamespace(state='21'),
        'sensor.other': SimpleNamespace(state='private'),
        'binary_sensor.link': SimpleNamespace(state='on'),
    }
    mapping = mod.parse('192.0.2.2 battery sensor.charge\n192.0.2.2 video_ok binary_sensor.link')
    assert mod.rows(mapping, states.get, now) == [point(now, battery=21, video_ok=1)]
    with pytest.raises(ValueError):
        mod.parse('192.0.2.2 video_ok camera.private')
    states['binary_sensor.link'].state = 'unavailable'
    assert mod.rows(mapping, states.get, now) == [point(now, battery=21)]
    from datetime import datetime, timezone

    states['sensor.charge'].last_reported = datetime.fromtimestamp(now - 700, timezone.utc)
    assert not mod.rows(mapping, states.get, now)
    states['sensor.charge'].last_reported = datetime.fromtimestamp(now - 5, timezone.utc)
    assert mod.rows(mapping, states.get, now) == [point(now - 5, battery=21)]


def test_reporting_source_handover_and_delayed_recovery(stack):
    g = guard(stack)
    now = int(time.time())
    g.ingest('vms', [point(now, video_ok=0)], stack.snap, now)
    g.observe(stack.snap, now + 900)
    assert len(g.dashboard(stack.snap, now + 900)['findings']) == 2
    overview = dict(stack.snap)
    g.triage(overview, now + 900)
    assert [e['service'] for e in overview['service_events'] if e.get('reading_stale')] == ['video_ok']
    g.ingest('ha', [point(now + 850, video_ok=1)], stack.snap, now + 910)
    assert not g.dashboard(stack.snap, now + 910)['findings']


def test_zabbix_conflict_does_not_block_unrelated_measurements(stack):
    g = guard(stack)
    now = int(time.time())
    g.ingest('ha', [point(now, latency=20)], stack.snap, now)
    accepted = g.ingest('zabbix', [point(now + 5, latency=15, loss=10)], stack.snap, now + 5)
    assert accepted['accepted'] == 1
    checks = g.dashboard(stack.snap, now + 5)['devices'][0]['checks']
    assert checks['latency']['origin'] == 'ha' and checks['loss']['value'] == 10


def test_relay_never_dates_unstamped_archives_as_live_and_revocation_hides_site(stack):
    from deploy.homeii_relay import convert

    now = int(time.time())
    ip = '192.0.2.10'
    assert not convert(
        'syslog', [{'device': 'a', 'event': 'cfg'}], {'a': ip}, now, fields={'cfg': 'config_changed'}
    )
    g = guard(stack)
    key = g.issue({'kind': 'site', 'label': 'Branch', 'readers': ['ops']})
    g.revoke(key['id'])
    assert not g.sites('ops', False)
    with pytest.raises(EngineError):
        g.branch(
            key['id'], {'stamp': now, 'online': 1, 'offline': 0, 'unknown': 0, 'issues': 0, 'total': 1}, now
        )


def test_timeline_distinguishes_observed_and_approved_moves_and_detects_replacement(stack, monkeypatch):
    g = guard(stack)
    row = {'ip':stack.host['ip'], 'mac':'00:11:22:33:44:55'}
    monkeypatch.setattr(core,'read_proc_arp',lambda:[row])
    g.observe(stack.snap)
    row['mac']='00:11:22:33:44:88'
    g.observe(stack.snap)
    assert g.dashboard(stack.snap)['findings'][0]['code']=='identity_changed'
    row['ip']='192.0.2.99'
    row['mac']='00:11:22:33:44:55'
    g.observe(stack.snap)
    g.desk.track('42','move','192.0.2.2 → 192.0.2.99')
    g.desk.track('43','added','192.0.2.90')
    path='/api/engine/timeline?host=42&addresses=true'
    rows=stack.client.get(path).json()['entries']
    assert [r['action'] for r in rows]==['move','open','open']
    assert rows[1]['new_ip']=='192.0.2.99'
    stack.actor['role']='viewer'
    assert stack.client.get(path).status_code==403
    assert stack.client.get('/api/engine/recycle-bin').status_code==403


def test_shared_categories_versioned_and_portable(stack):
    path='/api/engine/categories'
    rows=[{'name':'Cameras','label':'שער','tone':'iris','icon':'dome'}]
    assert stack.client.post(path,json={'previous':[], 'items':rows}).json()['items']==rows
    assert stack.client.post(path,json={'previous':[], 'items':[]}).status_code==400
    assert stack.client.post(path,json={'previous':rows,'items':rows*2}).status_code==400
    cfg=stack.client.post('/api/engine/transfer/export',json={'scope':'settings'}).json()
    assert cfg['settings']['categories']==rows
    stack.actor['role']='user'
    assert stack.client.post(path,json={'previous':rows,'items':[]}).status_code==403


def test_port_load_and_analytics_scope(stack):
    g=guard(stack)
    now=int(time.time())
    port={'port':'01','up':1,'required':True,'watts':10,'errors':0,'in_bps':90,'out_bps':40,'speed_bps':100}
    row={'id':'42','stamp':now,'ports':[port]}
    g.ingest('switch',[row],stack.snap,now)
    d=g.dashboard(stack.snap,now)['devices'][0]
    assert d['ports'][0]['load']==90 and d['checks']['load']['passed'] is False
    with pytest.raises(EngineError):
        g.ingest('switch',[dict(row,ports=[dict(port,speed_bps=0)])],stack.snap,now)
    stack.host.update(notes='PRIVATE',labels='PRIVATE',serial='PRIVATE',registered_mac='00:11:22:33:44:55')
    for scope in ('analytics','analytics_services'):
        key=g.issue({'kind':scope,'label':'test'})
        headers={'Authorization':'Bearer '+key['token']}
        data=stack.client.get('/api/ha/dashboard',headers=headers).json()
        if scope=='analytics':
            assert 'checks' not in data['devices'][0]
        else:
            assert data['schema']=='homeii-analytics/2'
            assert data['devices'][0]['checks']['load']['value']==90
            assert 'PRIVATE' not in str(data) and 'policy' not in data['scores']
        assert stack.client.post('/api/guard/receive',headers=headers,json={'rows':[row]}).status_code==403


def test_adaptive_load_notices_only_consecutive_spikes_and_avoids_duplicate_limit_alerts(stack):
    g=guard(stack)
    now=int(time.time())
    for n in range(14,0,-1):
        stamp=now-n*86400
        g.ingest('switch',[point(stamp,load=30,poe=35)],stack.snap,stamp)
    for stamp in (now,now+60):
        g.ingest('switch',[point(stamp,load=73,poe=99)],stack.snap,stamp)
    assert {r['code'] for r in g.dashboard(stack.snap,now+60)['findings']}=={'anomaly.load','poe'}


def test_topology_does_not_apply_suggestions_or_form_cycles(stack):
    g=guard(stack)
    a=dict(stack.host,mac='00:11:22:33:44:55',switch='Hub',port='01')
    b=dict(a,id='43',ip='192.0.2.3',name='Hub',mac='00:11:22:33:44:66',switch='')
    snapshot={'devices':[a,b]}
    assert g.topology(snapshot,True)['nodes'][0]['suggested']=='43' and a['parent']==''
    assert 'suggested' not in g.topology(snapshot,False)['nodes'][0]
    b['switch']=a['name']
    assert all('suggested' not in n for n in g.topology(snapshot,True)['nodes'])

def test_learned_identity_conflict_is_deduplicated_after_review(stack, monkeypatch):
    g = guard(stack)
    row = {'ip':stack.host['ip'], 'mac':'00:11:22:33:44:55'}
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [row])
    g.observe(stack.snap)
    row['mac'] = '00:11:22:33:44:88'
    g.observe(stack.snap)
    case, = g.dashboard(stack.snap)['findings']
    assert case['code'] == 'identity_changed'
    assert stack.client.get('/api/engine/identity-review').json()['rows'][0]['identity_changed']
    g.review(case['id'], 'operator', {'action':'close', 'note':'Checked replacement'})
    g.observe(stack.snap)
    assert not g.dashboard(stack.snap)['findings']
    row['mac'] = '00:11:22:33:44:77'
    g.observe(stack.snap)
    assert g.dashboard(stack.snap)['findings'][0]['id'] != case['id']

def test_retired_device_stops_escalation_without_a_false_recovery(stack):
    g = guard(stack)
    now = int(time.time())
    g.ingest('switch', [point(now, load=99)], stack.snap, now)
    assert g.count() == 1
    g.desk.track('42', 'trash', stack.host['ip'])
    assert g.count() == 0
    entries = g.desk.timeline('42')['entries']
    assert [e['action'] for e in entries] == ['trash','open']

def test_host_available_for_manual_discovery_and_repeat_identification(stack,monkeypatch):
    from app import device_identity
    row = {'ip':stack.host['ip'], 'mac':'00:11:22:33:44:55', 'local_host':True,
           'reported_name':'Home Assistant OS', 'machine':'test-board','hostname':'my-ha'}
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    for mod in (engine_routes,device_identity):
        monkeypatch.setattr(mod,'local_host',lambda: row)
    stack.engine.discoveries = lambda **kw: {'devices':[], 'rules':[]}
    client = stack.client
    stack.snap['devices'] = []
    url = '/api/engine/discovery'
    assert client.get(url+'?summary=true').json()['host_ip'] == row['ip']
    host, = client.get(url).json()['devices']
    assert host['local_host'] and host['confidence']=='matched'
    assert client.get('/api/engine/identity?ip='+row['ip']).json()['device_type']=='server'
    stack.host.update(name=row['ip'], groups=['HOMEii'])
    stack.snap['devices'] = [stack.host]
    assert not client.get(url).json()['devices']
    review, = client.get('/api/engine/identity-review?refresh=true').json()['rows']
    assert review['changes']=={'name':'Home Assistant OS', 'group':'שרתים'}
    assert client.get('/api/engine/guard').json()['devices'][0]['kind']=='server'


def test_isolated_latency_and_loss_spikes_and_real_critical_incident(stack):
    g = guard(stack)
    start = int(time.time())-2000
    for n in range(120):
        bad = n % 2 == 0
        now = start + n*10
        g.ingest('zabbix',[point(now, latency=201 if bad else 7, loss=20 if bad else 0)],stack.snap,now)
    assert g.count()==0
    for delta in (10, 240, 250):
        g.ingest('zabbix',[point(now+delta, latency=222)],stack.snap,now+delta)
        assert g.count() == int(delta==250)
    g.triage(stack.snap,now+250)
    alert, = stack.snap['service_events']
    assert alert['reading']['value']==222 and alert['reading']['limit']==150
    g.ingest('zabbix',[point(now+260,latency=5)],stack.snap,now+260)
    assert g.count()==0
    stack.host['critical'] = True
    g.ingest('zabbix',[point(now+270,loss=20)],stack.snap,now+270)
    assert g.count()==1


def test_video_evidence_distinguishes_signal_recording_disk_and_expiry(stack):
    g = guard(stack)
    now = int(time.time())
    stack.snap['devices'].append(dict(stack.host,id='43',ip='192.0.2.3',name='NVR'))
    g.ingest('vms',[point(now,video_ok=1,recording_age=700),
                    {'id':'43','stamp':now,'values':{'disk_ok':0,'channels_down':0}}], stack.snap,now)
    camera, recorder = g.dashboard(stack.snap,now)['devices']
    assert camera['video_status']=={'stream':'ok','recording':'failed'}
    assert recorder['video_status']=={'channels':'ok','recording':'unknown','storage':'failed'}
    stack.host.update(mac='00:11:22:33:44:55',recorder='NVR')
    g.triage(stack.snap,now)
    event = next(e for e in stack.snap['service_events'] if e['service']=='recording_age')
    assert event['recorder_storage']
    assert g.dashboard(stack.snap,now+3600)['devices'][0]['video_status']['stream']=='stale'
    stack.host['status']='paused'
    assert g.dashboard(stack.snap,now)['devices'][0]['video_status']['recording']=='unknown'


def test_address_map_uses_full_inventory_and_never_truncates(stack, monkeypatch):
    from app import local_host
    monkeypatch.setattr(core, 'get_networks', lambda: ['192.0.2.0/24', '198.51.100.0/30'])
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip': '192.0.2.3'}])
    monkeypatch.setattr(core, 'arp_scan_networks', lambda: [{'ip': '192.0.2.2'}, {'ip': '192.0.2.255'}])
    monkeypatch.setattr(local_host, 'local_host', lambda: {'ip': '192.0.2.1'})
    stack.host['status'] = 'offline'
    stack.engine.archived = {'7': {'ip': '192.0.2.4'}}
    stack.engine.discoveries = lambda: {'devices': [{'ip': '192.0.2.5'}], 'rules': []}

    def run(**opts):
        result = stack.client.post('/api/tools/run', json={'tools': ['free_ips'], **opts})
        return result.json()['tools']['free_ips']

    result = run()
    assert result['checked'] == 254 and result['available'] == 249 and not result['truncated']
    assert result['items'] == ['192.0.2.' + str(i) for i in range(6,255)]
    assert result['known']['192.0.2.2'] == {'source':'monitored', 'name':'Camera 1', 'id':'42'}
    assert run(network='198.51.100.0/30')['items'] == ['198.51.100.1','198.51.100.2']
    assert run(target='198.51.100.1')['checked'] == 2
    assert not run(network='203.0.113.0/24')['ok']
    stack.snap['stale'] = True
    assert run()['error'] == 'inventory_stale'
    stack.actor['role'] = 'viewer'
    assert stack.client.post('/api/tools/run',json={'tools':['free_ips']}).status_code == 403


def test_address_map_empty_and_partial_inventory(stack, monkeypatch):
    from app import local_host
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    monkeypatch.setattr(core, 'arp_scan_networks', lambda: [])
    monkeypatch.setattr(core, 'get_networks', lambda: ['192.0.2.0/30','0.0.0.0/0','::/0'])
    monkeypatch.setattr(local_host, 'local_host', lambda: {'ip': '192.0.2.1'})
    stack.engine.discoveries = lambda: {'devices': [], 'rules': [], 'truncated': True}
    result = core.free_ips_diagnostics()
    assert result['partial'] and result['items']==[] and result['available']==0
    assert core.free_ips_diagnostics(network='0.0.0.0/0')['error']=='network_too_large'
    assert core.free_ips_diagnostics(network='::/0')['error']=='invalid_network'


def test_dhcp_excludes_pool_and_static_leases_per_network(stack, monkeypatch):
    from app import local_host
    monkeypatch.setattr(core, 'get_networks', lambda: ['192.0.2.0/24','198.51.100.0/30'])
    monkeypatch.setattr(core, 'arp_scan_networks', lambda: [])
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    monkeypatch.setattr(local_host, 'local_host', lambda: {})
    stack.engine.discoveries = lambda: {'devices':[], 'rules':[]}
    data = dict(network='192.0.2.0/24',gateway='192.0.2.1',start='192.0.2.100',end='192.0.2.249',
                leases=['192.0.2.2','192.0.2.3','192.0.2.130','192.0.2.3'],revision=None)

    def save(**options):
        return stack.client.post('/api/tools/dhcp',json={**data,**options}).status_code

    for bad in (dict(leases=['192.0.2.255']),dict(leases=['198.51.100.1']),dict(start='192.0.2.250'),
                dict(start=''),dict(gateway='192.0.2.0'),dict(network='203.0.113.0/24')):
        assert save(**bad) == 400
    assert save() == 200 and save() == 409
    result = core.free_ips_diagnostics()
    assert result['items'] == ['192.0.2.'+str(n) for n in [*range(4,100), *range(250,255)]]
    assert result['known']['192.0.2.2']['id'] == '42'
    assert result['known']['192.0.2.130']['source'] == 'lease'
    assert result['known']['192.0.2.249']['source'] == 'pool'
    assert core.free_ips_diagnostics(network='198.51.100.0/30')['available'] == 2
    assert save(revision=result['dhcp']['revision'],leases=[],gateway='',start='',end='') == 200
    assert core.free_ips_diagnostics()['available'] == 253
    stack.actor['role'] = 'viewer'
    assert save() == 403


def test_reviewed_csv_updates_only_the_matching_device(stack, monkeypatch):
    monkeypatch.setattr(core,'read_proc_arp',lambda:[])
    stack.engine.discoveries = lambda: {'devices':[{'ip':'192.0.2.3'}],'rules':[]}
    calls = []
    stack.engine.update_host = lambda hid, values: calls.append((hid,values)) or {'ok':True}
    csv = ('\ufeffשם התקן;כתובת התקן;קטגוריה\nכניסה;192.0.2.2;מצלמות\n'
           'אינטרקום;192.0.2.3;דלתות\nduplicate;192.0.2.2;other\n')
    preview = stack.client.post('/api/engine/import-preview',json={'csv':csv,'match_existing':True}).json()
    assert not calls and preview['rows'][0]['detected']
    assert preview['rejected'] == [{'line':4,'reason':'duplicate_address'}]
    update, = preview['updates']
    assert update['changes'] == {'name':'כניסה','category':'מצלמות'}
    path = '/api/engine/hosts/42/update'
    body = {**update['changes'],'expected':update['expected'],'import_match':True}
    assert stack.client.post(path,json={**body,'ip':'192.0.2.7'}).status_code >= 400
    stack.snap['devices'].append(dict(stack.host,id='43'))
    assert stack.client.post(path,json=body).json()['error'] == 'identity_changed'
    stack.snap['devices'].pop()
    stack.host['ip'] = '192.0.2.8'
    assert stack.client.post(path,json=body).json()['error'] == 'identity_changed'
    assert not calls
    stack.host['ip'] = '192.0.2.2'
    assert stack.client.post(path,json=body).status_code == 200
    assert calls == [('42',update['changes'])]
    stack.host.update(name='כניסה',groups=['מצלמות'])
    result = stack.client.post('/api/engine/import-preview',json={'csv':csv,'match_existing':True}).json()
    assert result['unchanged'] == 1 and not result['updates']


def test_pairing_requires_local_request_admin_and_original_secret(stack):
    import hashlib
    c = TestClient(api.app, client=('127.0.0.1', 50123))
    secret = 'hm.' + 'a' * 48
    digest = hashlib.sha256(secret.encode()).hexdigest()
    path = '/api/analytics/pair'
    auth = {'Authorization':'Bearer ' + secret}
    assert c.post(path,json={'digest':digest},headers={'Origin':'http://example.org'}).status_code == 403
    assert c.post(path,json={'digest':secret}).status_code >= 400
    response = c.post(path,json={'digest':digest}).json()
    code = hashlib.sha256(('HOMEII/1/'+digest).encode()).hexdigest()[:12].upper()
    assert response == {'code':code,'protocol':'homeii-pair/1','ttl':300}
    assert c.get('/api/ha/dashboard',headers=auth).status_code == 403
    request = '/api/engine/guard/pair/' + code
    g = guard(stack)
    assert digest not in str(g.pairings())
    stack.actor['role'] = 'viewer'
    assert c.post(request,json={'approve':True}).status_code == 403
    stack.actor['role'] = 'admin'
    assert c.post(request,json={'approve':True}).status_code == 200
    assert c.get('/api/ha/dashboard',headers={'Authorization':'Bearer hm.'+digest}).status_code == 403
    assert c.get('/api/ha/dashboard',headers=auth).json()['schema'] == 'homeii-analytics/2'
    assert not g.pairings()
    assert c.post('/api/guard/receive',json={},headers=auth).status_code == 403
    g.revoke(g.keys()[0]['id'])
    assert c.get('/api/ha/dashboard',headers=auth).status_code == 403
    assert c.post(path,json={'digest':digest}).status_code >= 400
    code = g.request_pairing('0'*64)['code']
    g.decide_pairing(code,True)
    with pytest.MonkeyPatch.context() as clock:
        later = time.time()+301
        clock.setattr(time,'time',lambda:later)
        assert not g.pairings()
        with pytest.raises(EngineError):
            g.decide_pairing(code,False)


def test_header_disconnects_are_network_wide_bounded_and_minimal(stack, monkeypatch):
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    stack.actor['role'] = 'viewer'
    stack.host.update(critical=False)
    stack.snap['devices'].extend(
        dict(stack.host, status='offline', id=str(i), name='Lobby ' + str(i), critical=i==9,
             ip='192.0.2.' + str(i), serial='private') for i in range(3, 10)
    )
    report = stack.client.get('/api/engine/devices?group=empty&limit=1').json()
    assert not report['devices']
    rows = report['offline_preview']
    assert len(rows) == 4 and rows[0]['id'] == '9'
    assert all(set(row)=={'id','name','ip','last_check'} for row in rows)
    assert 'moves' not in report

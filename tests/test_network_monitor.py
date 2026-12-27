"""Offline fixtures with the same multi-index JSON as Zabbix SNMP walk preprocessing."""
import json
from unittest.mock import Mock

import pytest

from app.device_metrics import interface_details, setup_metrics
from app.network_identity import identify
from app.network_monitor import PREFIX, decode, profile_items, table_rows
from app.zabbix import Engine, EngineError


@pytest.mark.parametrize('text,maker,model,kind', [
    ('S5E29A#AC3','Aruba','1840','switch'),
    ('S4A35A','Aruba','1940','switch'),
    ('R4W05A','Aruba','AP22','wifi'),
    ('S1U79A','Aruba','AP22D','wifi'),
    ('R9B31A','Aruba','AP25','wifi'),
    ('S1T37A','Aruba','AP27','wifi'),
    ('S1T26A','Aruba','AP32','wifi'),
    *[('HPE Networking Instant On '+m, 'Aruba', m, 'switch') for m in ('1830','1840','1930','1940','1960')],
    *[('Aruba Instant On '+m, 'Aruba', m, 'wifi') for m in ('AP11','AP22','AP25','AP32')],
    *[('Alta '+m, 'Alta Labs', m, 'switch') for m in ('S8-POE','S16-POE','S24-POE','S48-POE','S48-APOE')],
    ('Alta AP6 2.4n', 'Alta Labs', 'AP6', 'wifi'),
    ('Alta-AP6-Pro', 'Alta Labs', 'AP6-Pro', 'wifi'),
    ('AP6-Pro-Outdoor', 'Alta Labs', 'AP6-Pro-Outdoor', 'wifi'),
    ('Alta S24 2.0a', 'Alta Labs', 'S24', 'switch'),
    ('ArubaOS-CX 6300M', 'Aruba', 'CX 6300M', 'switch'),
    ('JL683A', 'Aruba', '1930', 'switch'),
    ('JL811A', 'Aruba', '1830', 'switch'),
    ('JL809A', 'Aruba', '1960', 'switch'),
    ('printer-1930', '', '', ''),
    ('Galaxy S8', '', '', ''),
    ('AP6', '', '', ''),
])
def test_network_models(text, maker, model, kind):
    assert identify(text) == (maker, model, kind)


def test_vendor_evidence_is_never_a_model_or_an_operator_override():
    from app.network_identity import enrich_network
    assert identify('AP6','Alta Networks') == ('Alta Labs','AP6','wifi')
    assert identify('', 'Alta Networks') == ('Alta Labs','','')
    assert identify('AP22','Aruba, a Hewlett Packard Enterprise Company') == ('Aruba','AP22','wifi')
    d = {'name':'Aruba AP22','ip':'10.0.0.1','field_sources':{},'identity_sources':[]}
    assert 'network_vendor' not in enrich_network(d)
    assert 'network_vendor' not in enrich_network({**d,'identity_changed':True},{'description':'Alta AP6'})
    assert 'network_vendor' not in enrich_network({**d,'vendor':'Alta Networks'}, {'description':'Aruba Instant On AP22'})


def test_alta_hotspot_only_accepts_local_redirect_for_the_same_device(monkeypatch):
    import http.client
    from app.network_monitor import alta_hotspot

    connection = Mock()
    monkeypatch.setattr(http.client, 'HTTPConnection', connection)
    for target in ('localhost', '127.0.0.1', '169.254.1.1', '::1', '203.0.113.1', '10.8.0.11:81'):
        assert not alta_hotspot(target)
    assert not connection.called
    response = connection.return_value.getresponse.return_value
    url = 'http://10-8-0-11.test.ddns.manage.alta.inc/hotspot.html'
    for status, location in [(200,url), (307,''), (307,url.replace('-11.', '-112.')),
                             (307,url.replace('inc/', 'inc.example.org/')), (307,url+'?key=secret'),
                             (307,url.replace('.test.', '@example.org/'))]:
        response.status = status
        response.getheader.return_value = location
        assert not alta_hotspot('10.8.0.11')
    connection.return_value.getresponse.side_effect = TimeoutError
    assert not alta_hotspot('10.8.0.11')
    assert connection.return_value.close.call_count == connection.call_count


def test_alta_hints_expire_and_never_override_identity(monkeypatch):
    from app.network_monitor import NetworkMonitor
    monitor = NetworkMonitor()
    d = {'ip':'10.0.0.9','mac':'bc:b9:23:00:00:09','identity':'local_neighbor',
         'vendor':'Alta Networks','field_sources':{},'identity_sources':[]}
    key = d['ip'], d['mac']
    monitor.alta_hints[key] = (float('inf'), 'UpperFloor', True)
    assert monitor.enrich(dict(d,identity_changed=True)).get('device_type') is None
    assert monitor.enrich(dict(d,identity='inventory')).get('device_type') is None
    assert monitor.enrich(dict(d,device_type='switch'))['device_type'] == 'switch'
    assert not monitor.enrich(dict(d), stale=True).get('device_type')
    monitor.alta_hints[key] = (0, 'UpperFloor', True)
    assert not monitor.enrich(dict(d)).get('device_type')
    read = Mock()
    monkeypatch.setattr('app.network_monitor.alta_hotspot',read)
    monitor.check_alta([dict(d, hostname='Route10')],None)
    assert not read.called and not monitor.enrich(dict(d)).get('device_type')


def walk(name, rows, stamp=900):
    return {'key_':PREFIX+name, 'state':'0', 'lastclock':str(stamp), 'hostid':'42',
            'lastvalue':json.dumps([{'{#SNMPINDEX}':index, **{'{#'+k.upper()+'}':str(v) for k,v in data.items()}}
                                    for index,data in rows.items()])}


def test_reenable_upgrades_only_unmodified_local_walks():
    from app.device_metrics import profile_changes
    items = [dict(r,itemid=str(i),status='1') for i,r in enumerate(profile_items('42',legacy=True))]
    new = {r['key_']:r for r in profile_items('42')}
    for item in items:
        item['preprocessing'][0]['type']='29'
    changes = profile_changes('42',items,True)
    upgraded = [items[int(c['itemid'])]['key_'] for c in changes if 'snmp_oid' in c]
    assert set(upgraded)=={PREFIX+k for k in ('interfaces','poe','radios')}
    for c in changes:
        item = items[int(c['itemid'])]
        if 'snmp_oid' in c:
            assert c['snmp_oid']==new[item['key_']]['snmp_oid']
            item['preprocessing'][0]['params']='custom'
    assert all(set(c)=={'status','itemid'} for c in profile_changes('42',items,True))
    assert not profile_changes('42',items,False)


def test_local_instant_on_switch_and_uplink_evidence_expires():
    from app.network_monitor import NetworkMonitor, network_overview
    from app.network_identity import enrich_network
    monitor=NetworkMonitor()
    mac='00:11:22:33:44:55'
    switch=dict(id='s',ip='10.0.0.2',name='Main',status='online',field_sources={},identity_sources=[])
    ap=dict(id='a',ip='10.0.0.3',name='Room',status='online',mac=mac,field_sources={},identity_sources=[])
    report,_,links,_=decode(switch,[
        walk('system',{'0':{'description':'S4A35A'}}),
        walk('interfaces',{'7':{'label':'7','type':6,'admin':1,'up':1,'speed':1000000000}}),
        walk('poe',{'1.7':{'state':3,'enabled':1}}),
        walk('local',{'7':{'id':'7'}}),
        walk('neighbors',{'2.7.1':{'subtype':4,'mac':mac,'description':'R4W05A'}})
    ],900,{},[])
    monitor.reports['s',switch['ip']]=report
    enrich_network(switch,report)
    enrich_network(ap,link={**dict(links)[mac],'switch':switch['ip']})
    def snapshot(now):
        return network_overview([switch,ap],monitor,now,{},lambda _: '')['equipment']
    s,a=snapshot(900)
    assert s['aruba']['cloud_snmp'] and s['aruba']['read_only']
    assert s['aruba']['features']==dict(ports='SNMP',admin='SNMP',poe='SNMP',poeAdmin='SNMP',neighbors='LLDP')
    assert s['ports'][0]['poe_enabled'] is True
    assert a['model']=='AP22' and a['name']=='Room' and a['aruba']['identity']=='LLDP'
    assert a['aruba']['uplink']==dict(speed_bps=1000000000,poe_state=3)
    assert a['aruba']['features']=={'poe':'LLDP'} and not a['radios'] and not a['aruba']['snmp']
    report['forwarding']={'7':[mac]}
    report['direct']={}
    assert 'uplink' not in snapshot(900)[1]['aruba']
    assert all(not item['aruba']['features'] for item in snapshot(1081))


def test_instant_radio_noise_is_scoped_to_the_confirmed_ap():
    host={'ip':'10.0.0.3'}
    rows=[walk('aps',{'1':{'ip':'10.0.0.3','model':'515'},'2':{'ip':'10.0.0.4'}}),
          walk('radios',{'1.1':{'channel':'36','noise':-92,'clients':0},'1.2':{'channel':'5','noise':0},
                         '2.1':{'channel':'11','noise':-62}})]
    r=decode(host,rows,900,{},[])[0]
    assert r['instant_ap'] and len(r['radios'])==2 and r['radios'][0]['noise_dbm']==-92
    assert 'noise_dbm' not in r['radios'][1] and 'band' not in r['radios'][1]
    assert not decode({'ip':'10.0.0.9'},rows,900,{},[])[0]['radios']


def test_alta_explicit_single_password_uses_authenticated_encryption():
    data = {'version':3, 'username':'monitor', 'auth':'test-only-password'}
    with pytest.raises(EngineError):
        interface_details(data)
    data['snmp_profile'] = 'alta'
    assert interface_details(data) == {
        'version':3, 'securityname':'monitor', 'securitylevel':2, 'authprotocol':1, 'privprotocol':1,
        'authpassphrase':'test-only-password', 'privpassphrase':'test-only-password'}
    for invalid in ({'version':2, 'community':'other'}, {'username':''}, {'auth':'short'},
                    {'snmp_profile':'unknown'}, {'privacy':'another-password'}):
        with pytest.raises(EngineError):
            interface_details({**data, **invalid})


def test_alta_s8_excludes_management_from_front_panel_and_totals():
    def read(stamp, previous):
        rows = {'4':{'label':'Mgmt','type':6,'up':1,'in':stamp*100,'out':stamp*100}}
        for port in range(1,9):
            rows[str(10000+port)] = {'label':'Desk' if port==2 else f'Port {port}', 'type':6,
                'speed':100000000 if port==2 else 1000000000, 'up':2 if port in (4,7) else 1,
                'in':stamp,'out':stamp*2}
        return decode({'ip':'10.8.0.12'}, [
            walk('system',{'0':{'description':'Alta S8-POE 2.5h'}},stamp),
            walk('interfaces',rows,stamp),
            walk('alta_temp',{'1':{'degrees':37},'2':{'degrees':42}},stamp)
        ],stamp,previous,['Port 7'])
    _, counters, _, _ = read(900, {})
    report, _, _, samples = read(960, counters)
    assert report['firmware'] == '2.5h'
    assert len(report['ports']) == 8 and sum(p['up'] for p in report['ports']) == 6
    assert report['ports'][1]['port']=='Desk' and report['ports'][1]['speed_bps']==100000000
    assert samples[960]['in']==64 and samples[960]['out']==128 and samples[960]['ports_down']==1
    assert samples[960]['temperature']==42 and 'poe_w' not in samples[960]
    assert all(p['watts'] is None for p in report['ports'])
    assert [p.get('poe_slot') for p in report['ports']] == [1,2,3,4,None,None,None,None]
    assert report['capacity']==60 and report['poe_w'] is None


@pytest.mark.parametrize('text,expected', [
    ('Power Consumption: 6123 mW', 6.123), ('Consumption (mW): 2000', 2),
    ('Voltage=54V Current=110mA', 5.94), ('Consumption: 0.000 W', 0),
    ('Power limit: 30 W', None), ('Enabled=1', None), ('Consumption=8700', None),
    ('Voltage: 52 V', None), ('Power: 300 W', None), ('Power: -2W', None),
])
def test_alta_power_requires_electrical_measurements(text, expected):
    from app.alta_poe import watts
    assert watts(text)==expected


def test_alta_ssh_fixed_slot_reads_and_pinned_identity(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from app import alta_poe
    calls=[]
    def run(argv,timeout):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=''.join(
            f'HOMEII_POE_PORT_{i}\nConsumption: {n} mW\n' for i,n in enumerate((7000,2000,8000,0))))
    monkeypatch.setattr(alta_poe,'_run',run)
    (tmp_path/'known_hosts').write_text('10.0.0.1 ssh-rsa '+'A'*140+'\n')
    result=alta_poe._read(tmp_path,'10.0.0.1','S8-POE')
    assert result['watts']==[7,2,8,0] and result['state']=='ok'
    args,=calls
    assert 'StrictHostKeyChecking=yes' in args and 'IdentityAgent=none' in args
    assert 'PreferredAuthentications=publickey' in args and args[-2]=='root@10.0.0.1'
    assert [line for line in args[-1].splitlines() if line.startswith('poe ')]==[f'poe -p {i}' for i in range(4)]
    assert alta_poe.parse('HOMEII_POE_PORT_1\nPower: 1W',4)==[None]*4
    assert alta_poe.parse('HOMEII_POE_PORT_0\nEnabled: 1\nHOMEII_POE_PORT_1\n{"Enabled":0}',2,alta_poe.enabled)==[True,False]
    assert alta_poe.enabled('Enabled=1\nEnabled=0') is None
    assert alta_poe.enabled('Enabled=10') is None
    report={'poe_model':'S8-POE','poe_w':None,'ports':[{'port':'Desk','poe_slot':2,'watts':None}]}
    assert alta_poe.merge(report,result)=={'poe_w':17,'poe':28.33}
    assert report['ports'][0]['watts']==2
    result.update(watts=[1,0,None,2],state='partial')
    assert not alta_poe.merge(report,result) and report['poe_w'] is None
    assert report['ports'][0]['watts']==0
    assert not alta_poe.merge(report,{'state':'denied'})
    assert report['ports'][0]['watts'] is None and report['poe_w'] is None


def test_switch_rates_poe_and_counter_discontinuity():
    host = {'ip':'10.1.1.1'}
    def poll(stamp, value, old, reset='0'):
        return decode(host, [
            walk('system', {'0':{'description':'Aruba CX 6200F'}}, stamp),
            walk('interfaces', {'77':{'type':6, 'up':1, 'rxerr':value//100, 'txerr':0},
                                '88':{'type':24,'up':1}}, stamp),
            walk('extended', {'77':{'name':'1/1/3','in':value,'out':0,'mbps':1000,'reset':reset}}, stamp),
            walk('power', {'1':{'capacity':300,'watts':45}}, stamp),
            walk('cx', {'1.3':{'mw':9350}}, stamp),
            walk('poe', {'1.3':{'state':3}}, stamp),
        ], stamp, old, ['1/1/3'])
    first, counters, _, values = poll(900, 1000, {})
    assert len(first['ports']) == 1 and first['ports'][0]['watts'] == 9.35
    assert first['ports'][0]['errors'] is None and 'in' not in values[900]
    assert values[900] == {'poe_w':45,'poe':15,'ports_down':0}
    report, counters, _, values = poll(960, 1600, counters)
    assert report['ports'][0]['poe_state'] == 3
    assert values[960]['in'] == 80 and values[960]['out'] == 0 and values[960]['port_errors'] == 6
    assert poll(960, 1600, counters)[0]['ports'] == report['ports']
    assert 'in' not in poll(1020, 3000, counters, '100')[3][1020]
    assert 'in' not in poll(1020, 20, counters)[3][1020]
    assert 'in' not in poll(1200, 3200, counters)[3][1200]


def test_unsupported_incomplete_or_retired_data_does_not_become_zero():
    report, _, links, samples = decode({'ip':'10.0.0.1'}, [
        walk('interfaces', {'1':{'label':'1','type':6,'up':1}}),
        walk('poe', {'1.1':{'state':3}}),
        walk('power', {'1':{'capacity':120}}),
        walk('extended', {'1':{'mbps':1000}}, 500),
        {**walk('radios', {}), 'lastvalue':'truncated['},
        {**walk('system', {'0':{'description':'old'}}), 'state':'1'},
    ], 900, {}, ['2'])
    assert not samples and not links and not report['description']
    assert report['ports'][0]['watts'] is None and report['ports'][0]['speed_bps'] is None
    assert not table_rows('[null]', 'interfaces')
    assert not table_rows('[{"{#SNMPINDEX}":"1"},{"{#SNMPINDEX}":"1"}]', 'interfaces')


def test_automatic_aps_isolate_aruba_cluster_and_aggregate_alta_vaps():
    host = {'ip':'10.0.1.11'}
    ap, _, _, samples = decode(host, [
        walk('aps',{'0.1.2.3.4.5':{'ip':host['ip'],'name':'Hall','model':515,'cpu':12},
                    '0.1.2.3.4.6':{'ip':'10.0.1.12','name':'Roof','model':535,'cpu':40}}),
        walk('radios',{'0.1.2.3.4.5.1':{'channel':'36','load':15,'clients':7},
                       '0.1.2.3.4.6.1':{'channel':'40','load':89,'clients':40}})
    ], 900, {}, [])
    assert ap['name'] == 'Hall' and samples[900] == {'clients':7,'cpu':12}
    assert len(ap['radios']) == 1 and ap['radios'][0]['channel'] == '36'
    ap, _, _, samples = decode(host, [
        walk('system', {'0':{'description':'Alta AP6 2.4n'}}),
        walk('interfaces', {'2':{'label':'eth0','type':6,'up':1},'12':{'label':'br10','type':6,'up':1}}),
        walk('alta_radio',{'1':{'band':5,'channel':40,'load':8},'2':{'band':2,'channel':11,'load':14}}),
        walk('alta_vap',{'1':{'band':5,'clients':1},'2':{'band':5,'clients':4},'3':{'band':2,'clients':0}}),
        walk('alta_temp', {'1':{'degrees':43}})
    ], 900, {}, [])
    assert len(ap['ports']) == 1 and ap['firmware'] == '2.4n'
    assert samples[900] == {'clients':5,'temperature':43}
    assert [r['clients'] for r in ap['radios']] == [5,0]
    assert ap['radios'][1]['band'] == 2.4


def test_fdb_maps_bridge_port_to_ifindex_and_rejects_trunk():
    items = [
        walk('interfaces', {'32':{'type':6,'label':'8','up':1}}),
        walk('bridge', {'2':{'index':32}}),
        walk('fdb', {'0.1.2.3.4.5':{'port':2,'status':3}}),
    ]
    assert decode({'ip':'10.0.0.1'},items,900,{},[])[2] == [('00:01:02:03:04:05',{'port':'8','via':'FDB'})]
    items.append(walk('vlans', {'50.0.1.2.3.4.6':{'port':2,'status':3}}))
    assert not decode({'ip':'10.0.0.1'},items,900,{},[])[2]


def test_auto_profile_setup_rolls_back_only_new_interface(tmp_path):
    engine = Engine(tmp_path)
    host = {'managed':True,'id':'42','ip':'192.168.0.2'}
    engine.snapshot = lambda: {'devices':[host],'stale':False}
    client = Mock()
    engine.client = lambda: client
    payload = {'network':True,'expected_ip':host['ip'],'version':2,'community':'readonly-test'}
    client.call.side_effect = [[],[],{'interfaceids':['92']},EngineError('engine_unavailable'),{}]
    with pytest.raises(EngineError):
        setup_metrics(engine,'42',payload)
    assert client.call.call_args.args == ('hostinterface.delete',['92'])
    items = client.call.call_args_list[3].args[1]
    assert 'readonly-test' not in json.dumps(items)
    assert all(i['type'] == 20 and i['snmp_oid'].startswith('walk[') and i['preprocessing'][0]['type']==29 for i in items)
    assert {i['key_'] for i in profile_items('42','wifi','Alta Labs')} == {
        PREFIX+k for k in ('system','chassis','interfaces','extended','alta_radio','alta_vap','alta_temp','alta_stations')}
    client.call.side_effect = [[],[{'ip':host['ip'],'interfaceid':'91','useip':'1'}],EngineError('engine_unavailable')]
    with pytest.raises(EngineError):
        setup_metrics(engine,'42',payload)
    assert client.call.call_args.args[0] == 'item.create'


def test_stations_follow_mac_across_indexes_and_counter_resets():
    def poll(stamp, idx, value, previous):
        return decode({'ip':'10.0.0.1'}, [walk('alta_stations',{idx:{
            'mac':'00 11 22 33 44 55','ip':'10.2.3.4','signal':-83,'mhz':2462,'tx':65,'rx':54,
            'sent':value,'received':123,'drops':0,'vlan':1}},stamp)],stamp,previous,[])
    initial,counters,_,_=poll(900,'1',1000,{})
    assert initial['stations'][0]['sent_bps'] is None
    report,counters,_,_=poll(910,'12',2000,counters)
    row,=report['stations']
    assert row['mac']=='00:11:22:33:44:55' and row['signal']==-83 and row['mhz']==2462
    assert row['sent_bps']==800 and row['received_bps']==0 and row['tx']==65
    assert poll(910,'12',2000,counters)[0]['stations']==[row]
    assert poll(920,'3',40,counters)[0]['stations'][0]['sent_bps'] is None
    assert poll(1300,'12',5000,counters)[0]['stations'][0]['sent_bps'] is None


def test_overview_joins_station_to_forwarding_path_without_claiming_direct_cabling():
    from app.network_monitor import NetworkMonitor, network_overview
    monitor=NetworkMonitor()
    switch={'id':'s','name':'Core','ip':'10.0.0.1','device_type':'switch','status':'online'}
    ap={'id':'a','name':'West','ip':'10.0.0.2','device_type':'wifi','status':'online','mac':'00:01:02:03:04:06'}
    devices=[switch,ap]
    items=[
        walk('interfaces',{'5':{'type':6,'up':1,'label':'Port 1'}}),
        walk('bridge',{'1':{'index':5}}),
        walk('fdb',{'0.1.2.3.4.5':{'port':1,'status':3},'0.1.2.3.4.6':{'port':1,'status':3}}),
        walk('vlans',{'1.0.1.2.3.4.6':{'port':1,'status':3}})
    ]
    monitor.refresh({'s':switch,'a':ap},{'s':items,'a':[walk('alta_stations',{'1':{
        'mac':'00:01:02:03:04:05','ip':'10.2.3.4','signal':-80,'mhz':2462}})]},900,{}, {'s':set(),'a':set()})
    def get(stamp):
        return network_overview(devices,monitor,stamp,{},lambda _: 'Private / Randomized')['clients']
    assert not monitor.links
    assert len(get(900))==2
    station,access_point=get(900)
    assert access_point['name']=='West' and len(access_point['paths'])==1
    assert station['ip']=='10.2.3.4' and not station['vendor']
    assert station['paths']==[{'switch':'s','port':'Port 1','via':'FDB'}]
    assert station['wifi'][0]['ap']=='a'
    assert not get(1081)
    ap['status']='offline'
    assert not get(900)[0]['wifi']
    switch['identity_changed']=True
    assert not get(900)

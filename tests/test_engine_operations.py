"""Regression and synthetic scale checks. No network or live credentials required."""
import copy
from datetime import datetime, timezone
import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient
from app import api, engine_routes
from app.incident_desk import IncidentDesk, correlate
from app.device_metrics import setup_metrics, metrics
from app.zabbix import Engine, EngineError


def example():
    now = int(time.time())
    return {'stale':False, 'events_truncated':False,
            'devices':[{'id':str(n), 'ip':'192.0.2.'+str(n),'managed':True,'name':'Unit '+str(n),
                        'status':'offline','groups':['Lab'],'parent':'1' if n>1 else ''} for n in range(1,4)],
            'events':[{'id':str(n+10),'name':'Unavailable by ICMP ping','hostids':[str(n)],'since':now-100,
                       'acknowledged':False,'suppressed':False,'severity':n} for n in range(1,4)]}


@pytest.fixture
def journal(tmp_path):
    settings = {}
    def connect():
        db = sqlite3.connect(tmp_path/'test.db')
        db.row_factory = sqlite3.Row
        db.execute('CREATE TABLE IF NOT EXISTS users (username TEXT, active INTEGER, can_manage_alerts INTEGER, role TEXT)')
        return db
    core = SimpleNamespace(db=connect, get_setting=settings.get, set_setting=settings.__setitem__)
    source = Mock()
    source.public_config.return_value = {'url':'local'}
    source.snapshot.return_value = example()
    desk = IncidentDesk(core, source)
    desk.rules({'enabled':True,'minutes':1,'severity':0,'recovery':True})
    return desk


def test_triage_identifies_critical_dependents_and_healthy_upstream():
    snap=example()
    snap['devices'][2]['critical']=True
    snap['events'][2]['since']-=45
    correlate(snap)
    root=snap['events'][0]
    assert root['diagnosis']['code']=='shared_path'
    assert root['diagnosis']['window']==45 and root['diagnosis']['critical_count']==1
    assert root['impact'][0]['id']=='3'
    snap=example()
    snap['devices'][0]['status']='online'
    correlate(snap)
    assert snap['events'][1]['diagnosis']['code']=='local_path'
    assert 'related_to' not in snap['events'][1]


def test_metrics_exclude_unmeasured_hidden_and_other_sites(journal):
    now=int(time.time())
    with journal.core.db() as db:
        for i,(source,opened,accepted,closed,announced) in enumerate([
            (journal.source,now-500,now-440,now-20,1),
            (journal.source,now-200,None,None,1),
            (journal.source,now-800000,now-1,now,1),
            (journal.source,now-80,now-70,now,0),
            ('other',now-100,now-10,now,1),
        ]):
            db.execute('INSERT INTO engine_cases(source,id,opened,accepted,closed,announced) VALUES(?,?,?,?,?,?)',
                       (source,str(i),opened,accepted,closed,announced))
    report=journal.service_metrics(now)
    assert report['total']==2 and report['acknowledged']==report['recovered']==1
    assert report['response']==60 and report['recovery']==480
    assert journal.service_metrics(now+800000)['response'] is None


def test_journal_deduplicates_across_restart_and_requires_proof_of_recovery(journal):
    snap = journal.engine.snapshot()
    correlate(snap)
    journal.observe(snap)
    reopened = IncidentDesk(journal.core, journal.engine)
    for _ in range(3):
        reopened.observe(snap)
    feed = reopened.enrich(snap, True)['notifications']
    assert [(n['id'],n['action']) for n in feed] == [('11','open'),('11','escalate')]
    assert len(snap['events'][0]['impact']) == 2
    for key in ['stale','events_truncated']:
        reopened.observe({**snap,key:True,'events':[]})
    assert not journal.engine.client.called
    journal.engine.client().call.side_effect = [[],[{'eventid':'11','r_eventid':'88'}],
                                                 [{'eventid':'88','clock':int(time.time())}]]
    reopened.observe({**snap,'events':[]})
    assert not reopened.journal()['total']
    reopened.observe({**snap,'events':[]})
    assert reopened.journal()['total']==1
    assert reopened.enrich(snap, True)['notifications'][-1]['action']=='recovered'
    assert reopened.enrich(snap)['browser_feed'][-1]['action']=='recovered'


def test_assignment_notes_and_ack_protect_actor_and_suppress_escalation(journal):
    snap=journal.engine.snapshot()
    journal.observe(snap)
    journal.change('11','Desk',{'owner':'Desk','note':'Looking into it','accept':True})
    with pytest.raises(EngineError):
        journal.change('11','Desk',{'owner':'not-an-operator'})
    journal.observe(snap)
    entries=journal.journal('11')['entries']
    assert [e['action'] for e in entries]==['note','assigned','accepted','open']
    assert journal.enrich(snap)['events'][0]['owner']=='Desk'
    assert 'Looking into it' not in str(journal.enrich(snap,True))
    assert journal.engine.acknowledge.call_count==1


def test_ignored_and_uncertain_cases_do_not_hide_unrelated_problems(journal):
    snap=example()
    snap['events'][1]['name']='CPU pressure'
    snap['events'][2]['since']-=7200
    correlate(snap)
    assert all('related_to' not in e for e in snap['events'])
    snap['events'][2]['suppressed']=True
    journal.rules({**journal.rules(),'severity':2})
    journal.observe(snap)
    assert [e['id'] for e in journal.enrich(snap,True)['notifications']]==['12']
    assert not journal.enrich({**snap, 'events':[]})['events']
    with pytest.raises(EngineError):
        journal.rules({**journal.rules(),'minutes':0})


def test_csv_preview_respects_quotes_skips_existing_invalid_and_duplicate_addresses():
    result=engine_routes.preview_csv('IP,Name,Groups,Location,Critical\r\n192.0.2.5,"Front, hall",Lab,A,True\n'
        '192.0.2.1,Existing,,,\n192.0.2.5,Again,,,\nbad,Bad,,,',example())
    assert result['rows']==[{'ip':'192.0.2.5','name':'Front, hall','location':'A','group':'Lab','critical':True}]
    assert [r['reason'] for r in result['rejected']]==['duplicate_address','duplicate_address','invalid_ip']
    for bad in ['wrong\n192.0.2.1', 'IP\n'+'192.0.2.5\n'*501]:
        with pytest.raises(EngineError): engine_routes.preview_csv(bad,example())


def test_safe_host_changes_preserve_other_tags_interfaces_and_prevent_cycles(tmp_path):
    engine=Engine(tmp_path)
    engine.snapshot=Mock(return_value=example())
    client=Mock()
    engine.client=lambda:client
    client.call.return_value=[{'tags':[{'tag':'other','value':'kept'}],
        'interfaces':[{'interfaceid':'1','ip':'192.0.2.2','useip':'1'},{'interfaceid':'2','ip':'192.0.2.77','useip':'1'}]}]
    for payload in [{'ip':'192.0.2.3'},{'parent':'2'},{'parent':'1'},{'parent':'88'}]:
        with pytest.raises(EngineError): engine.update_host('1',payload)
    engine.update_host('2',{'ip':'192.0.2.33','parent':'3'})
    update=client.call.call_args.args[1]
    assert update['interfaces']==[{'interfaceid':'1','ip':'192.0.2.33'},{'interfaceid':'2'}]
    assert {'tag':'other','value':'kept'} in update['tags']
    assert {'tag':'homeii.parent','value':'3'} in update['tags']
    for key,ip in [('1','192.0.2.1'),('3','192.0.2.33')]:
        with pytest.raises(EngineError): engine.remove_host(key,{'confirm':ip})
    engine.remove_host('3',{'confirm':'192.0.2.3'})
    client.call.assert_called_with('host.delete',['3'])


def test_full_month_handles_pages_and_previous_calendar_leap_year(tmp_path):
    engine=Engine(tmp_path)
    engine.snapshot=Mock(return_value={'stale':False,'devices':[{'id':'1','itemid':'10','check_interval':60}]})
    client=Mock()
    engine.client=lambda:client
    end=int(datetime(2024,3,1,tzinfo=timezone.utc).timestamp())
    data=[{'clock':end-60*i,'value':i%2} for i in range(1,29*1440+1)]
    client.call.side_effect=[data[:20000],data[20000:40000],data[40000:]]
    result=engine.history('1',month='2024-03',previous=True)
    assert result['samples']==41760 and result['coverage']==100 and result['availability']==50
    assert result['to']==end and result['to']-result['from']==29*86400
    assert result['series'][0]['samples'] and result['series'][-1]['samples']
    with pytest.raises(EngineError): engine.history('1',month='2030-99')


def test_telemetry_uses_read_only_existing_interface_and_expired_data_is_unknown():
    engine=Mock()
    from threading import RLock
    engine.lock=RLock()
    engine.snapshot.return_value=example()
    client=engine.client()
    client.call.side_effect=[[],[{'interfaceid':'15'}],{'itemids':['44']},
        [{'key_':'homeii.snmp.in','itemid':'44','lastvalue':'120','lastclock':'1','state':'0','delay':'60','value_type':'0'}]]
    setup_metrics(engine,'1',{'oids':{'in':'1.3.6.1.2.1.2.2.1.10.1'}})
    item=client.call.call_args.args[1][0]
    assert item['interfaceid']=='15' and item['type']==20 and item['preprocessing'][0]['type']==10
    assert metrics(engine,'1')['metrics'][0]['value'] is None
    with pytest.raises(EngineError): setup_metrics(engine,'1',{'oids':{'in':'invalid'}})


def test_role_boundaries_for_inventory_and_incident_operations():
    http=TestClient(api.app)
    for role in ['viewer','control','user']:
        with patch.object(api,'session_user',return_value={'username':'observer','role':role}),patch.object(api,'log_audit'):
            for endpoint in ['rules','import-preview','hosts/1/metrics','hosts/1/delete','events/1/acknowledge']:
                assert http.post('/api/engine/'+endpoint,json={}).status_code==403
            assert http.get('/api/engine/journal').status_code==403


def test_category_art_uses_majority_across_pages_and_excludes_conflicts(tmp_path):
    engine = Engine(tmp_path)
    data = example()
    data['devices'] = [
        {**data['devices'][1], 'id':str(i), 'device_type':kind, 'groups':['Custom'], 'identity_changed':i == 3, 'critical':False}
        for i,kind in enumerate(['camera','switch','camera','camera'])
    ]
    engine.snapshot = lambda:copy.deepcopy(data)
    assert 'equipment_type' not in engine.inventory(limit=1)['groups'][0]
    data['devices'][3]['identity_changed'] = False
    assert engine.inventory(limit=1, page=2)['groups'][0]['equipment_type'] == 'camera'


def test_inventory_and_incident_load_with_5000_synthetic_devices(tmp_path):
    engine=Engine(tmp_path)
    data=example()
    data['devices']=[{**data['devices'][1],'id':str(i),'parent':'1' if i>1 else '',
        'location':'Campus','critical':False,'name':'Host '+str(i)} for i in range(1,5001)]
    data['events']=[{**data['events'][0],'id':str(i),'hostids':[str(i)]} for i in range(1,1001)]
    correlate(data)
    assert len(data['events'][0]['impact'])==999
    engine.snapshot=lambda:copy.deepcopy(data)
    result=engine.inventory(group='Lab',page=4,limit=12,focus='4999')
    assert result['focused']['id']=='4999' and result['total']==5000 and len(result['devices'])==12
    assert result['groups'][0]['affected']==1000


def test_notification_priorities_scope_and_only_raise_severity(journal):
    rules = {**journal.rules(), 'priorities':[{'group':'Lab','critical':True,'tag':'Gate','severity':4}]}
    journal.rules(rules)
    data = example()
    data['devices'][0].update(critical=True,labels='gate,front')
    data['devices'][1].update(critical=True,labels='other')
    journal.prioritize(data['events'],data['devices'],rules)
    assert [e['severity'] for e in data['events']] == [4,2,3]
    rules['priorities'][0]['severity'] = -1
    with pytest.raises(EngineError):
        journal.rules(rules)


def test_summary_only_reads_availability_and_does_not_poison_device_graphs(tmp_path):
    engine=Engine(tmp_path)
    engine.snapshot=Mock(return_value={'stale':False,'devices':[{'id':'1','itemid':'10','check_interval':60,
        'metric_items':{'icmppingsec':'11'}}]})
    client=Mock()
    engine.client=lambda:client
    now=int(time.time())
    client.call.return_value=[{'clock':now-90,'value':'1'},{'clock':now-30,'value':'0'}]
    result=engine.history('1',summary=True)
    assert result['successes']==1 and result['samples']==2 and result['coverage']<1
    assert 'series' not in result and client.call.call_count==1
    assert engine.history('1')['series'] and client.call.call_count==3

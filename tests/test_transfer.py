"""Admin-only migration and portable recovery, isolated from the live network."""
from copy import deepcopy
import json
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from app import api, core, engine_routes
from app.guard_routes import guard_for
from app.transfer import Transfer, daily_worker
from app.zabbix import EngineError


@pytest.fixture
def site(tmp_path, monkeypatch):
    for mod in (api, core):
        monkeypatch.setattr(mod, 'BASE_DIR', tmp_path)
        monkeypatch.setattr(mod, 'zabbix_enabled', lambda: True)
    monkeypatch.setattr(core, 'DB_PATH', tmp_path / 'test.db')
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [])
    monkeypatch.setattr(api, 'log_audit', lambda *args: None)
    actor = {'username':'admin', 'role':'admin'}
    monkeypatch.setattr(api, 'session_user', lambda _: actor)
    core.init_db()
    engine = engine_routes.engine(tmp_path)
    host = dict(id='1', ip='192.0.2.8', name='שער', managed=True, groups=['כניסה'], critical=True,
                icon='dome', notes='Gate', pinned=True, registered_mac='00:11:22:33:44:55',
                manual_identity={'manufacturer':'Axis','model':'M1'}, password='PRIVATE')
    snap = {'devices':[host], 'stale':False}
    engine.public_config = lambda: {'url':'http://local.invalid','configured':True}
    engine.snapshot = lambda **kw: deepcopy(snap)
    engine.add_host = Mock(return_value={'id':'101'})
    engine.update_host = Mock(return_value={'ok': True})
    client = TestClient(api.app)
    def post(action, **body):
        return client.post('/api/engine/transfer/'+action, json=body)
    return post, engine, snap, actor, client


def test_portable_restore_checks_scope_identity_and_permissions(site):
    post, engine, snap, actor, _ = site
    guard_for(core).profile('1', {'kind':'iot', 'limits':{'battery':20}}, snap)
    snap['devices'].append(dict(snap['devices'][0], id='2', ip='192.0.2.9', registered_mac='', managed=False))
    data = post('export', scope='all', appearance={'theme':'dark','icon.כניסה':'dome'}).json()
    assert 'PRIVATE' not in json.dumps(data) and data['excluded'] == 1
    row, = data['devices']
    assert row['model']=='M1' and row['profile']['limits']=={'battery':20}
    assert post('preview', package=data).json()['counts']=={'skip':1}
    row['name'] = 'Gate 2'
    plan = post('preview', package=data, update=True).json()
    assert plan['counts'] == {'update':1}
    assert not engine.update_host.called
    payload = dict(package=data, token=plan['token'], update=True)
    snap['devices'][0]['location'] = 'Changed'
    assert post('restore', **payload).json()['error']=='backup_changed'
    del snap['devices'][0]['location']
    done = post('restore', **payload).json()
    assert done['saved']==1 and done['appearance']['theme']=='dark'
    engine.update_host.assert_called_once_with('1', {'name':'Gate 2'})
    before = post('read', id=done['backup']).json()
    assert before['devices'][0]['name']=='שער'
    row['mac'] = '00:11:22:33:44:66'
    assert post('preview', package=data, update=True).json()['counts']=={'conflict':1}
    for role in ('user','viewer','control'):
        actor['role'] = role
        for action in ('status','save','read','export','schedule','preview','restore'):
            assert post(action, **payload).status_code==403


def test_create_missing_restore_parent_by_ip_and_report_failure(site):
    post, engine, snap, _, _ = site
    data = post('export', scope='devices').json()
    assert 'settings' not in data
    row = data['devices'][0]
    data['devices'].append(dict(row,ip='192.0.2.10',name='Other',mac='',parent_ip=row['ip']))
    plan = post('preview', package=data).json()
    assert plan['counts']=={'add':1,'skip':1}
    engine.update_host.side_effect = EngineError('invalid_parent')
    result = post('restore', package=data, token=plan['token']).json()
    assert result['failed']==[{'ip':'192.0.2.10','reason':'invalid_parent'}]
    engine.update_host.assert_called_once_with('101',{'parent':'1'})
    assert engine.add_host.call_args.args[0]['pinned']
    row['parent_ip']='192.0.2.10'
    assert post('preview',package=data).status_code==400
    assert post('read',id='../zabbix-connection.json').status_code==400
    snap['stale']=True
    assert post('save').status_code==502


def test_settings_and_rotating_backups(site):
    post, engine, snap, _, _ = site
    v7 = {'version':'7.5.4','settings':{'theme':'dark','language':'he','default_view':'table',
          'backup_enabled':'1','backup_retention':'2','password':'PRIVATE'},'networks':['untrusted']}
    plan = post('preview', package=v7).json()
    assert plan['legacy'] and 'PRIVATE' not in json.dumps(plan)
    assert post('restore', package=v7, token=plan['token']).json()['appearance']['layout']=='list'
    assert post('status').json()['daily']=={'enabled':True,'retention':2}
    data = post('export',scope='settings').json()
    assert 'devices' not in data
    data['settings']['rules']['minutes'] = -3
    assert post('preview',package=data).status_code==400
    item=Transfer(core)
    for _ in range(4):
        item.save(item.export('all'),'manual')
    assert len(item.paths('manual'))==3
    for _ in range(2):
        stop=Mock()
        stop.is_set.side_effect=[False,True]
        daily_worker(core,stop)
    assert len(item.paths('daily'))==1
    assert not engine.update_host.called and not engine.add_host.called


def test_v7_and_kuma_import_preview(site):
    _, engine, _, _, client = site
    text = '\ufeffip,display_name,hostname,vendor,category,approved,critical,pinned,maintenance,quarantined,notes\n' \
           '192.0.2.9,"Lobby, West",host,Vendor,מצלמות,1,1,1,1,0,בדיקה\n' \
           '192.0.2.10,Hidden,,,,0,,,,,\n192.0.2.11,Deleted,,,,1,,,,1,\n'
    result = client.post('/api/engine/import-preview',json={'csv':text}).json()
    row,=result['rows']
    assert row['name']=='Lobby, West' and row['group']=='מצלמות' and row['critical']
    assert row['labels']=={'pinned':True,'paused':True,'notes':'בדיקה'}
    assert [r['reason'] for r in result['rejected']]==['inactive_device']*2
    data = {'monitorList':[{'type':'ping','hostname':'192.0.2.9','name':'Lobby','tags':[{'name':'Lab'}]},
                           {'type':'port','hostname':'192.0.2.8'}, {'type':'http','password':'PRIVATE'}]}
    preview = client.post('/api/engine/import-preview',json={'kuma':json.dumps(data)}).json()
    assert [r['group'] for r in preview['rows']]==['Lab']
    assert 'PRIVATE' not in json.dumps(preview) and not engine.add_host.called


def test_csv_skips_moved_or_reassigned_devices(site, monkeypatch):
    _, engine, _, _, client = site
    monkeypatch.setattr(core, 'read_proc_arp', lambda: [{'ip':'192.0.2.12','mac':'00:11:22:33:44:99'}])
    csv = ('ip,mac,name\n192.0.2.10,00-11-22-33-44-55,Existing\n'
           '192.0.2.11,00:11:22:33:44:99,Moved\n192.0.2.12,00:11:22:33:44:77,Reassigned\n'
           '192.0.2.13,00:11:22:33:44:88,New\n192.0.2.14,00:11:22:33:44:88,Duplicate\n')
    result = client.post('/api/engine/import-preview', json={'csv':csv}).json()
    assert [row['name'] for row in result['rows']] == ['New']
    assert not result['rows'][0]['mac']
    assert [row['line'] for row in result['rejected']] == [2, 3, 4, 6]
    assert not engine.add_host.called


def test_category_check_queues_only_matching_active_items(site):
    _, engine, snap, actor, client = site
    first = snap['devices'][0]
    first['itemid'] = '123'
    snap['devices'].extend([dict(first, id='2', paused=True), dict(first, id='3', maintenance=True),
                            dict(first, id='4', groups=['Other']), dict(first, id='5', itemid=None)])
    engine.client = Mock()
    path = '/api/engine/categories/check'
    assert client.post(path, json={'group':'כניסה'}).json() == {'queued':1, 'skipped':3}
    assert client.post(path, json={'group':'Missing'}).status_code == 400
    actor['role'] = 'viewer'
    assert client.post(path, json={'group':'כניסה'}).status_code == 403
    engine.client().call.assert_called_once_with('task.create', [{'type':6, 'request':{'itemid':'123'}}])

def test_restore_older_file_preserves_device_labels(site):
    post, engine, snap, _, _ = site
    snap['devices'][0]['labels'] = 'Entrance'
    data = post('export', scope='devices').json()
    row, = data['devices']
    assert row.pop('labels') == 'Entrance'
    row['name'] = 'Gate'
    preview = post('preview', package=data, update=True).json()
    assert post('restore', package=data, update=True, token=preview['token']).json()['saved'] == 1
    engine.update_host.assert_called_once_with('1', {'name':'Gate'})

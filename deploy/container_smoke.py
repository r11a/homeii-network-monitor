"""Run inside the built image with --network none; never touches a real LAN."""
import http.cookiejar
import json
import os
import time
import urllib.error
import urllib.request

base = 'http://127.0.0.1:8384'
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def request(path, payload=None, headers=None):
    req = urllib.request.Request(base + path, None if payload is None else json.dumps(payload).encode(),
                                 {'Content-Type': 'application/json', **(headers or {})})
    with opener.open(req, timeout=20) as response:
        return json.load(response)


deadline = time.monotonic() + 180
while True:
    try:
        request('/api/health/live')
        break
    except (OSError, urllib.error.URLError):
        if time.monotonic() > deadline: raise
        time.sleep(3)
credentials = {'username': 'smoke-admin', 'password': 'Offline-test-only-1234'}
session = request('/api/auth/session')
request('/api/auth/setup' if session['setup_required'] else '/api/auth/login', credentials)
assert request('/api/engine/config')['configured']
health = request('/api/health/ready')
assert health['status'] == 'ready' and health['version'] == request('/api/engine/config')['version_label']
assert '-' not in health['version'], 'Expected a stable release'
try:
    urllib.request.urlopen(urllib.request.Request(base + '/api/engine/ha-token', data=b'{}',
        headers={'Content-Type': 'application/json', 'X-Ingress-Path': '/forged', 'X-Remote-User-Name': 'admin'}))
    raise AssertionError('Forged ingress identity accepted')
except urllib.error.HTTPError as exc:
    assert exc.code == 401
snapshot = request('/api/engine/devices')
assert not snapshot['stale'], snapshot
devices = snapshot['devices']
host = next((d for d in devices if d['ip'] == '127.0.0.1'), None)
if host is None:
    assert not os.environ.get('REQUIRE_PERSISTED'), 'Expected saved host in restored data'
    host = request('/api/engine/hosts', {'name': 'Offline loopback', 'ip': '127.0.0.1', 'critical': True})
else:
    assert host['location'] == 'CI' and host['critical'] and host['name'] == 'Local loopback'
    assert request('/api/engine/rules')['minutes'] == 12
    assert request('/api/engine/hosts/' + host['id'] + '/history')['samples'] > 0
    print('Persisted device found:', host['id'])
try:
    request('/api/engine/hosts', {'name': 'Duplicate', 'ip': '127.0.0.1'})
    raise AssertionError('Duplicate accepted')
except urllib.error.HTTPError as exc:
    assert exc.code == 400 and json.load(exc)['error'] == 'duplicate_address'
deadline = time.monotonic() + 180
while True:
    snapshot = request('/api/engine/devices')
    measured = next(d for d in snapshot['devices'] if d['id'] == host['id'])
    if measured['status'] == 'online': break
    assert time.monotonic() < deadline, snapshot
    time.sleep(10)
history = request('/api/engine/hosts/' + host['id'] + '/history')
assert history['samples'] > 0 and len(history['series']) == 96, history
summary = request('/api/engine/hosts/' + host['id'] + '/history?summary=true')
assert summary['samples'] and 'series' not in summary and summary['successes'] <= summary['samples']
assert all(not d.get('local_host') for d in request('/api/engine/discovery')['devices'])
assert request('/api/engine/hosts/' + host['id'] + '/check', {})['queued']
assert request('/api/engine/hosts/' + host['id'] + '/update', {'name': 'Local loopback', 'location': 'CI', 'critical': True})['ok']
assert request('/api/engine/rules', {'minutes':12, 'enabled':False, 'severity':1, 'recovery':True})['minutes'] == 12
assert request('/api/engine/topology')['nodes'][0]['id'] == host['id']
assert 'metrics' in request('/api/engine/hosts/'+host['id']+'/metrics')
review = request('/api/engine/identity-review')
key = request('/api/engine/guard/keys', {'kind':'analytics','label':'CI analytics'})
report = request('/api/ha/dashboard', headers={'Authorization':'Bearer '+key['token']})
assert 'notifications' not in report and any(d['id']==host['id'] for d in report['devices'])
request('/api/engine/guard/keys/'+key['id']+'/revoke', {})
assert any(row['id']==host['id'] and 'name' not in row['changes'] for row in review['rows'])
if not os.environ.get('REQUIRE_PERSISTED'):
    request('/api/engine/guard/profile/'+host['id'], {'kind':'camera','firmware':'fixture'})
    key = request('/api/engine/guard/keys', {'kind':'vms','label':'Offline fixture'})
    sample = {'id':host['id'], 'stamp':int(time.time()), 'values':{'recording_age':1200}}
    assert request('/api/guard/receive', {'rows':[sample]}, {'Authorization':'Bearer '+key['token']})['accepted'] == 1
    request('/api/engine/guard/keys/'+key['id']+'/revoke', {})
guard = request('/api/engine/guard')
assert any(d['id']==host['id'] and d['kind']=='camera' and d['firmware']=='fixture' for d in guard['devices'])
assert any(e['host']==host['id'] and e['code']=='recording_age' for e in guard['findings'])
overview = request('/api/engine/devices?limit=1')
assert any(e['service']=='recording_age' and host['id'] in e['hostids'] for e in overview['service_events'])
if not os.environ.get('REQUIRE_PERSISTED'):
    example = request('/api/engine/hosts', {'ip':'127.0.0.2', 'name':'Isolated CI fixture'})
    url = '/api/engine/hosts/' + example['id']
    request(url+'/update', {'name':'מצלמת אינטרקום', 'category':'מצלמות אבטחה', 'icon':'intercom',
                             'manufacturer':'Axis', 'model':'CI fixture'})
    identity = request('/api/engine/devices?focus='+example['id'])['focused']
    assert identity['name']=='מצלמת אינטרקום' and identity['groups']==['מצלמות אבטחה']
    assert identity['manufacturer']=='Axis' and identity['model']=='CI fixture' and identity['icon']=='intercom'
    request(url+'/update', {'location':'כניסה'})
    identity = request('/api/engine/devices?focus='+example['id'])['focused']
    assert identity['location']=='כניסה' and identity['model']=='CI fixture' and identity['icon']=='intercom'
    request(url+'/update', {'ip':'127.0.0.3', 'parent':host['id'], 'category':'Lab', 'icon':'dome'})
    assert request('/api/engine/devices?focus='+example['id'])['focused']['name']=='מצלמת אינטרקום'
    changed = next(n for n in request('/api/engine/topology')['nodes'] if n['id']==example['id'])
    assert changed['parent']==host['id'] and changed['ip']=='127.0.0.3' and changed['groups']==['Lab'], changed
    edited = request('/api/engine/devices?focus='+example['id'])['focused']
    assert edited['icon']=='dome' and edited['groups']==['Lab']
    assert not edited['manual_identity']
    assert request(url+'/metrics', {'community':'isolated-test', 'oids':{'in':'1.3.6.1.2.1.2.2.1.10.1'}})['ok']
    assert request(url+'/metrics')['metrics'][0]['field']=='in'
    transfer = '/api/engine/transfer/'
    request(url+'/update', {'pinned':True,'notes':'CI restore'})
    bundle = request(transfer+'export', {'scope':'all'})
    assert request(url+'/delete', {'confirm':'127.0.0.3'})['ok']
    plan = request(transfer+'preview', {'package':bundle})
    assert plan['counts']['add'] == 1
    done = request(transfer+'restore', {'package':bundle,'token':plan['token']})
    assert done['saved'] == 1 and not done['failed'], done
    restored = next(d for d in request('/api/engine/devices')['devices'] if d['ip']=='127.0.0.3')
    assert request('/api/engine/categories/check', {'group':'Lab'})['queued'] >= 1
    assert restored['parent']==host['id'] and restored['notes']=='CI restore' and restored['pinned']
    bin_path = '/api/engine/recycle-bin'
    for action in ('trash','restore'):
        assert request(bin_path+'/'+restored['id'], {'action':action,'confirm':'127.0.0.3'})['ok']
        assert bool(request(bin_path)['rows']) == (action=='trash')
    assert request('/api/engine/devices?focus='+restored['id'])['focused']['notes']=='CI restore'
    assert request('/api/engine/hosts/'+restored['id']+'/delete', {'confirm':'127.0.0.3'})['ok']

    # Keep the portable restore fixture independent of SNMP host creation and deletion.
    # Verify the full Zabbix walk lifecycle before the restart and cold backup checks.
    lan = request('/api/engine/hosts', {'name':'Offline switch fixture','ip':'192.168.254.253'})
    path = '/api/engine/hosts/'+lan['id']
    network = {'network':True,'expected_ip':lan['ip'],'version':2,'community':'isolated-test'}
    assert request(path+'/metrics', network)['ok'] and request(path+'/metrics', network)['ok']
    status = request(path+'/metrics')
    assert status['network']['state'] in ('pending','unavailable') and 'isolated-test' not in json.dumps(status)
    overview = request('/api/engine/network-overview')
    assert isinstance(overview['equipment'], list) and isinstance(overview['clients'], list)
    assert 'isolated-test' not in json.dumps(overview)
    history = request('/api/engine/network-replay?hours=1&host='+lan['id'])
    assert isinstance(history['samples'],list) and 'isolated-test' not in json.dumps(history)
    assert request(path+'/metrics', {'network':False,'expected_ip':lan['ip']})['ok']
    assert request(path+'/metrics')['network']['state'] == 'disabled'
    assert request(path+'/delete', {'confirm':lan['ip']})['ok']
else:
    assert any(f['kind']=='before' for f in request('/api/engine/transfer/status', {})['files'])
assert request('/api/engine/hosts/' + host['id'] + '/history?days=7')['to'] - request('/api/engine/hosts/' + host['id'] + '/history?days=7')['from'] == 7*86400
rule = request('/api/engine/discovery', {'network': '192.168.254.254/32'})
assert request('/api/engine/discovery', {'network': '192.168.254.254/32'})['id'] == rule['id']
assert 'devices' in request('/api/engine/discovery')
token = request('/api/engine/ha-token', {})['token']
with urllib.request.urlopen(urllib.request.Request(base + '/api/ha/dashboard',
        headers={'Authorization': 'Bearer ' + token})) as response:
    dashboard = json.load(response)
assert any(d['device_id'] == 'zabbix-' + host['id'] for d in dashboard['devices'])
assert 'identity_targets' not in dashboard
from app.vendor_lookup import lookup_vendor
assert lookup_vendor('c8:5c:e2:71:00:00') == 'SYNERGY SYSTEMS AND SOLUTIONS'
assert lookup_vendor('8c:1f:64:af:a1:00') == 'DATA ELECTRONIC DEVICES, INC'
identity_token = request('/api/engine/ha-token?identities=true', {})['token']
headers = {'Authorization': 'Bearer ' + identity_token, 'Content-Type': 'application/json'}
with urllib.request.urlopen(urllib.request.Request(base + '/api/ha/dashboard', headers=headers)) as response:
    assert isinstance(json.load(response)['identity_targets'], dict)
with urllib.request.urlopen(urllib.request.Request(base + '/api/ha/identities', data=b'{}', headers=headers)) as response:
    assert json.load(response)['matched'] == 0
try:
    urllib.request.urlopen(base + '/api/ha/dashboard')
    raise AssertionError('Unauthenticated integration access accepted')
except urllib.error.HTTPError as exc:
    assert exc.code == 401
print('PASS: offline boot, authentication, real ICMP, history, deduplication, check-now, discovery')

"""Protocol and product contracts for the local monitoring engine."""
import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
import tempfile
import threading
import time
import unittest


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('app.zabbix'), 'Zabbix adapter is implemented')
        from app import zabbix
        self.z = zabbix
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.calls = []
        self.now = int(time.time())
        self.hosts = [{'hostid': '42', 'host': 'camera', 'name': 'Camera', 'status': '0', 'maintenance_status': '0',
                      'interfaces': [{'ip': '192.0.2.4', 'dns': '', 'useip': '1', 'main': '1'}], 'hostgroups': [], 'tags': []}]
        self.items = [{'hostid': '42', 'itemid': '11', 'key_': 'icmpping', 'lastvalue': '1', 'lastclock': str(self.now),
                       'state': '0', 'status': '0', 'value_type': '3', 'delay': '30s'}]
        self.failure = False
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                owner.calls.append((request, self.headers.get('Authorization')))
                method = request['method']
                results = {'apiinfo.version': '7.0.21', 'host.get': owner.hosts, 'item.get': owner.items,
                           'problem.get': [], 'history.get': [], 'hostgroup.get': [{'groupid': '2'}],
                           'template.get': [{'templateid': '3'}], 'host.create': {'hostids': ['43']},
                           'dhost.get': [], 'drule.get': [], 'drule.create': {'druleids': ['1']},
                           'event.acknowledge': {'eventids': ['9']}, 'task.create': {'taskids': ['1']}}
                reply = {'jsonrpc': '2.0', 'id': request['id']}
                if owner.failure: reply['error'] = {'code': -32602, 'data': 'SECRET must not leak'}
                else: reply['result'] = results.get(method, [])
                raw = json.dumps(reply).encode()
                self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers(); self.wfile.write(raw)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.config = {'url': f'http://127.0.0.1:{self.server.server_port}', 'token': 'SECRET', 'verify_tls': True}
        self.engine = zabbix.Engine(Path(self.tmp.name))
        self.engine.save_config(self.config)

    def test_recycle_reserves_ip_and_mac_and_keeps_host_and_prior_state(self):
        host = self.hosts[0]
        host.update(host=self.z.host_key('192.0.2.4'), status='1',
                    tags=[{'tag':'homeii.mac','value':'00:11:22:33:44:55'},{'tag':'custom','value':'kept'}])
        args = {'action':'trash','confirm':'192.0.2.4'}
        self.engine.recycle('42', args, {})
        update = self.calls[-1][0]['params']
        host['tags'] = update['tags']
        self.assertEqual(self.engine.snapshot(force=True)['devices'], [])
        self.assertTrue(self.engine.archived['42']['paused'])
        for ip in ('192.0.2.4','192.0.2.10'):
            with self.assertRaisesRegex(self.z.EngineError, 'device_in_bin'):
                self.engine.add_host({'ip':ip}, {'mac':'00:11:22:33:44:55'})
        args['action']='restore'
        with self.assertRaisesRegex(self.z.EngineError,'identity_changed'):
            self.engine.recycle('42', args, {'192.0.2.4':{'mac':'00:11:22:33:44:88'}})
        self.engine.recycle('42', args, {})
        restore = self.calls[-1][0]['params']
        self.assertEqual(restore['hostid'],'42')
        self.assertEqual(restore['status'],1)
        self.assertEqual(restore['tags'],update['tags'][:-1])
        self.assertNotIn('host.delete', [c[0]['method'] for c in self.calls])

    def test_inventory_metadata_is_searchable_without_changing_the_user_label(self):
        from app import core
        from app.device_identity import discovery_identity
        self.hosts[0]['inventory'] = {'model': 'Studio 500', 'vendor': 'Acme', 'name': 'Camera One'}
        self.hosts[0]['interfaces'][0]['dns'] = 'front.local'
        data = self.engine.inventory(search='Studio', focus='42', enrich=lambda s: discovery_identity(s, core))
        self.assertEqual(data['total'], 1)
        device = data['focused']
        self.assertEqual(device['name'], 'Camera')
        self.assertEqual(device['reported_name'], 'Camera One')
        self.assertEqual(device['hostname'], 'front.local')
        self.assertEqual(device['manufacturer'], 'Acme')
        self.assertEqual(device['field_sources']['model'], 'zabbix')
        self.assertNotIn('equipment', device)
        self.assertIn('model', next(c[0]['params']['selectInventory'] for c in self.calls if c[0]['method']=='host.get'))

    def test_video_enrollment_keeps_reported_metadata_and_custom_name(self):
        identity = {'mac':'02:00:00:00:00:09', 'video_protocol':'ONVIF', 'device_type':'camera',
                    'manufacturer':'AXIS','model':'P3265-LVE','suggested_group':'מצלמות'}
        result = self.engine.add_host({'ip':'192.0.2.9','name':'Custom'}, identity)
        self.assertEqual(result['groups'], ['מצלמות'])
        self.assertEqual(result['name'], 'Custom')
        request = next(c[0]['params'] for c in self.calls if c[0]['method'] == 'host.create')
        self.assertIn({'tag':'homeii.video.model', 'value':'P3265-LVE'}, request['tags'])

    def test_enrollment_records_observed_identity_separately_from_manual_label(self):
        identity = {'mac':'02:00:00:00:00:09', 'hostname':'front.local', 'suggested_name':'Front'}
        identity['suggested_group'] = 'Cameras'
        result = self.engine.add_host({'ip':'192.0.2.9'}, identity)
        self.assertEqual(result['name'], 'Front')
        self.assertEqual(result['groups'], ['Cameras'])
        request = next(c[0]['params'] for c in self.calls if c[0]['method'] == 'host.create')
        self.assertIn({'tag':'homeii.hostname', 'value':'front.local'}, request['tags'])
        self.assertIn({'tag':'homeii.mac', 'value':identity['mac']}, request['tags'])
        self.assertEqual(self.engine.add_host({'ip':'192.0.2.9','name':'Custom'}, identity)['name'], 'Custom')

    def test_snapshot_uses_stable_hostid_and_measured_state(self):
        first = self.engine.snapshot()
        self.assertEqual(first['devices'][0]['id'], '42')
        self.assertEqual(first['devices'][0]['status'], 'online')
        self.hosts[0]['interfaces'][0]['ip'] = '192.0.2.9'
        second = self.engine.snapshot(force=True)
        self.assertEqual(second['devices'][0]['id'], '42')
        self.assertEqual(second['devices'][0]['ip'], '192.0.2.9')
        self.assertNotIn('SECRET', json.dumps(second))
        self.assertEqual(self.calls[0][1], 'Bearer SECRET')

    def test_missing_old_and_unsupported_samples_are_unknown(self):
        for change in ({'lastclock': '0'}, {'lastclock': str(self.now - 1000)}, {'state': '1'}, {'status': '1'}):
            original = self.items[0].copy(); self.items[0].update(change)
            self.assertEqual(self.engine.snapshot(force=True)['devices'][0]['status'], 'unknown')
            self.items[0] = original

    def test_failure_preserves_snapshot_with_stale_flag_and_sanitized_error(self):
        self.engine.snapshot()
        self.failure = True
        result = self.engine.snapshot(force=True)
        self.assertTrue(result['stale'])
        self.assertEqual(len(result['devices']), 1)
        self.assertNotIn('SECRET', json.dumps(result))

    def test_snapshot_cache_avoids_per_viewer_engine_polling(self):
        self.engine.snapshot(); count = len(self.calls)
        self.engine.snapshot()
        self.assertEqual(len(self.calls), count)

    def test_group_totals_are_independent_of_search_and_page(self):
        self.hosts[0]['hostgroups'] = [{'name': 'Lab'}, {'name': 'Cameras'}]
        self.hosts.append({**self.hosts[0], 'hostid': '43', 'name': 'Other',
                           'hostgroups': [{'name': 'Cameras 2'}]})
        self.hosts.append({**self.hosts[0], 'hostid': '44', 'name': 'Ungrouped', 'hostgroups': []})
        result = self.engine.inventory(group='Cameras', limit=1, focus='43')
        self.assertEqual([d['id'] for d in result['devices']], ['42'])
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['counts']['total'], 3)
        self.assertEqual(result['focused']['id'], '43')
        totals = {g['name']: g['total'] for g in result['groups']}
        self.assertEqual(totals, {'': 1, 'Cameras': 1, 'Cameras 2': 1, 'Lab': 1})
        self.assertEqual(self.engine.inventory(group='')['devices'][0]['id'], '44')
        self.assertEqual(self.engine.inventory(search='Other')['groups'], result['groups'])

    def test_device_icon_and_local_category_preserve_external_membership_and_tags(self):
        host = self.hosts[0]
        host.update(hostgroups=[{'name':'IT'}, {'name':'Cameras'}], tags=[{'tag':'site','value':'A'}])
        self.engine.update_host('42', {'icon':'dome', 'category':'כניסה'})
        params = next(c[0]['params'] for c in self.calls if c[0]['method']=='host.update')
        self.assertNotIn('groups', params)
        self.assertIn({'tag':'site','value':'A'}, params['tags'])
        host['tags'] = params['tags']
        d = self.engine.snapshot(force=True)['devices'][0]
        self.assertEqual((d['icon'], d['groups']), ('dome', ['כניסה']))
        self.engine.update_host('42', {'icon':'', 'category':''})
        host['tags'] = [c[0]['params']['tags'] for c in self.calls if c[0]['method']=='host.update'][-1]
        d = self.engine.snapshot(force=True)['devices'][0]
        self.assertEqual((d['icon'], d['groups']), ('', ['IT','Cameras']))
        with self.assertRaises(self.z.EngineError):
            self.engine.update_host('42', {'icon':'../invalid'})

    def test_short_windows_keep_gaps_and_separate_caches(self):
        self.items.append({**self.items[0], 'key_': 'icmppingsec', 'itemid': '12'})
        self.engine.snapshot()
        with patch.object(self.engine, 'client') as client:
            client.return_value.call.side_effect = lambda _, p: [
                {'clock': p['time_till']-1, 'value': '1' if p['history'] == 3 else '0.012'}]
            for minutes in (15, 60, 0):
                report = self.engine.history('42', minutes=minutes)
                self.assertEqual(report['to'] - report['from'], minutes*60 or 86400)
                self.assertEqual(report['metrics']['icmppingsec'][-1]['value'], 12)
                self.assertIsNone(report['metrics']['icmppingsec'][0]['value'])
                self.assertEqual(report['series'][-1]['status'], 'online')
            self.engine.history('42', minutes=15)
            self.assertEqual(client.return_value.call.call_count, 6)

    def test_tile_history_batches_only_requested_known_devices(self):
        self.items.append({**self.items[0], 'key_': 'icmppingsec', 'itemid': '12'})
        self.engine.snapshot()
        with patch.object(self.engine, 'client') as client:
            client.return_value.call.return_value = [
                {'clock': self.now, 'itemid': '12', 'value': '0.008'},
                {'clock': self.now-30, 'itemid': '12', 'value': '0'}]
            trends = self.engine.recent_latency({'42','9000'})
            self.assertEqual(trends['series'], {'42': [[self.now-30, 0.0], [self.now, 8.0]]})
            client.return_value.call.assert_called_once()
            self.assertEqual(client.return_value.call.call_args.args[1]['itemids'], ['12'])

    def test_private_configuration_never_exposes_token(self):
        self.assertNotIn('SECRET', json.dumps(self.engine.public_config()))
        self.assertTrue(self.engine.public_config()['configured'])
        self.assertTrue((Path(self.tmp.name) / 'zabbix-connection.json').exists())

    def test_history_has_real_gaps_and_sample_availability(self):
        result = self.z.history_buckets([{'clock': str(self.now - 30), 'value': '1'},
                                        {'clock': str(self.now - 60), 'value': '0'}], self.now)
        self.assertEqual(len(result['series']), 96)
        self.assertEqual(result['availability'], 50.0)
        self.assertEqual(result['samples'], 2)
        self.assertEqual(result['series'][0]['status'], 'unknown')
        self.assertLess(result['coverage'], 1)

    def test_host_creation_rejects_duplicate_address(self):
        with self.assertRaisesRegex(self.z.EngineError, 'duplicate_address'):
            self.engine.add_host({'ip': '192.0.2.4', 'name': 'Duplicate'})
        self.assertFalse(any(call[0]['method'] == 'host.create' for call in self.calls))

    def test_new_host_uses_template_and_does_not_auto_approve_discoveries(self):
        self.engine.add_host({'ip': '192.0.2.5', 'name': 'New camera', 'group': 'Cameras'})
        first = next(c[0]['params']['host'] for c in self.calls if c[0]['method'] == 'host.create')
        self.calls.clear()
        self.engine.add_host({'ip': '192.0.2.5', 'name': 'Other name'})
        second = next(c[0]['params']['host'] for c in self.calls if c[0]['method'] == 'host.create')
        self.assertEqual(first, second, 'Zabbix must enforce one internal host name per address across workers')
        request = next(call[0] for call in self.calls if call[0]['method'] == 'host.create')
        self.assertEqual(request['params']['templates'], [{'templateid': '3'}])
        self.assertEqual(request['params']['interfaces'][0]['ip'], '192.0.2.5')
        self.assertFalse(any(call[0]['method'] == 'action.create' for call in self.calls))

    def test_discovery_rejects_unbounded_and_public_networks(self):
        for network in ('0.0.0.0/0', '8.8.8.0/24', '192.168.0.0/16', 'bad'):
            with self.assertRaises(self.z.EngineError): self.engine.discover(network)
        self.assertFalse(any(call[0]['method'] == 'drule.create' for call in self.calls))

    def test_single_address_discovery_uses_engine_supported_range(self):
        self.engine.discover('192.168.1.4/32')
        params = next(c[0]['params'] for c in self.calls if c[0]['method'] == 'drule.create')
        self.assertEqual(params['iprange'], '192.168.1.4')
        self.assertNotIn('uniq', params['dchecks'][0])

    def test_move_preserves_visible_name_and_both_monitoring_interfaces(self):
        host = self.hosts[0]
        old, new = '10.0.0.2', '10.0.0.3'
        host.update(host=self.z.host_key(old), name='מתג ראשי', interfaces=[
            {'interfaceid': k, 'type': k, 'main': '1', 'useip': '1', 'ip': old} for k in ('1', '2')
        ])
        for changes, label in [({}, 'מתג ראשי'), ({'name': 'Lab'}, 'Lab')]:
            self.engine.update_host('42', {'ip': new, **changes}, verified_mac='00:11:22:33:44:55')
            update = [c[0]['params'] for c in self.calls if c[0]['method']=='host.update'][-1]
            self.assertEqual(update['name'], label)
            self.assertEqual(update['host'], self.z.host_key(new))
            self.assertEqual(update['interfaces'], [{'interfaceid': i, 'ip': new} for i in ('1','2')])

    def test_edit_identified_host_preserves_writable_tags_only(self):
        host = self.hosts[0]
        host.update(host=self.z.host_key('192.0.2.4'), hostgroups=[{'name':'HOMEii'}], tags=[
            {'tag':'homeii.mac','value':'00:11:22:33:44:55','automatic':'0','hosttagid':'33'},
            {'tag':'site','value':'A','automatic':0},
            {'tag':'site','value':'B','automatic':'0'},
            {'tag':'discovery','value':'LLD','automatic':'1'},
        ])
        self.engine.update_host('42', {'name':'מצלמת אינטרקום','category':'מצלמות אבטחה','icon':'intercom'})
        params = self.calls[-1][0]['params']
        self.assertEqual(params['name'], 'מצלמת אינטרקום')
        self.assertEqual(params['groups'], [{'groupid':'2'}])
        self.assertCountEqual(params['tags'], [
            {'tag':'homeii.mac','value':'00:11:22:33:44:55'},
            {'tag':'site','value':'A'}, {'tag':'site','value':'B'},
            {'tag':'homeii.icon','value':'intercom'}])

    def test_manual_metadata_can_be_removed_and_does_not_replace_inventory(self):
        from app.device_identity import display_identity, resolve
        from app import core
        host = self.hosts[0]
        host.update(inventory={'vendor':'Reported', 'model':'Original'})
        for payload, expected in [({'manufacturer':'AXIS','model':'New'}, 'New'), ({'model':''}, 'Original')]:
            self.engine.update_host('42', payload)
            host['tags'] = self.calls[-1][0]['params']['tags']
            row = self.engine.snapshot(force=True)['devices'][0]
            detected = resolve(row, core, {}, {})
            self.assertEqual(detected['model'], 'Original')
            display = display_identity(detected)
            self.assertEqual(display['model'], expected)
            self.assertEqual(display['manufacturer'], 'AXIS')
            self.assertEqual(display['field_sources']['manufacturer'], 'manual')
        with self.assertRaisesRegex(self.z.EngineError, 'invalid_request'):
            self.engine.update_host('42', {'model': ['bad']})

    def test_save_errors_do_not_expose_engine_details(self):
        for detail, code in [('Host with the same visible name already exists.', 'duplicate_device_name'),
                             ('Invalid parameter "/1/tags/1": unexpected parameter "automatic".', 'device_tags_rejected'),
                             ('No permissions to referred object.', 'engine_access_denied'),
                             ('unrecognized', 'engine_request_rejected')]:
            self.assertEqual(self.z.rejection_code('host.update', {'error':{'data':detail + ' SECRET'}}), code)

    def test_update_preserves_external_tags_and_sets_pause(self):
        self.hosts[0]['tags'] = [{'tag': 'owner', 'value': 'IT'}, {'tag': 'homeii.location', 'value': 'old'}]
        self.engine.update_host('42', {'name': 'Camera gate', 'location': 'Gate', 'critical': True, 'paused': True})
        params = next(c[0]['params'] for c in self.calls if c[0]['method'] == 'host.update')
        self.assertEqual(params['status'], '1')
        self.assertEqual(params['name'], 'Camera gate')
        self.assertIn({'tag': 'owner', 'value': 'IT'}, params['tags'])
        self.assertIn({'tag': 'homeii.location', 'value': 'Gate'}, params['tags'])
        self.assertNotIn('interfaces', params)

    def test_period_report_queries_requested_window_and_separate_cache(self):
        self.engine.history('42', 7)
        params = next(c[0]['params'] for c in self.calls if c[0]['method'] == 'history.get')
        self.assertAlmostEqual(params['time_till'] - params['time_from'], 7*86400, delta=2)
        count = len(self.calls)
        self.engine.history('42', 7)
        self.assertEqual(len(self.calls), count)
        result = self.engine.history('42', 1)
        self.assertEqual(result['to'] - result['from'], 86400)

    def test_period_coverage_uses_full_window(self):
        result = self.z.history_buckets([{'clock': self.now-30, 'value': '1'}], self.now, 30, 7)
        self.assertEqual(result['to']-result['from'], 7*86400)
        self.assertEqual(len(result['series']), 96)
        self.assertLess(result['coverage'], 0.01)

    def test_url_rejects_credentials_query_and_non_http(self):
        for value in ('file:///etc/passwd', 'https://user:pass@host', 'https://host?token=x'):
            with self.assertRaises(self.z.EngineError): self.z.normalize_url(value)


if __name__ == '__main__': unittest.main()

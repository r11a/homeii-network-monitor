"""Opt-in edge port control. No management credentials or commands from the browser."""
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import os
import re
import secrets
import ssl
import threading
import time
from urllib.parse import urlencode, quote

from . import alta_poe
from .device_identity import mac_address, neighbors
from .local_host import local_host
from .network_identity import identify
from .network_monitor import local_address
from .zabbix import EngineError

_lock = threading.Lock()
_pending = {}


def policy(engine):
    path = engine.directory / 'switch-control.json'
    try:
        if path.is_symlink() or (os.name == 'posix' and path.stat().st_mode & 0o077):
            return {}
        rules = json.loads(path.read_text(encoding='utf-8'))
        return rules if isinstance(rules, dict) else {}
    except (ValueError, OSError):
        return {}


def _impact(report, port, devices, network, now):
    links = {m:v for m,v in report.get('direct',{}).items() if v['port']==port}
    seen = set(report.get('forwarding',{}).get(port,[])) | set(links)
    for d in devices:
        if d.get('mac') in links and d.get('device_type')=='wifi':
            seen.update(s['mac'] for s in network.report(d,now).get('stations',[]))
    if mac_address((local_host() or {}).get('mac')) in seen:
        return None
    impact = []
    for mac in sorted(seen):
        link = links.get(mac,{})
        peer = identify(link.get('description') or '')[2]
        if peer == 'switch' or re.search(r'\b(switch|router|gateway)\b',str(link),re.I):
            return None
        matches = [d for d in devices if mac in (mac_address(d.get('mac')),mac_address(d.get('registered_mac')))]
        if not mac_address(mac) or len(matches)>1:
            return None
        d = matches[0] if matches else {}
        if (d.get('device_type') in ('switch','router','gateway','firewall') or
                any(d.get(k) for k in ('local_host','critical','identity_changed','video_conflict'))):
            return None
        impact.append(dict(mac=mac, name=d.get('name') or link.get('name') or '',
                           ip=d.get('ip') or '', direct=bool(link)))
    return impact


def targets(engine, source, devices, host, rules, now):
    ip = host['ip']
    mac = mac_address(host.get('registered_mac'))
    rule = rules.get(mac)
    report = engine.network.report(host,now)
    model = report.get('poe_model')
    # Explicit site policies (even empty or invalid ones) always take precedence.
    diagnostic = not rules and not os.path.lexists(engine.directory/'switch-control.json')
    if diagnostic:
        if not alta_poe.eligible(host,model) or not 0<=now-(report.get('poe_stamp') or 0)<=90:
            return {}
        rule = dict(ip=ip,model=model)
    if (not mac or not isinstance(rule,dict) or rule.get('ip')!=ip or not local_address(ip)
            or host.get('status')!='online' or not host.get('managed') or host.get('mac')!=mac
            or any(host.get(k) for k in ('identity_changed','video_conflict','local_host'))
            or sum(d['ip']==ip or mac_address(d.get('registered_mac'))==mac for d in devices)!=1):
        return {}
    if not 0 <= now-(report.get('port_stamp') or 0) <= 90:
        return {}
    ports = report.get('ports',[])
    names = [p['port'] for p in ports]
    protected, allowed = rule.get('protected'), rule.get('ports')
    if not diagnostic and (not isinstance(protected,list) or not protected or not isinstance(allowed,dict)
            or not all(isinstance(n,str) and names.count(n)==1 and n not in allowed for n in protected)):
        return {}
    folder = None
    pin = ''
    if alta_poe.eligible(host,model):
        folder = alta_poe._folder(engine,source,host,model)
        try:
            status = alta_poe._status(folder)
            if status['state']!='enabled':
                return {}
            pin = status['fingerprint']
        except (OSError,ValueError,IndexError):
            return {}
    else:
        vendor, model, kind = identify(report.get('description') or '')
        if (vendor!='Aruba' or kind!='switch' or not (model or '').startswith('CX ')
                or not all(isinstance(rule.get(k),str) and rule[k] for k in ('user','password'))):
            return {}
    if model!=rule.get('model'):
        return {}
    result = {}
    for p in ports:
        name = p['port']
        modes = [] if diagnostic else allowed.get(name)
        if (not isinstance(modes,list) or names.count(name)!=1 or p.get('required')
                or re.search(r'uplink|trunk|management|mgmt|router|gateway|hnm|core|\bswitch\b',name+' '+(p.get('alias') or ''),re.I)):
            continue
        actions = []
        slot = p.get('poe_slot')
        if folder:
            if (type(slot)==int and 1<=slot<=alta_poe.MODELS[model][0]
                    and sum(q.get('poe_slot')==slot for q in ports)==1):
                if diagnostic:
                    if (name==f'Port {slot}' and p.get('slot')==slot and p.get('up')==0
                            and p.get('in_bps')==p.get('out_bps')==p.get('watts')==0
                            and p.get('ssh_poe_enabled') is True and not p.get('alias')
                            and p.get('poe_state') not in (3,4,5,6)):
                        actions = ['poe_test']
                elif f'poe:{slot}' in modes:
                    actions = ['poe_cycle','poe_off','poe_on']
        elif re.fullmatch(r'[1-9]\d?/[1-9]\d?/[1-9]\d?',name):
            if 'port' in modes and p.get('admin_state') in (1,2):
                actions.extend(['port_off','port_on'])
            if 'poe' in modes and isinstance(p.get('poe_enabled'),bool):
                actions.extend(['poe_off','poe_on'])
        if actions:
            impact = _impact(report,name,devices,engine.network,now)
            if impact is not None and not (diagnostic and impact):
                result[name] = dict(actions=actions,impact=impact,folder=folder,slot=slot,pin=pin,rule=rule)
    return result


def registered(devices, snapshot):
    original = {d['id']:d for d in snapshot['devices']}
    return [dict(d, registered_mac=original[d['id']].get('registered_mac') or
                 (original[d['id']].get('equipment') or {}).get('macaddress_a')) for d in devices]


def annotate(engine, source, devices, items, now, snapshot):
    rules = policy(engine)
    devices = registered(devices, snapshot)
    hosts = {d['id']:d for d in devices}
    for item in items:
        if item['kind']!='switch':
            continue
        available = targets(engine,source,devices,hosts[item['id']],rules,now)
        if available:
            item['ports'] = [dict(p,control=available[p['port']]['actions']) if p['port'] in available else p
                             for p in item['ports']]
            if item.get('aruba'):
                item['aruba']['read_only'] = False


class Alta:
    def __init__(self, target, port, action):
        self.folder = target['folder']
        self.ip = target['rule']['ip']
        self.index = target['slot']-1
        self.test = action=='poe_test'

    def call(self, command):
        state, output = alta_poe._ssh(self.folder,self.folder/'known_hosts',self.ip,command,15)
        if state!='ok':
            raise EngineError('control_unavailable')
        return output

    def read(self):
        output = self.call(f'poe -p {self.index}')
        if self.test and alta_poe.watts(output)!=0:
            raise EngineError('control_protected')
        state = alta_poe.enabled(output)
        if state is None:
            raise EngineError('control_unavailable')
        return state

    def write(self, action):
        on, off = f'poe -e {self.index}', f'poe -d {self.index}'
        if action=='poe_test':
            # Time and restore on the switch. The intermediate read cannot delay restoration.
            output = self.call(
                f"trap '{on} >/dev/null' EXIT; trap 'exit 1' HUP INT TERM; "
                f"{off} >/dev/null || exit 1; read start rest </proc/uptime; "
                f"poe -p {self.index} & probe=$!; sleep 5; read end rest </proc/uptime; "
                f"{on} >/dev/null || exit 1; trap - EXIT; wait $probe; "
                'echo; echo "HNM_TIME $start $end"')
            timing = re.search(r'(?m)^HNM_TIME (\d+\.\d+) (\d+\.\d+)$',output)
            if timing and alta_poe.enabled(output) is False:
                return round(float(timing[2])-float(timing[1]),2)
        elif action=='poe_cycle':
            # Restore on the switch even if SSH hangs up while power is off.
            self.call(f"trap '{on}' EXIT; trap 'exit 1' HUP INT TERM; {off} && sleep 5 && {on} && trap - EXIT")
        else:
            self.call(on if action=='poe_on' else off)

    def close(self):
        pass


class CX:
    def __init__(self, target, port, action):
        self.rule = target['rule']
        self.path = '/system/interfaces/'+quote(port,safe='')
        self.poe = action.startswith('poe_')
        if self.poe:
            self.path += '/poe_interface'
        self.conn = http.client.HTTPSConnection(self.rule['ip'],timeout=5,context=ssl.create_default_context())
        self.headers = {'x-use-csrf-token':'true'}

    def request(self, method, path, body=None):
        self.conn.request(method,'/rest/v10.15'+path,body,headers=self.headers)
        response = self.conn.getresponse()
        raw = response.read(65537)
        if not 200<=response.status<300 or len(raw)>65536:
            raise EngineError('control_unavailable')
        if path=='/login':
            cookies = SimpleCookie(response.getheader('Set-Cookie') or '')
            token = response.getheader('X-CSRF-Token')
            if not cookies or not token:
                raise EngineError('control_unavailable')
            self.headers = {'Cookie':'; '.join(c.key+'='+c.coded_value for c in cookies.values()),
                            'X-CSRF-Token':token,'Content-Type':'application/json'}
        if method=='GET':
            return json.loads(raw)

    def read(self):
        if 'Cookie' not in self.headers:
            self.headers['Content-Type'] = 'application/x-www-form-urlencoded'
            self.request('POST','/login',urlencode(dict(username=self.rule['user'],password=self.rule['password'])))
        key = 'config' if self.poe else 'admin'
        state = self.request('GET',self.path+'?attributes='+key)[key]
        if self.poe and isinstance(state,dict) and isinstance(state.get('admin_disable'),bool):
            self.config = state
            return not state['admin_disable']
        if not self.poe and state in ('up','down'):
            return state=='up'
        raise EngineError('control_unavailable')

    def write(self, action):
        on = action.endswith('_on')
        data = {'config':dict(self.config,admin_disable=not on)} if self.poe else {'admin':'up' if on else 'down'}
        self.request('PATCH',self.path,json.dumps(data))

    def close(self):
        try:
            if 'Cookie' in self.headers:
                self.request('POST','/logout')
        except Exception:
            pass
        finally:
            self.conn.close()


def recovery(core, impact):
    peers = [d for d in impact if d['direct'] and local_address(d['ip'])]
    if len(peers)!=1:
        return 'unknown'
    peer = peers[0]
    for _ in range(12):
        time.sleep(5)
        if core.ping(peer['ip']) and neighbors(core).get(peer['ip'],{}).get('mac')==peer['mac']:
            return 'online'
    return 'unknown'


def execute(core, engine, source, enrich, actor, client, hostid, data):
    keys = {'port','action','expected_ip'}
    if set(data) not in (keys,keys|{'ticket'}) or not all(isinstance(v,str) and 0<len(v)<=128 for v in data.values()):
        raise EngineError('invalid_request')
    port, action, ip = data['port'],data['action'],data['expected_ip']
    confirm = 'ticket' in data
    def audit(outcome, **details):
        core.log_audit(actor['username'],'admin',client,'switch.control',hostid,outcome,
                       dict(port=port,action=action,ip=ip,**details))

    if not _lock.acquire(blocking=False):
        raise EngineError('control_busy')
    driver = None
    sent = False
    try:
        for key, (deadline, _) in list(_pending.items()):
            if deadline<=time.monotonic():
                del _pending[key]
        previous = _pending.pop(data['ticket'],None) if confirm else None
        if confirm and not previous:
            raise EngineError('control_expired')
        snapshot = engine.snapshot(force=True)
        if snapshot.get('stale'):
            raise EngineError('control_unavailable')
        devices = registered(enrich(snapshot)['devices'],snapshot)
        host = next((d for d in devices if d['id']==hostid and d['ip']==ip),None)
        if not host or host.get('mac')!=neighbors(core).get(ip,{}).get('mac'):
            raise EngineError('control_unavailable')
        target = targets(engine,source,devices,host,policy(engine),int(time.time())).get(port)
        if not target or action not in target['actions']:
            raise EngineError('control_protected')
        impact = target['impact']
        driver = (Alta if target['folder'] else CX)(target,port,action)
        enabled = driver.read()
        desired = not action.endswith('_off')
        cycle = action in ('poe_cycle','poe_test')
        if (cycle and not enabled) or (not cycle and enabled==desired):
            raise EngineError('control_state')
        signature = hashlib.sha256(json.dumps([actor['username'],client,source,hostid,host['mac'],
            port,action,target,enabled,getattr(driver,'config',None)],default=str,sort_keys=True).encode()).digest()
        if not confirm:
            if len(_pending)>=128:
                raise EngineError('control_busy')
            token = secrets.token_urlsafe(32)
            audit('preview',mac=host['mac'],count=len(impact))
            _pending[token] = (time.monotonic()+45,signature)
            return dict(ticket=token,impact=impact,enabled=enabled)
        if previous[1]!=signature or previous[0]<=time.monotonic():
            raise EngineError('control_expired')
        audit('requested',mac=host['mac'],affected=[d['mac'] for d in impact])
        # A completed or uncertain write invalidates earlier topology previews.
        _pending.clear()
        sent = True
        elapsed = driver.write(action)
        if driver.read()!=desired or (action=='poe_test' and (elapsed is None or not 4.95<=elapsed<=5.5)):
            raise EngineError('control_unconfirmed')
    except Exception as exc:
        audit('unconfirmed' if sent else 'rejected')
        if sent:
            raise EngineError('control_unconfirmed') from None
        if isinstance(exc,EngineError):
            raise
        raise EngineError('control_unavailable') from None
    finally:
        try:
            if driver:
                driver.close()
        finally:
            _lock.release()
    recovered = None
    if action=='poe_cycle':
        try:
            recovered = recovery(core,impact)
        except Exception:
            recovered = 'unknown'
    if action=='poe_test':
        audit('verified',mac=host['mac'],enabled=True,off_observed=True,seconds=elapsed)
        return dict(verified=True,enabled=True,off_observed=True,seconds=elapsed)
    audit('verified',mac=host['mac'],enabled=desired,recovery=recovered)
    return dict(verified=True,enabled=desired,recovery=recovered)

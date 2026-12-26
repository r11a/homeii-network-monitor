"""Administrator-paired local Alta RF reader. Reuses the site's enabled SSH key in place."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

from . import alta_poe, radio_scan
from .device_identity import mac_address
from .network_monitor import local_address
from .zabbix import EngineError

INTERVAL = 6 * 3600
_lock = threading.Lock()


def _folder(engine, source, host):
    return engine.directory / 'alta-rf' / hashlib.sha256((source+'\n'+host).encode()).hexdigest()


def _read(folder):
    try:
        return json.loads((folder/'state.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def _save(folder, state):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w',dir=folder,encoding='utf-8',delete=False) as f:
        json.dump(state,f,separators=(',',':'))
    os.replace(f.name,folder/'state.json')


def _eligible(host, report):
    return (host.get('managed') and host.get('status')=='online' and report.get('alta_rf')
            and not any(host.get(k) for k in ('identity_changed','video_conflict','local_host'))
            and local_address(host['ip']) and ':' not in host['ip'] and mac_address(host.get('mac')))


def _pairs(engine, source, devices):
    pairs = {}
    for d in devices:
        if (not d.get('managed') or d.get('identity_changed') or d.get('video_conflict')
                or d.get('status') in ('maintenance','paused')):
            continue
        for model in alta_poe.MODELS:
            folder = alta_poe._folder(engine,source,d,model)
            if (folder/'enabled').is_file():
                pairs[d['id']] = folder
    return pairs


def overview(engine, source, devices, equipment, now):
    histories = {}
    by_id = {d['id']:d for d in devices}
    switches = [by_id[d['id']] for d in equipment if d['kind']=='switch']
    pairs = _pairs(engine,source,switches)
    for d in equipment:
        host = by_id[d['id']]
        mac = _eligible(host,engine.network.report(host,now))
        if not mac:
            continue
        state = _read(_folder(engine,source,d['id']))
        if state and state['mac'] != mac:
            continue
        info = d['rf'] = {'sources':list(pairs), 'paired':bool(state), 'auto':state.get('auto',False)}
        if not state:
            continue
        histories[d['id']] = radio_scan.history(state,now)
        info.update({k:state[k] for k in ('stamp','radios','switch','error','attempt') if k in state})
        if state['switch'] not in pairs:
            info['error'] = 'key'
        for r in info.get('radios',[]):
            r['stale'] = not (not info.get('error') and 0 <= now-state['stamp'] <= INTERVAL+600 and
                              any(a.get('band')==r['band'] and a.get('channel')==str(r['channel']) for a in d['radios']))
    radio_scan.plan(equipment,histories)


def history(engine, source, host, now):
    """Use the same MAC-bound pairing as the live scan. Return numeric graph samples only."""
    if not host or not host.get('managed'):
        raise EngineError('host_not_found')
    state = _read(_folder(engine,source,host['id']))
    if (not state or state['mac']!=mac_address(host.get('mac')) or
            host.get('identity_changed') or host.get('video_conflict')):
        raise EngineError('identity_changed')
    return {'samples':radio_scan.history(state,now),'now':now,'gap':radio_scan.MAX_GAP,
            'min_gain':radio_scan.MIN_GAIN,'min_percent':radio_scan.MIN_PERCENT,
            'required':radio_scan.MIN_READINGS}


def _scan(folder, state, identity, ip):
    past = radio_scan.history(state,int(time.time()))
    state['attempt'] = int(time.time())
    try:
        # The AP's pin is independent of the switch's pin. Never copy the private key.
        with tempfile.TemporaryDirectory() as tmp:
            known = Path(tmp)/'known_hosts'
            with open(known,'w',encoding='ascii') as f:
                f.write(state['hostkey']+'\n')
            status, output = alta_poe._ssh(identity,known,ip,radio_scan.SCAN,55)
        if status == 'ok':
            if len(output)>524288:
                status = 'format'
            else:
                data = radio_scan.parse(output)
                state.update(data,stamp=int(time.time()),history=past[-(radio_scan.MAX_HISTORY-1):])
                state.pop('error',None)
                _save(folder,state)
                return {'state':'ok', 'radios':len(data['radios'])}
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        status = 'unreachable'
    if (folder/'state.json').exists():
        state['error'] = status
        _save(folder,state)
    return {'error':status}


def configure(engine, source, devices, hostid, data):
    if not isinstance(data,dict) or set(data)-{'action','expected_ip','fingerprint','switch'}:
        raise EngineError('invalid_request')
    action = data.get('action')
    if action not in ('prepare','scan','schedule','pause') or not isinstance(data.get('switch',''),str):
        raise EngineError('invalid_request')
    host = next((d for d in devices if d['id']==hostid),None)
    if not host or data.get('expected_ip')!=host['ip']:
        raise EngineError('identity_changed')
    mac = _eligible(host,engine.network.report(host,int(time.time())))
    if not mac:
        raise EngineError('identity_changed')
    if not _lock.acquire(blocking=False):
        return {'error':'busy'}
    try:
        folder = _folder(engine,source,hostid)
        state = _read(folder)
        if state and state['mac']!=mac:
            raise EngineError('identity_changed')
        if action in ('pause','schedule'):
            if not state:
                raise EngineError('invalid_request')
            state['auto'] = action=='schedule'
            _save(folder,state)
            return {'auto':state['auto']}
        switch = state.get('switch') or data.get('switch')
        identity = _pairs(engine,source,[d for d in devices if d['id']==switch]).get(switch)
        if identity is None:
            return {'error':'key'}
        if not state:
            hostkey = alta_poe._hostkey(host['ip'])
            fingerprint = alta_poe._fingerprint(hostkey)
            if action=='prepare':
                return {'fingerprint':fingerprint}
            if data.get('fingerprint')!=fingerprint:
                raise EngineError('identity_changed')
            state = {'mac':mac, 'hostkey':hostkey,'switch':switch,'auto':False}
        elif action=='prepare':
            raise EngineError('invalid_request')
        return _scan(folder,state,identity,host['ip'])
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return {'error':'unreachable'}
    finally:
        _lock.release()


def schedule(engine, source, devices, observed, now):
    """One paired AP per cycle, serialized, outside the live monitoring thread."""
    if not (engine.directory/'alta-rf').is_dir() or not _lock.acquire(blocking=False):
        return
    def worker(folder, state, identity, ip):
        try:
            _scan(folder,state,identity,ip)
        finally:
            _lock.release()
    started = False
    try:
        for host in devices.values():
            report = engine.network.report(host,now)
            if not report.get('alta_rf'):
                continue
            mac = mac_address(host.get('registered_mac')) or mac_address((host.get('equipment') or {}).get('macaddress_a'))
            seen = mac_address(observed.get(host['ip'],{}).get('mac'))
            if seen and mac and seen!=mac:
                continue
            if not _eligible(dict(host,mac=seen or mac),report):
                continue
            folder = _folder(engine,source,host['id'])
            state = _read(folder)
            if (not state.get('auto') or state.get('mac')!=(seen or mac)
                    or now-state.get('attempt',0)<INTERVAL):
                continue
            switch = devices.get(state['switch'])
            identity = _pairs(engine,source,[switch]).get(switch['id']) if switch else None
            if identity:
                threading.Thread(target=worker,args=(folder,state,identity,host['ip']),daemon=True).start()
                started = True
                break
    finally:
        if not started:
            _lock.release()

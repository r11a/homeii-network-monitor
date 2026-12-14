"""Optional external HOMEii relay. Standard library only. No inbound socket or packet collection."""

import argparse
from collections import Counter
from datetime import datetime
import json
import logging
import math
import os
from pathlib import Path
import time
from urllib.parse import urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('redirect')


def http(url, token='', payload=None):
    parsed = urlsplit(url)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or (
            parsed.scheme != 'https'
            and not (parsed.scheme == 'http' and parsed.hostname in ('localhost', '::1', '127.0.0.1'))
        )
    ):
        raise ValueError('HTTPS required outside loopback')
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = json.dumps(payload, allow_nan=False).encode() if payload is not None else None
    with build_opener(NoRedirect()).open(Request(url, data, headers), timeout=12) as response:
        blob = response.read(8 * 1024 * 1024 + 1)
    if len(blob) > 8 * 1024 * 1024:
        raise ValueError('oversize')
    return json.loads(blob) if blob and not payload else {}


def watch(state, healthy, threshold):
    state['misses'] = 0 if healthy else state.get('misses', 0) + 1
    offline = state['misses'] >= threshold
    if offline != state.get('offline', False):
        state['offline'] = offline
        return 'offline' if offline else 'recovered'


def policy(catalog, assets):
    # Only advisories already confirmed by the asset owner. No product guessing.
    ids = {row['cveID'] for row in catalog['vulnerabilities']}
    if not ids:
        raise ValueError('empty catalog')
    result = []
    for asset in assets:
        if not isinstance(asset.get('confirmed'), list):
            raise ValueError('review required')
        result.append(
            {
                'ip': asset['ip'],
                'stamp': asset['stamp'],
                'values': {
                    'kev': int(bool(ids.intersection(asset['confirmed']))),
                    **{k: asset[k] for k in ('policy_ok', 'supported', 'patch_ok') if k in asset},
                },
            }
        )
    return result


def stamp_of(value):
    if isinstance(value, str) and 'T' in value:
        return int(datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp())
    return int(value)


def convert(mode, records, devices, now, interval=60, fields=None):
    totals = Counter()
    rows = []
    for r in records:
        if not isinstance(r, dict):
            continue
        try:
            stamp = stamp_of(r.get('stamp', r.get('timestamp', r.get('ts'))))
        except (TypeError, ValueError, OverflowError):
            continue
        if not 0 <= now - stamp <= 300:
            continue
        if mode == 'suricata' and r.get('event_type') == 'alert':
            for ip in {devices.get(r.get(k)) for k in ('src_ip', 'dest_ip')} - {None}:
                totals[ip, 'ids_alert'] += 1
        elif mode == 'zeek':
            ip = devices.get(r.get('id.orig_h'))
            if ip and type(r.get('orig_bytes')) in (float, int) and r['orig_bytes'] >= 0:
                totals[ip, 'out'] += r['orig_bytes'] * 8 / interval
        elif mode in ('syslog', 'firewall'):
            ip = devices.get(r.get('device'))
            key = (fields or {}).get(r.get('event'))
            if ip and key:
                totals[ip, key] += 1
        elif mode == 'metrics':
            ip = devices.get(r.get('device'))
            if ip and 'stamp' in r:
                values = {
                    k: int(r[v]) if isinstance(r[v], bool) else r[v]
                    for k, v in (fields or {}).items()
                    if isinstance(r.get(v), (float, int)) and math.isfinite(r[v])
                }
                if values or r.get('ports'):
                    data = {'ip': ip, 'stamp': stamp, 'values': values}
                    if 'ports' in r:
                        data['ports'] = [
                            {k: p[k] for k in ('port', 'required', 'up', 'watts', 'errors')}
                            for p in r['ports']
                        ]
                    rows.append(data)
    rows.extend({'ip': ip, 'values': {key: value}, 'stamp': now} for (ip, key), value in totals.items())
    return rows


def read_records(cfg, state):
    if 'input_url' in cfg:
        blob = http(cfg['input_url'], os.environ[cfg['input_key_env']] if 'input_key_env' in cfg else '')
        return blob if isinstance(blob, list) else blob[cfg.get('records', 'devices')]
    path = Path(cfg['file'])
    with path.open('rb') as stream:
        stat = os.fstat(stream.fileno())
        if state.get('inode') == stat.st_ino and state.get('offset', 0) <= stat.st_size:
            stream.seek(state['offset'])
        rows = []
        for _ in range(5000):
            line = stream.readline(262145)
            if len(line) > 262144:
                raise ValueError('line too long')
            if not line.endswith(b'\n'):
                stream.seek(-len(line), 1)
                break
            if line.strip():
                rows.append(json.loads(line))
        state.update(offset=stream.tell(), inode=stat.st_ino)
        return rows


def cycle(cfg, state, now):
    mode = cfg['mode']
    interval = cfg.get('interval', 60)
    if mode == 'watch':
        try:
            result = http(cfg['monitor'].rstrip('/') + '/api/health/ready')
            healthy = result.get('status') == 'ready' and result.get('engine') == 'zabbix'
        except Exception:
            healthy = False
        event = watch(state, healthy, cfg.get('threshold', 3))
        if event:
            http(os.environ[cfg['webhook_env']], payload={'site': cfg['label'], 'event': event, 'stamp': now})
        return int(healthy)
    target = cfg['target'].rstrip('/') + '/api/guard/receive'
    token = os.environ[cfg['key_env']]
    if mode == 'site':
        summary = http(cfg['monitor'].rstrip('/') + '/api/guard/export', os.environ[cfg['export_key_env']])
        http(target, token, summary)
        return 1
    if mode == 'policy':
        catalog = json.loads(Path(cfg['catalog']).read_text(encoding='utf-8-sig'))
        assets = json.loads(Path(cfg['file']).read_text(encoding='utf-8-sig'))
        rows = policy(catalog, assets)
    else:
        if mode not in ('metrics', 'syslog', 'firewall', 'zeek', 'suricata'):
            raise ValueError('invalid mode')
        records = read_records(cfg, state)
        rows = convert(mode, records, cfg['devices'], now, interval, cfg.get('fields'))
    for i in range(0, len(rows), 100):
        http(target, token, {'rows': rows[i : i + 100]})
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('configuration', type=Path)
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    config = json.loads(args.configuration.read_text(encoding='utf-8-sig'))
    path = args.configuration.with_suffix('.state.json')
    state = json.loads(path.read_text()) if path.exists() else {}
    interval = config.get('interval', 60)
    if not 10 <= interval <= 300 or not 1 <= config.get('threshold', 3) <= 60:
        raise SystemExit('Invalid interval or outage threshold')
    while True:
        fresh = dict(state)
        try:
            count = cycle(config, fresh, int(time.time()))
            tmp = path.with_suffix('.tmp')
            tmp.write_text(json.dumps(fresh))
            os.replace(tmp, path)
            state = fresh
            print('HOMEii', config['mode'], count, flush=True)
        except Exception as exc:
            logging.error(
                'Relay failed (%s). Verify configuration, source and credentials.', type(exc).__name__
            )
            if args.once:
                raise SystemExit(1)
        if args.once:
            return
        time.sleep(interval)


if __name__ == '__main__':
    main()

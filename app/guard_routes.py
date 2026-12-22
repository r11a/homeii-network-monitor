"""Service desk routes. Relay credentials never authorize a user session."""

from contextlib import closing
import json
from fastapi import Query, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .guard import Guard
from .zabbix import EngineError


def guard_for(core):
    from .engine_routes import desk_for

    desk = desk_for(core)
    if not hasattr(desk, 'guard'):
        desk.guard = Guard(desk)
    return desk.guard


def can_review(actor):
    return actor['role'] == 'admin' or (actor['role'] == 'user' and bool(actor.get('can_manage_alerts')))


def register_guard(app, core, require_role):
    def guard():
        return guard_for(core)

    async def body(request, limit=524288):
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > limit:
                raise EngineError('invalid_request')
            raw.extend(chunk)
        try:
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                raise ValueError
            return obj
        except (ValueError, RecursionError):
            raise EngineError('invalid_request') from None

    @app.get('/api/engine/guard')
    def dashboard(request: Request, days: int = Query(30, ge=1, le=30), host: str = ''):
        user = require_role(request, 'admin', 'user', 'viewer', 'control')
        admin = user['role'] == 'admin'
        g = guard()
        snapshot = g.engine.snapshot()
        if host:
            snapshot = {**snapshot, 'devices': [d for d in snapshot['devices'] if d['id'] == host]}
        from .device_identity import discovery_identity
        from .video_inventory import load, enrich_video

        snapshot = discovery_identity(snapshot, core, g.engine.identities.current(), g.learned_addresses())
        catalog = load(g.engine, g.source)
        signals = g.engine.video.snapshot()[0]
        snapshot['devices'] = [g.engine.network.enrich(enrich_video(d, catalog, signals), snapshot.get('stale'))
                               for d in snapshot['devices']]
        report = g.dashboard(snapshot, details=can_review(user))
        if host:
            return {field: report[field] for field in ('devices', 'profiles', 'fields', 'stale')}
        report['sites'] = g.sites(user['username'], admin, days=days)
        if admin:
            report['keys'] = g.keys()
            report['pairings'] = g.pairings()
        return report

    @app.get('/api/engine/guard/history/{host}/{metric}')
    def history(request: Request, host: str, metric: str):
        from .guard_catalog import POLICY

        if metric in POLICY and not can_review(require_role(request, 'admin', 'user', 'viewer', 'control')):
            raise PermissionError('permission_denied')
        return guard().history(host, metric)

    @app.post('/api/analytics/pair')
    async def request_pair(request: Request):
        data = await body(request, 256)
        result = await run_in_threadpool(guard().request_pairing,data.get('digest'))
        return JSONResponse(result,headers={'Cache-Control':'no-store'})

    @app.post('/api/engine/guard/pair/{code}')
    async def decide_pair(code: str, request: Request):
        require_role(request,'admin')
        data = await body(request, 128)
        return await run_in_threadpool(guard().decide_pairing,code,data.get('approve'))

    @app.post('/api/engine/guard/keys')
    async def create_key(request: Request):
        return await run_in_threadpool(guard().issue, await body(request))

    @app.post('/api/engine/guard/keys/{key}/revoke')
    def revoke_key(key: str):
        return guard().revoke(key)

    @app.post('/api/engine/guard/profile/{host}')
    async def profile(host: str, request: Request):
        g = guard()
        data = await body(request)
        return await run_in_threadpool(lambda: g.profile(host, data, g.engine.snapshot()))

    @app.post('/api/engine/guard/{case}/move')
    def move(case: int, request: Request):
        actor = require_role(request, 'admin')
        return guard().move(case, actor['username'])

    @app.post('/api/engine/guard/{case}/acknowledge')
    async def acknowledge(case: int, request: Request):
        user = require_role(request, 'admin', 'user')
        if not can_review(user):
            raise PermissionError('permission_denied')
        return await run_in_threadpool(guard().review, case, user['username'], await body(request))

    @app.post('/api/guard/receive')
    async def receive(request: Request):
        data = await body(request)
        g = guard()
        key = request.state.guard_key
        if key['kind'] == 'equipment':
            from .video_inventory import inventory

            if set(data) != {'source', 'rows'} or not isinstance(data['rows'], list):
                raise EngineError('invalid_request')
            batch = {
                'source': data['source'],
                'text': json.dumps(data['rows'], ensure_ascii=False),
                'commit': True,
            }
            result = await run_in_threadpool(inventory, g.engine, g.source, batch, True)
            with closing(core.db()) as db, db:
                db.execute('UPDATE guard_keys SET updated=? WHERE id=?', (core.now_ts(), key['id']))
            return result
        if key['kind'] == 'site':
            return await run_in_threadpool(g.branch, key['id'], data, core.now_ts())
        if set(data) != {'rows'}:
            raise EngineError('invalid_request')
        return await run_in_threadpool(
            lambda: g.ingest(key['kind'], data['rows'], g.engine.snapshot(), key=key['id'])
        )

    @app.get('/api/guard/export')
    def export(request: Request):
        g = guard()
        data = g.export(g.engine.snapshot())
        with closing(core.db()) as db, db:
            db.execute(
                'UPDATE guard_keys SET updated=? WHERE source=? AND id=?',
                (core.now_ts(), g.source, request.state.guard_key['id']),
            )
        return JSONResponse(data, headers={'Cache-Control': 'no-store'})

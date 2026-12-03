"""Durable, serialized group selection and server policy synchronization."""
import asyncio
import json
import uuid

from . import routes, server_routes as policy
from .node_setup import SetupError
from .route_sources import fetch_ips


def requested(conn):
    row = conn.execute('SELECT services FROM server_route_group_plans ORDER BY revision DESC LIMIT 1').fetchone()
    if not row:
        row = conn.execute('SELECT services FROM server_route_settings WHERE singleton=1').fetchone()
    return json.loads(row[0])


def enqueue_change(store, keys, mode, *, request_id):
    policy.migrate(store.conn)
    keys = sorted(set(keys))
    if (mode not in ('toggle', 'enable', 'disable', 'refresh') or not keys
            or any(key not in routes.SERVICES for key in keys) or (mode == 'toggle' and len(keys) != 1)):
        raise ValueError('invalid group selection')
    identifier = str(uuid.uuid5(uuid.UUID(request_id), 'sync-service-groups'))
    request = json.dumps({'keys': keys, 'mode': mode}, sort_keys=True)
    with store._write():
        existing = store.conn.execute('SELECT request FROM server_route_group_plans WHERE id=?', (identifier,)).fetchone()
        if existing and existing[0] != request:
            raise ValueError('selection request changed')
        if not existing:
            chosen = set(requested(store.conn))
            if mode != 'refresh':
                chosen = chosen ^ set(keys) if mode == 'toggle' else chosen | set(keys) if mode == 'enable' else chosen - set(keys)
            store.conn.execute('INSERT INTO server_route_group_plans (id,services,request) VALUES (?,?,?)',
                               (identifier, json.dumps(sorted(chosen)), request))
        return store.enqueue('local', 'apply_routes', request_id=request_id, parameters={'plan_ref': identifier})


AUTO_REFRESH_INTERVAL = 86400


def schedule_refresh(store, now):
    """Queue the daily refresh of the enabled groups' sources; job id or None.

    Same job as the «Обновить списки» button: a failed source keeps its last
    working networks, so a bad download never empties a group. One request
    id per day, so repeated calls within the day queue nothing new.
    """
    policy.migrate(store.conn)
    settings = store.conn.execute('SELECT current_version FROM server_route_settings WHERE singleton=1').fetchone()
    if not settings or not settings[0]:
        return None  # No server policy applied yet.
    services = [key for key in requested(store.conn) if key in routes.SERVICES]
    if not any(kind == 'cidr' for key in services for kind, _ in routes.SERVICES[key].get('sources', [])):
        return None
    if store.conn.execute("SELECT 1 FROM server_jobs WHERE operation='apply_routes' AND state NOT IN "
                          "('succeeded','failed','cancelled')").fetchone():
        return None  # An administrator change is in progress.
    day = int(now // AUTO_REFRESH_INTERVAL)
    request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'amnezia-control:service-groups:refresh:%d' % day))
    return enqueue_change(store, services, 'refresh', request_id=request_id)


def is_current(conn, identifier):
    return conn.execute('SELECT id FROM server_route_group_plans ORDER BY revision DESC LIMIT 1').fetchone()[0] == identifier


async def refresh_missing(store, job, services, identifier, *, force=False):
    sources = []
    for service in services:
        for kind, url in routes.SERVICES[service].get('sources', []):
            if kind != 'cidr':
                continue
            cached = store.conn.execute('SELECT succeeded_at,error_code FROM server_route_sources WHERE service=? AND url=?', (service, url)).fetchone()
            if force or not cached or cached[1] or cached[0] is None or store.clock() - cached[0] > 86400:
                sources.append((service, url))
    semaphore = asyncio.Semaphore(4)
    async def fetch(service, url):
        async with semaphore:
            try:
                return service, url, await asyncio.to_thread(fetch_ips, url), None
            except Exception:
                return service, url, None, 'fetch_failed'
    pending = {asyncio.create_task(fetch(*source)) for source in sources}
    completed = succeeded = failed = 0
    try:
        while pending:
            if not is_current(store.conn, identifier):
                return False
            store.checkpoint(job['id'], job['lease_token'], step='sync_service_groups', progress=5 + int(35 * completed / max(1, len(sources))))
            with store._write():
                store._owned(job['id'], job['lease_token'], store.clock())
                store.conn.execute('INSERT OR REPLACE INTO server_route_refresh_results VALUES (?,?,?,?)',
                                   (job['id'], len(sources), succeeded, failed))
            done, pending = await asyncio.wait(pending, timeout=1, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                service, url, raw, error = task.result()
                success = policy.record_source(store.conn, service, url, raw=raw, error=error)
                succeeded += int(success)
                failed += int(not success)
                completed += 1
    finally:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    with store._write():
        store._owned(job['id'], job['lease_token'], store.clock())
        store.conn.execute('INSERT OR REPLACE INTO server_route_refresh_results VALUES (?,?,?,?)',
                           (job['id'], len(sources), succeeded, failed))
    return is_current(store.conn, identifier)


def build_candidate(conn, services, *, manual_foreign=(), manual_direct=()):
    old = conn.execute('SELECT v.origins FROM server_route_settings s JOIN server_route_versions v ON v.id=s.current_version').fetchone()
    origins = json.loads(old[0]) if old else []
    catalog, available, unavailable = dict(routes.SERVICES), [], []
    for service in services:
        try:
            policy.build_preview(conn, catalog, [service])
        except policy.PolicyError as error:
            if str(error) != 'service_has_no_ipv4':
                raise
            previous = [value for origin in origins if origin.get('service') == service for value in origin.get('networks', [])]
            if not previous:
                unavailable.append(service)
                continue
            catalog[service] = dict(catalog[service], cidrs=previous)
        available.append(service)
    candidate = policy.build_preview(conn, catalog, available, manual_foreign=manual_foreign, manual_direct=manual_direct)
    return candidate, unavailable


async def perform(store, job, vault_factory):
    from .server_route_jobs import prepare_policy, _perform
    identifier = json.loads(job['parameters'])['plan_ref']
    if not is_current(store.conn, identifier):
        return
    plan = store.conn.execute('SELECT services,request FROM server_route_group_plans WHERE id=?', (identifier,)).fetchone()
    services = json.loads(plan[0])
    if not await refresh_missing(store, job, services, identifier, force=json.loads(plan[1])['mode'] == 'refresh'):
        return
    settings = store.conn.execute('SELECT manual_foreign,manual_direct FROM server_route_settings WHERE singleton=1').fetchone()
    candidate, unavailable = build_candidate(store.conn, services, manual_foreign=json.loads(settings[0]), manual_direct=json.loads(settings[1]))
    with store._write():
        store._owned(job['id'], job['lease_token'], store.clock())
        store.conn.execute('UPDATE server_route_group_plans SET unavailable=? WHERE id=?', (json.dumps(unavailable), identifier))
    if services and not candidate['services']:
        raise SetupError('verification_failed')
    if not is_current(store.conn, identifier):
        return
    version, digest = policy.save_draft(store.conn, candidate)
    # Selecting a catalog group authorizes its published CIDRs. Manual IP
    # changes retain their separate preview and broad-network confirmation.
    prepare_policy(store, version, digest[:16], accept_wide=True)
    await _perform(store, dict(job, parameters=json.dumps({'plan_ref': version})), vault_factory)
    with store._write():
        store._owned(job['id'], job['lease_token'], store.clock())
        store.conn.execute('UPDATE server_route_group_plans SET applied_version=? WHERE id=?', (version, identifier))

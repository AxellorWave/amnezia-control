from contextlib import asynccontextmanager
import json
import sqlite3
import uuid

import asyncssh
import pytest

from app import bot_egress as egress
from app.db import init_db
from app.inventory import Inventory
from app.jobs import JobStore, run_once
from app.link_setup import enqueue_links
from app.ssh import HostTrust, Target
from app.vault import SecretVault, create_key


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    store = JobStore(path)
    key = tmp_path / "key/master.key"
    create_key(key)
    vault = SecretVault(tmp_path / "vault", key)
    hosts = {"4.2.2.2": "local", "8.8.4.4": node}
    for address, logical in hosts.items():
        trust = HostTrust(store.conn)
        trust.configure(logical, Target(address, 22, "root"))
        fingerprint = trust.observe(logical, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        trust.approve(logical, fingerprint, expected_revision=1)
        reference = vault.put(logical, "ssh_service", {"private_key": "fixture"}, ttl=None)
        with store.conn:
            store.conn.execute("INSERT INTO node_services VALUES (?,?,'ready','helper',0)", (logical, reference))
    for role, address in (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1")):
        Inventory(store.conn).assign_endpoint(node, role, address, reason="fixture")
    link_job = enqueue_links(store, vault, node, request_id=str(uuid.uuid4()))
    store.cancel(link_job)
    with store.conn:
        store.conn.execute("UPDATE gateway_links SET state='configured'")
    calls = []
    proof = {"address": "8.8.8.8"}
    @asynccontextmanager
    async def connect(target, trusted, credentials):
        yield hosts[target.address]
    async def rpc(logical, request, **kwargs):
        operation = request["operation"]
        calls.append((logical, operation))
        if operation == "status":
            return {"node_id": logical, "version": 1, "fence": 10, "capabilities": ["bot-egress-v1"]}
        if operation == "configure_bot_egress":
            assert request["fence"] > 10
            assert request["payload"]["exit"] == "8.8.8.8"
            return {"state": "configured_unverified"}
        if operation == "probe_link":
            proof['probed_role'] = request['payload']['role']
            return {"healthy": proof.get("link_healthy", True)}
        if operation == "probe_bot_egress":
            assert logical == "local"
            return proof
        pytest.fail("unexpected operation")
    monkeypatch.setattr(egress, "connect", connect)
    monkeypatch.setattr(egress, "remote_call", rpc)
    yield store, node, vault, calls, proof
    store.close()


@pytest.mark.parametrize("correct_exit", [True, False])
def test_approval_and_external_exit_proof(deployment, correct_exit):
    store, node, vault, calls, proof = deployment
    request_id = str(uuid.uuid4())
    job = egress.enqueue_egress(store, node, request_id=request_id)
    assert egress.enqueue_egress(store, node, request_id=request_id) == job
    handlers = {"apply_routes": egress.egress_handler(lambda: vault)}
    assert run_once(store, handlers)
    assert store.get(job)["state"] == "waiting"
    assert {operation for _, operation in calls} == {"status"}
    preview = egress.preview_details(store, job)
    with pytest.raises(ValueError):
        egress.approve_egress(store, job, "stale")
    egress.approve_egress(store, job, preview["confirmation"])
    if not correct_exit:
        proof["address"] = "8.8.4.4"
    assert run_once(store, handlers)
    assert store.get(job)["state"] == ("succeeded" if correct_exit else "failed")
    checked = store.conn.execute("SELECT checked_at FROM bot_egress_plans").fetchone()[0]
    assert (checked is not None) == correct_exit
    assert [logical for logical, operation in calls if operation == "configure_bot_egress"] == [node, "local"]


def test_changed_endpoint_invalidates_egress_approval(deployment):
    store, node, vault, calls, _ = deployment
    job = egress.enqueue_egress(store, node, request_id=str(uuid.uuid4()))
    run_once(store, {"apply_routes": egress.egress_handler(lambda: vault)})
    preview = egress.preview_details(store, job)
    Inventory(store.conn).assign_endpoint(node, "link_b", "4.4.4.4", expected_revision=1, reason="replacement")
    with pytest.raises(ValueError):
        egress.approve_egress(store, job, preview["confirmation"])
    assert not any(operation == "configure_bot_egress" for _, operation in calls)


@pytest.mark.parametrize("active", ["link_a", "link_b"])
@pytest.mark.parametrize("healthy", [True, False])
def test_manual_channel_selection_checks_path_before_mutation(deployment, active, healthy):
    store, node, vault, calls, proof = deployment
    proof["link_healthy"] = healthy
    job = egress.enqueue_egress(store, node, request_id=str(uuid.uuid4()), active=active)
    handlers = {"apply_routes": egress.egress_handler(lambda: vault)}
    run_once(store, handlers)
    preview = egress.preview_details(store, job)
    assert preview["active"] == active
    assert preview["endpoints"]["exit"]["address"] == "8.8.8.8"
    egress.approve_egress(store, job, preview["confirmation"])
    run_once(store, handlers)
    operations = [operation for _, operation in calls]
    assert proof['probed_role'] == active
    assert store.get(job)["state"] == ("succeeded" if healthy else "failed")
    if healthy:
        assert operations.index("probe_link") < operations.index("configure_bot_egress")
    else:
        assert store.get(job)["error_code"] == "selected_link_unavailable"
        assert "configure_bot_egress" not in operations


@pytest.mark.parametrize("reserve_healthy", [True, False])
def test_read_only_link_check_reports_failures_without_reconfiguration(deployment, monkeypatch, reserve_healthy):
    from app import link_checks
    from app.node_setup import SetupError
    store, node, vault, calls, _ = deployment
    monkeypatch.setattr(link_checks, "connect", egress.connect)
    async def rpc(logical, request, **kwargs):
        operation = request["operation"]
        calls.append((logical, operation))
        assert logical == "local"
        if operation == "status":
            return {"node_id": "local", "version": 1, "capabilities": ["awg-links-v1"]}
        if operation == "probe_link":
            return {"healthy": True if request["payload"]["role"] == "link_a" else reserve_healthy}
        if operation == "probe_bot_egress":
            raise SetupError("external_service_unavailable")
        pytest.fail("a read-only check must not configure the server")
    monkeypatch.setattr(link_checks, "remote_call", rpc)
    job = link_checks.enqueue_check(store, node, request_id=str(uuid.uuid4()))
    assert store.get(job)["step"] == "check_connection"
    assert run_once(store, {"inventory": link_checks.inventory_dispatch(lambda: vault)})
    assert store.get(job)["state"] == "succeeded"
    result = store.conn.execute("SELECT paths,exit_state FROM link_check_results WHERE job_id=?", (job,)).fetchone()
    assert json.loads(result[0]) == {"link_a": True, "link_b": reserve_healthy}
    assert result[1] == "unknown"


def test_user_policy_queue_applies_only_reviewed_snapshot(deployment, monkeypatch):
    from app import server_routes, server_route_jobs
    store, node, vault, calls, _ = deployment
    preview = server_routes.build_preview(store.conn, {}, [], manual_foreign=["1.1.1.1"])
    identifier, digest = server_routes.save_draft(store.conn, preview)
    with pytest.raises(ValueError):
        server_route_jobs.enqueue_policy(store, identifier, "stale", request_id=str(uuid.uuid4()))
    monkeypatch.setattr(server_route_jobs, "connect", egress.connect)
    async def rpc(logical, request, **kwargs):
        assert logical == "local"
        if request["operation"] == "status":
            return {"node_id": "local", "version": 1, "fence": 50, "capabilities": ["user-policy-v1"]}
        assert request["operation"] == "apply_user_policy" and request["fence"] > 50
        assert request["payload"]["policy"] == preview["policy"]
        assert request["payload"]["expected_previous"] is None
        assert request["payload"]["expected_exit"] == "8.8.8.8"
        return {"state": "applied", "digest": digest}
    monkeypatch.setattr(server_route_jobs, "remote_call", rpc)
    job = server_route_jobs.enqueue_policy(store, identifier, digest[:16], request_id=str(uuid.uuid4()))
    assert store.conn.execute("SELECT current_version FROM server_route_settings").fetchone()[0] is None
    assert run_once(store, {"apply_routes": server_route_jobs.routes_dispatch(lambda: vault)})
    assert store.get(job)["state"] == "succeeded"
    assert store.conn.execute("SELECT current_version FROM server_route_settings").fetchone()[0] == identifier


def test_refresh_reports_partial_failure_and_retains_last_good_source(deployment, monkeypatch):
    from app import routes, route_sources, server_route_jobs, server_routes
    store, _, _, _, _ = deployment
    monkeypatch.setattr(routes, 'SERVICES', {'fixture': {'sources': [('cidr', 'https://good.example/ip'), ('cidr', 'https://bad.example/ip')]}})
    server_routes.record_source(store.conn, 'fixture', 'https://bad.example/ip', raw=b'1.1.1.1')
    def fetch(url):
        if 'bad.example' in url:
            raise TimeoutError()
        return b'8.8.8.8'
    monkeypatch.setattr(route_sources, 'fetch_ips', fetch)
    job = server_route_jobs.enqueue_refresh(store, ['fixture'], request_id=str(uuid.uuid4()))
    assert run_once(store, {'inventory': server_route_jobs.inventory_dispatch()})
    assert store.get(job)['state'] == 'succeeded'
    summary = store.conn.execute('SELECT total,succeeded,failed FROM server_route_refresh_results WHERE job_id=?', (job,)).fetchone()
    assert tuple(summary) == (2, 1, 1)
    retained = store.conn.execute("SELECT networks,error_code FROM server_route_sources WHERE url='https://bad.example/ip'").fetchone()
    assert json.loads(retained[0]) == ['1.1.1.1/32']
    assert retained[1] == 'fetch_failed'


@pytest.mark.parametrize('bad_source', [False, True])
def test_group_selection_fetches_and_applies_without_preview(deployment, monkeypatch, bad_source):
    from app import routes, server_route_jobs, service_groups
    store, _, vault, _, _ = deployment
    monkeypatch.setattr(routes, 'SERVICES', {'one': {'title': 'One', 'cidrs': ['8.8.8.0/24']},
                                          'two': {'title': 'Two', 'sources': [('cidr', 'https://example.com/ip')]}})
    monkeypatch.setattr(service_groups, 'fetch_ips', lambda url: b'broken' if bad_source else b'126.0.0.0/7\n::1')
    monkeypatch.setattr(server_route_jobs, 'connect', egress.connect)
    applied = []
    async def rpc(logical, request, **kwargs):
        if request['operation'] == 'status':
            return {'node_id': 'local', 'version': 1, 'fence': 50, 'capabilities': ['user-policy-v1']}
        assert request['operation'] == 'apply_user_policy'
        applied.append(request['payload']['policy'])
        return {'state': 'applied', 'digest': request['payload']['digest']}
    monkeypatch.setattr(server_route_jobs, 'remote_call', rpc)
    with store.conn:
        store.conn.execute('UPDATE server_route_settings SET manual_foreign=?,manual_direct=?', ('["1.1.1.1/32"]', '["4.4.4.4/32"]'))
    first_request = str(uuid.uuid4())
    first = service_groups.enqueue_change(store, ['one'], 'enable', request_id=first_request)
    assert service_groups.enqueue_change(store, ['one'], 'enable', request_id=first_request) == first
    with pytest.raises(ValueError):
        service_groups.enqueue_change(store, ['two'], 'enable', request_id=first_request)
    last = service_groups.enqueue_change(store, ['two'], 'enable', request_id=str(uuid.uuid4()))
    assert service_groups.requested(store.conn) == ['one', 'two']
    handlers = {'apply_routes': server_route_jobs.routes_dispatch(lambda: vault)}
    assert run_once(store, handlers)
    assert store.get(first)['state'] == 'succeeded' and not applied  # Superseded, not applied.
    assert run_once(store, handlers)
    assert store.get(last)['state'] == 'succeeded'
    expected = ['1.1.1.1/32', '8.8.8.0/24'] + ([] if bad_source else ['126.0.0.0/8'])
    assert applied == [{'foreign': expected, 'direct': ['4.4.4.4/32'], 'mode': 'selected_foreign', 'ipv6': 'blocked'}]
    latest = store.conn.execute('SELECT unavailable,applied_version FROM server_route_group_plans ORDER BY revision DESC LIMIT 1').fetchone()
    assert json.loads(latest[0]) == (['two'] if bad_source else []) and latest[1]


def test_unavailable_group_keeps_current_policy_and_queue_failure_is_atomic(deployment, monkeypatch):
    from app import routes, server_route_jobs, service_groups
    store, _, vault, _, _ = deployment
    monkeypatch.setattr(routes, 'SERVICES', {'empty': {'title': 'Empty', 'sources': [('cidr', 'https://example.com/ip')]}})
    monkeypatch.setattr(service_groups, 'fetch_ips', lambda url: b'broken')
    previous = tuple(store.conn.execute('SELECT * FROM server_route_settings').fetchone())
    identifier = service_groups.enqueue_change(store, ['empty'], 'toggle', request_id=str(uuid.uuid4()))
    assert run_once(store, {'apply_routes': server_route_jobs.routes_dispatch(lambda: vault)})
    assert store.get(identifier)['state'] == 'failed'
    assert tuple(store.conn.execute('SELECT * FROM server_route_settings').fetchone()) == previous
    def broken(*args, **kwargs):
        raise RuntimeError('queue unavailable')
    monkeypatch.setattr(store, 'enqueue', broken)
    with pytest.raises(RuntimeError):
        service_groups.enqueue_change(store, ['empty'], 'disable', request_id=str(uuid.uuid4()))
    assert service_groups.requested(store.conn) == ['empty']
    assert store.conn.execute('SELECT count(*) FROM server_route_group_plans').fetchone()[0] == 1


@pytest.mark.parametrize('healthy', [True, False])
@pytest.mark.parametrize('fresh', [True, False])
def test_vless_prepare_and_activation_prove_both_protocols_and_preserve_credentials(deployment, monkeypatch, healthy, fresh):
    from app import vless_links, link_checks
    store, node, vault, _, _ = deployment
    if fresh:
        with store.conn:
            store.conn.execute('DELETE FROM gateway_state')
            store.conn.execute('DELETE FROM gateway_links')
    link_checks.migrate(store.conn)
    monkeypatch.setattr(vless_links, 'connect', egress.connect)
    configured = []
    async def rpc(logical, request, **kwargs):
        operation = request['operation']
        if operation == 'status':
            return {'node_id': logical, 'version': 1, 'fence': 40, 'capabilities': ['vless-links-v1']}
        if operation == 'configure_vless_link':
            configured.append((logical, request['payload']['role']))
            assert ('key' in request['payload']) == (logical != 'local')
            return {'state': 'configured_unverified'}
        if operation == 'probe_vless_link':
            assert logical == 'local'
            return {'healthy': healthy, 'tcp': True, 'udp': healthy}
        if operation == 'activate_vless_links':
            assert logical == 'local' and request['payload']['expected_exit'] == '8.8.8.8'
            return {'transport': 'vless'}
        if operation == 'probe_bot_egress':
            return {'address': '8.8.8.8'}
        pytest.fail('unexpected service operation')
    monkeypatch.setattr(vless_links, 'remote_call', rpc)
    request = str(uuid.uuid4())
    prepare = vless_links.enqueue_vless(store, vault, node, action='prepare', request_id=request)
    assert vless_links.enqueue_vless(store, vault, node, action='prepare', request_id=request) == prepare
    reference = store.conn.execute('SELECT identity_ref FROM vless_gateways').fetchone()[0]
    handlers = {'configure_links': vless_links.links_dispatch(lambda: vault)}
    assert run_once(store, handlers)
    assert len(configured) == 4
    assert store.get(prepare)['state'] == ('succeeded' if healthy else 'failed')
    assert vless_links.active_transport(store.conn, node) == 'awg'
    assert store.conn.execute('SELECT identity_ref FROM vless_gateways').fetchone()[0] == reference
    if not healthy:
        return
    activate = vless_links.enqueue_vless(store, vault, node, action='activate', active='link_b', request_id=str(uuid.uuid4()))
    assert run_once(store, handlers)
    assert store.get(activate)['state'] == 'succeeded'
    assert vless_links.active_transport(store.conn, node) == 'vless'
    check = link_checks.enqueue_check(store, node, request_id=str(uuid.uuid4()))
    store.cancel(check)
    # A runtime channel change must not depend on SSH to the old foreign LINK.
    @asynccontextmanager
    async def local_only(target, trusted, credentials):
        assert target.address == '4.2.2.2'
        yield 'local'
    monkeypatch.setattr(egress, 'connect', local_only)
    change = egress.enqueue_egress(store, node, request_id=str(uuid.uuid4()), active='link_a')
    assert run_once(store, {'apply_routes': egress.egress_handler(lambda: vault)})
    details = egress.preview_details(store, change)
    egress.approve_egress(store, change, details['confirmation'])
    assert run_once(store, {'apply_routes': egress.egress_handler(lambda: vault)})
    assert store.get(change)['state'] == 'succeeded'


def test_vless_failed_exit_proof_restores_previous_transport(deployment, monkeypatch):
    from app import vless_links
    store, node, vault, _, _ = deployment
    # A previously verified B path is the concrete rollback target.
    old = egress.enqueue_egress(store, node, request_id=str(uuid.uuid4()), active='link_b')
    handlers = {'apply_routes': egress.egress_handler(lambda: vault)}
    run_once(store, handlers)
    preview = egress.preview_details(store, old)
    egress.approve_egress(store, old, preview['confirmation'])
    run_once(store, handlers)
    assert store.get(old)['state'] == 'succeeded'
    monkeypatch.setattr(vless_links, 'connect', egress.connect)
    activations = []
    async def rpc(logical, request, **kwargs):
        operation = request['operation']
        if operation == 'status':
            return {'node_id': logical, 'version': 1, 'fence': 40, 'capabilities': ['vless-links-v1']}
        if operation == 'configure_vless_link':
            return {}
        if operation == 'probe_vless_link':
            return {'healthy': True, 'tcp': True, 'udp': True}
        if operation == 'activate_vless_links':
            activations.append(request['payload'])
            return {}
        if operation == 'probe_bot_egress':
            return {'address': '4.2.2.2'}
        pytest.fail('unexpected operation')
    monkeypatch.setattr(vless_links, 'remote_call', rpc)
    job = vless_links.enqueue_vless(store, vault, node, action='connect', active='link_a', request_id=str(uuid.uuid4()))
    run_once(store, {'configure_links': vless_links.links_dispatch(lambda: vault)})
    assert store.get(job)['error_code'] == 'verification_failed'
    assert [(entry['enabled'], entry['active']) for entry in activations] == [(True, 'link_a'), (False, 'link_b')]
    assert vless_links.active_transport(store.conn, node) == 'awg'


def test_daily_refresh_queues_once_per_day_and_keeps_last_good_networks(deployment, monkeypatch):
    from app import routes, server_route_jobs, service_groups
    store, _, vault, _, _ = deployment
    monkeypatch.setattr(routes, 'SERVICES', {'two': {'title': 'Two', 'sources': [('cidr', 'https://example.com/ip')]}})
    monkeypatch.setattr(server_route_jobs, 'connect', egress.connect)
    applied = []
    async def rpc(logical, request, **kwargs):
        if request['operation'] == 'status':
            return {'node_id': 'local', 'version': 1, 'fence': 50, 'capabilities': ['user-policy-v1']}
        applied.append(request['payload']['policy']['foreign'])
        return {'state': 'applied', 'digest': request['payload']['digest']}
    monkeypatch.setattr(server_route_jobs, 'remote_call', rpc)
    handlers = {'apply_routes': server_route_jobs.routes_dispatch(lambda: vault)}
    day = 86400 * 20000
    assert service_groups.schedule_refresh(store, day) is None          # no policy applied yet
    monkeypatch.setattr(service_groups, 'fetch_ips', lambda url: b'126.0.0.0/8')
    service_groups.enqueue_change(store, ['two'], 'enable', request_id=str(uuid.uuid4()))
    assert run_once(store, handlers) and applied[-1] == ['126.0.0.0/8']
    monkeypatch.setattr(service_groups, 'fetch_ips', lambda url: b'5.0.0.0/8')
    job = service_groups.schedule_refresh(store, day + 10)
    assert job and service_groups.schedule_refresh(store, day + 20) is None   # queued already
    assert run_once(store, handlers) and store.get(job)['state'] == 'succeeded'
    assert applied[-1] == ['5.0.0.0/8']
    assert service_groups.schedule_refresh(store, day + 3600) == job          # same day: nothing new
    assert not run_once(store, handlers)
    monkeypatch.setattr(service_groups, 'fetch_ips', lambda url: (_ for _ in ()).throw(OSError('down')))
    next_job = service_groups.schedule_refresh(store, day + 86400)
    assert next_job != job and run_once(store, handlers)
    assert applied[-1] == ['5.0.0.0/8']                                       # failed source keeps last good list

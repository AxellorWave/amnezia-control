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

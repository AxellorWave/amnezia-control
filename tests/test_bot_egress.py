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

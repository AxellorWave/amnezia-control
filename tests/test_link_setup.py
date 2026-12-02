import asyncio
from contextlib import asynccontextmanager
import json
import sqlite3
import uuid

import asyncssh
import pytest

from app.db import init_db
from app.inventory import Inventory
from app.jobs import JobStore, run_once
from app import link_setup as setup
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
        reference = vault.put(logical, "ssh_service", {"private_key": asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()}, ttl=None)
        with store.conn:
            store.conn.execute("INSERT INTO node_services VALUES (?,?,'ready','helper',0)", (logical, reference))
    for role, address in (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1")):
        Inventory(store.conn).assign_endpoint(node, role, address, reason="test deployment")
    commands, configured = [], set()
    fences = {"local": 100, node: 200}
    @asynccontextmanager
    async def connect(target, trusted, credentials):
        yield hosts[target.address]
    async def rpc(logical, request, **kwargs):
        assert request["node_id"] == logical
        operation, payload = request["operation"], request["payload"]
        commands.append((logical, operation))
        if operation == "status":
            return {"node_id": logical, "version": 1, "fence": fences[logical], "capabilities": ["awg-links-v1"]}
        if operation == "network_status":
            addresses = ["4.2.2.2"] if logical == "local" else ["8.8.8.8", "8.8.4.4", "1.1.1.1"]
            return {"addresses": [{"ifname": "eth0", "addr_info": [{"family": "inet", "local": value, "prefixlen": 32} for value in addresses]}], "routes": []}
        if operation == "configure_awg":
            assert request["fence"] > fences[logical]
            fences[logical] = request["fence"]
            configured.add((logical, payload["role"]))
            return {"state": "configured_unverified"}
        if operation == "probe_link":
            assert len(configured) == 4
            return {"healthy": True, "state": "transport_only"}
        pytest.fail("unexpected operation")
    monkeypatch.setattr(setup, "connect", connect)
    monkeypatch.setattr(setup, "remote_call", rpc)
    yield store, vault, node, commands
    store.close()


def test_link_plan_retains_keys_requires_approval_and_proves_both_paths(deployment):
    store, vault, node, commands = deployment
    request = str(uuid.uuid4())
    job = setup.enqueue_links(store, vault, node, request_id=request)
    assert setup.enqueue_links(store, vault, node, request_id=request) == job
    gateway = store.conn.execute("SELECT * FROM gateway_state").fetchone()
    credentials = vault.get(gateway["identity_ref"], node_id=node, purpose="awg_links")
    keys = [next(line for line in config.splitlines() if line.startswith("PrivateKey")) for config in credentials.values()]
    assert len(set(keys)) == 4
    assert all(value.split(" = ")[1] not in " ".join(store.conn.iterdump()) for value in keys)
    handlers = {"configure_links": setup.links_handler(vault_factory=lambda: vault)}
    assert run_once(store, handlers)
    assert store.get(job)["state"] == "waiting"
    assert not any(operation == "configure_awg" for _, operation in commands)
    preview = setup.preview_details(store, job)
    assert "PrivateKey" not in json.dumps(preview)
    assert len(f"srv:lnkok:{job}:{preview['confirmation']}") <= 64
    with pytest.raises(ValueError):
        setup.approve_links(store, job, "stale")
    setup.approve_links(store, job, preview["confirmation"])
    assert run_once(store, handlers)
    assert store.get(job)["state"] == "succeeded"
    assert [row[0] for row in store.conn.execute("SELECT state FROM gateway_links")] == ["transport_verified"] * 2
    # Transport success must not pretend that EXIT or a full egress path is ready.
    assert {row[0] for row in store.conn.execute("SELECT state FROM node_endpoints")} == {"candidate"}
    assert vault.get(gateway["identity_ref"], node_id=node, purpose="awg_links") == credentials


def test_link_changes_do_not_regenerate_identity_or_reuse_old_approval(deployment):
    store, vault, node, commands = deployment
    job = setup.enqueue_links(store, vault, node, request_id=str(uuid.uuid4()))
    run_once(store, {"configure_links": setup.links_handler(vault_factory=lambda: vault)})
    previous = setup.preview_details(store, job)
    reference = store.conn.execute("SELECT identity_ref FROM gateway_state").fetchone()[0]
    Inventory(store.conn).assign_endpoint(node, "link_a", "4.4.4.4", expected_revision=1, reason="replacement")
    with pytest.raises(ValueError):
        setup.approve_links(store, job, previous["confirmation"])
    with pytest.raises(ValueError):
        setup.enqueue_links(store, vault, node, request_id=str(uuid.uuid4()))
    assert store.conn.execute("SELECT identity_ref FROM gateway_state").fetchone()[0] == reference
    assert not any(operation == "configure_awg" for _, operation in commands)


def test_link_preflight_rejects_subnet_collisions_and_missing_public_roles():
    desired = {"parameters": {"link_a": {"subnet": "10.252.0.0/30"}}, "endpoints": {"exit": {"address": "8.8.8.8"}}}
    with pytest.raises(ValueError, match="route"):
        setup.validate_network({"addresses": [], "routes": [{"dst": "10.0.0.0/8", "dev": "vpn-other"}]}, desired, "local")
    with pytest.raises(ValueError, match="assigned locally"):
        setup.validate_network({"addresses": [], "routes": []}, desired, "foreign")

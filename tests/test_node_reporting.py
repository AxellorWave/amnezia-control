import asyncio
import hashlib
import json
import sqlite3
import ssl
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.inventory import Inventory, migrate as migrate_inventory
from app.node_pki import initialize_controller, issue_agent, server_context
from app.node_reports import accept_report, create_app, migrate, deliver_notifications
from app.remote_node import agent_report, write_private, Node, NodeError
from app.vault import SecretVault, create_key


@pytest.fixture
def reporting(tmp_path):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
    migrate_inventory(conn)
    node_id = Inventory(conn).add_foreign_node("Reporting")
    migrate(conn)
    master = tmp_path / "key" / "master.key"
    create_key(master)
    vault = SecretVault(tmp_path / "vault", master)
    bundle, password = tmp_path / "bundle", tmp_path / "password/key-password"
    initialize_controller(conn, vault, "127.0.0.1", bundle, password)
    reference, identity = issue_agent(conn, vault, node_id)
    cert = x509.load_pem_x509_certificate(identity["certificate"].encode()).public_bytes(serialization.Encoding.DER)
    yield conn, node_id, identity, cert, bundle, password, vault
    conn.close()


def body(node, sequence=1, addresses=None):
    return {"version": 1, "node_id": node, "sequence": sequence,
            "addresses": addresses if addresses is not None else ["8.8.8.8", "8.8.4.4", "1.1.1.1"], "source": "interfaces"}


def test_reports_authentication_replay_and_protected_exit(reporting):
    conn, node, _, cert, _, _, vault = reporting
    inventory = Inventory(conn)
    for role, address in (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1")):
        inventory.assign_endpoint(node, role, address, reason="test roles")
    assert accept_report(conn, cert, body(node))["accepted"]
    assert accept_report(conn, cert, body(node))["duplicate"]
    assert conn.execute("SELECT COUNT(*) FROM node_report_events").fetchone()[0] == 1
    with pytest.raises(web.HTTPConflict):
        accept_report(conn, cert, body(node, addresses=["8.8.8.8"]))
    accept_report(conn, cert, body(node, 2, ["8.8.8.8", "1.1.1.1", "1.0.0.1"]))
    assert conn.execute("SELECT role,address,state FROM node_address_candidates").fetchall() == [("link_a", "1.0.0.1", "pending")]
    # Discovery cannot change any active role, and EXIT is never a LINK candidate.
    assert inventory.endpoint(node, "link_a")["address"] == "8.8.4.4"
    assert inventory.endpoint(node, "exit")["address"] == "8.8.8.8"
    accept_report(conn, cert, body(node, 3, ["8.8.4.4", "1.1.1.1", "1.0.0.1"]))
    assert conn.execute("SELECT kind FROM node_report_events ORDER BY created_at DESC LIMIT 1").fetchone()[0] == "exit_missing"
    conn.execute("UPDATE node_certificates SET state='revoked'")
    with pytest.raises(web.HTTPForbidden):
        accept_report(conn, cert, body(node, 4))


def test_report_waits_for_another_writer_instead_of_failing(reporting, tmp_path):
    import threading
    import time
    source, node, _, cert, _, _, _ = reporting
    source.commit()
    path = tmp_path / "shared.db"
    with sqlite3.connect(path) as target:
        source.backup(target)
    conn = sqlite3.connect(path, timeout=5)
    blocker = sqlite3.connect(path, timeout=5, check_same_thread=False)
    blocker.execute("BEGIN IMMEDIATE")
    blocker.execute("UPDATE node_certificates SET expires_at=expires_at")
    def release():
        time.sleep(0.3)
        blocker.commit()
    thread = threading.Thread(target=release)
    thread.start()
    try:
        assert accept_report(conn, cert, body(node))["accepted"]
    finally:
        thread.join()
        conn.close()
        blocker.close()


def test_rotated_certificate_revokes_old_after_first_valid_report(reporting):
    conn, node, _, old, _, _, vault = reporting
    accept_report(conn, old, body(node))
    _, replacement = issue_agent(conn, vault, node)
    new = x509.load_pem_x509_certificate(replacement["certificate"].encode()).public_bytes(serialization.Encoding.DER)
    accept_report(conn, new, body(node, 2))
    with pytest.raises(web.HTTPForbidden):
        accept_report(conn, old, body(node, 3))
    assert conn.execute("SELECT COUNT(*) FROM node_certificates WHERE state='active'").fetchone()[0] == 1


def test_stale_pending_cert_cannot_displace_new_identity(reporting):
    conn, node, _, older_pending, _, _, vault = reporting
    _, replacement = issue_agent(conn, vault, node)
    new = x509.load_pem_x509_certificate(replacement["certificate"].encode()).public_bytes(serialization.Encoding.DER)
    with pytest.raises(web.HTTPForbidden):
        accept_report(conn, older_pending, body(node))
    assert accept_report(conn, new, body(node))["accepted"]


def test_certificate_bound_to_node_and_strict_address_format(reporting):
    conn, node, _, cert, _, _, _ = reporting
    other = Inventory(conn).add_foreign_node("Other")
    with pytest.raises(web.HTTPForbidden):
        accept_report(conn, cert, body(other))
    with pytest.raises(web.HTTPForbidden):
        accept_report(conn, cert, body(node, addresses=[134744072]))
    assert conn.execute("SELECT COUNT(*) FROM node_reports").fetchone()[0] == 0


def test_offline_notifications_retry_only_undelivered_admins(reporting):
    conn, node, _, cert, _, _, _ = reporting
    accept_report(conn, cert, body(node))
    conn.row_factory = sqlite3.Row
    send = AsyncMock(side_effect=[True, RuntimeError("network unavailable"), True])
    async def scenario():
        await deliver_notifications(conn, None, [10, 20], send=send)
        assert conn.execute("SELECT delivered FROM node_report_events").fetchone()[0] == 0
        assert conn.execute("SELECT admin_id FROM node_event_deliveries").fetchone()[0] == 10
        await deliver_notifications(conn, None, [10, 20], send=send)
        assert conn.execute("SELECT delivered FROM node_report_events").fetchone()[0] == 1
        await deliver_notifications(conn, None, [10, 20], send=send)
        assert [call.args[1] for call in send.await_args_list] == [10, 20, 20]
    asyncio.run(scenario())


def test_reporting_retries_other_local_source_and_never_uses_exit(reporting, tmp_path, monkeypatch):
    _, node, identity, _, _, _, _ = reporting
    directory = tmp_path / "bound-agent"
    directory.mkdir(mode=0o700)
    for name, value in (("agent.key", identity["private_key"]), ("agent.crt", identity["certificate"]), ("ca.crt", identity["ca_certificate"])):
        write_private(directory / name, value.encode())
    password = tmp_path / "bound-agent-password"
    write_private(password, identity["key_password"].encode())
    write_private(directory / "config.json", json.dumps({"node_id": node, "url": "https://127.0.0.1:18443", "protected_exit": "8.8.8.8"}).encode())
    attempted, closed = [], []
    unavailable = {"1.0.0.1"}

    class Connection:
        def __init__(self, host, port, *, context, source_address, timeout):
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
            assert timeout == 10
            self.source = source_address[0]
            attempted.append(self.source)
        def request(self, method, path, *, body, headers):
            assert method == "POST" and path == "/node/report"
            if self.source in unavailable:
                raise OSError("simulated source-specific path failure")
            self.body = json.loads(body)
        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda size: json.dumps({"accepted": True, "sequence": self.body["sequence"]}).encode())
        def close(self):
            closed.append(self.source)
    monkeypatch.setattr("app.remote_node.http.client.HTTPSConnection", Connection)
    addresses = ["8.8.8.8", "1.1.1.1", "1.0.0.1"]
    assert agent_report(directory, password_file=password, addresses=addresses)["sequence"] == 1
    assert attempted == ["1.0.0.1", "1.1.1.1"]
    assert closed == attempted
    assert (directory / "source-address").read_text() == "1.1.1.1"
    assert agent_report(directory, password_file=password, addresses=addresses)["sequence"] == 2
    assert attempted[-1] == "1.1.1.1"
    unavailable.add("1.1.1.1")
    with pytest.raises(NodeError, match="report_unavailable"):
        agent_report(directory, password_file=password, addresses=addresses)
    assert set(attempted) == {"1.0.0.1", "1.1.1.1"}
    count = len(attempted)
    with pytest.raises(NodeError, match="no_reporting_link_address"):
        agent_report(directory, password_file=password, addresses=["8.8.8.8"])
    assert len(attempted) == count


def test_agent_installer_validates_before_replacing_live_files(reporting, tmp_path, monkeypatch):
    _, node_id, identity, _, _, _, _ = reporting
    commands = []
    runner = SimpleNamespace(run=lambda argv, **kwargs: commands.append(argv))
    root = tmp_path / "remote"
    executor = Node(prefix=root, runner=runner, source=b"trusted-source")
    executor.state.mkdir(parents=True)
    executor.path("/run/systemd/system").mkdir(parents=True)
    monkeypatch.setattr("app.remote_node.pwd.getpwnam", lambda name: SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid()))
    payload = dict(identity, url="https://127.0.0.1:18443", protected_exit="8.8.8.8")
    assert executor.configure_agent(node_id, payload)["agent"] == "started_unverified"
    agent_key = executor.path("/var/lib/amnezia-control/agent/agent.key")
    original = agent_key.read_bytes()
    count = len(commands)
    with pytest.raises(ssl.SSLError):
        executor.configure_agent(node_id, dict(payload, private_key="not a key"))
    assert agent_key.read_bytes() == original
    assert len(commands) == count
    unit = executor.path("/etc/systemd/system/amnezia-control-agent.service")
    unit.write_text("unrelated service")  # Simulate an external operator replacing the unit.
    with pytest.raises(NodeError, match="agent_service_conflict"):
        executor.configure_agent(node_id, payload)
    assert unit.read_text() == "unrelated service"


def test_enrollment_deduplicates_and_revocation_cancels_pending_job(reporting, tmp_path):
    import uuid
    import asyncssh
    from app.jobs import JobStore
    from app.node_setup import migrate as migrate_setup
    from app.node_agent_setup import enqueue_agent, revoke_agent, migrate as migrate_agent
    from app.ssh import HostTrust, Target, migrate as migrate_ssh
    conn, node, _, _, _, _, vault = reporting
    path = tmp_path / "queue.db"
    with sqlite3.connect(path) as target:
        conn.backup(target)
    store = JobStore(path)
    try:
        migrate_setup(store.conn)
        migrate_agent(store.conn)
        migrate_ssh(store.conn)
        trust = HostTrust(store.conn)
        trust.configure(node, Target("127.0.0.1", 22, "root"))
        fingerprint = trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        trust.approve(node, fingerprint, expected_revision=1)
        reference = str(uuid.uuid4())
        with store.conn:
            helper_hash = hashlib.sha256((Path(__file__).parents[1] / "app/remote_node.py").read_bytes()).hexdigest()
            store.conn.execute("INSERT INTO node_services VALUES (?,?,'ready',?,0)", (node, reference, helper_hash))
        Inventory(store.conn).assign_endpoint(node, "exit", "8.8.8.8", reason="test reporting")
        request = str(uuid.uuid4())
        job = enqueue_agent(store, vault, node, "https://127.0.0.1:18443", request_id=request)
        assert enqueue_agent(store, vault, node, "https://127.0.0.1:18443", request_id=request) == job
        assert enqueue_agent(store, vault, node, "https://127.0.0.1:18443", request_id=str(uuid.uuid4())) == job
        assert store.conn.execute("SELECT COUNT(*) FROM node_certificates WHERE state='pending'").fetchone()[0] == 1
        revoke_agent(store.conn, node)
        assert store.get(job)["state"] == "cancelled"
        assert not store.conn.execute("SELECT 1 FROM node_certificates WHERE state!='revoked'").fetchone()
        with store.conn:
            store.conn.execute("INSERT INTO node_agent_migrations VALUES (999,0)")
        with pytest.raises(RuntimeError, match="newer"):
            migrate_agent(store.conn)
    finally:
        store.close()


def test_older_executor_is_rejected_before_agent_mutation(reporting, tmp_path, monkeypatch):
    import uuid
    import asyncssh
    from contextlib import asynccontextmanager
    from app.jobs import JobStore
    from app.node_setup import migrate as migrate_setup
    from app import node_agent_setup as setup
    from app.ssh import HostTrust, Target, migrate as migrate_ssh
    conn, node, _, old_certificate, _, _, vault = reporting
    accept_report(conn, old_certificate, body(node))
    path = tmp_path / "old-executor.db"
    with sqlite3.connect(path) as destination:
        conn.backup(destination)
    store = JobStore(path)
    try:
        migrate_setup(store.conn)
        migrate_ssh(store.conn)
        trust = HostTrust(store.conn)
        trust.configure(node, Target("127.0.0.1", 22, "root"))
        fingerprint = trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        trust.approve(node, fingerprint, expected_revision=1)
        reference = vault.put(node, "ssh_service", {"private_key": asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()}, ttl=None)
        with store.conn:
            store.conn.execute("INSERT INTO node_services VALUES (?,?,'ready','older-helper',0)", (node, reference))
        Inventory(store.conn).assign_endpoint(node, "exit", "8.8.8.8", reason="test reporting")
        job_id = setup.enqueue_agent(store, vault, node, "https://127.0.0.1:18443", request_id=str(uuid.uuid4()))
        commands = []
        @asynccontextmanager
        async def connect(*args):
            yield object()
        async def rpc(connection, request, **kwargs):
            commands.append(request["operation"])
            return {"version": 1, "node_id": node, "fence": 0}
        monkeypatch.setattr(setup, "connect", connect)
        monkeypatch.setattr(setup, "remote_call", rpc)
        job = store.claim()
        setup.agent_handler(vault_factory=lambda: vault)(store, job)
        assert commands == ["status"]
        assert store.get(job_id)["error_code"] == "node_update_required"
        assert store.get(job_id)["state"] == "failed"
        assert store.conn.execute("SELECT COUNT(*) FROM node_certificates WHERE state='active'").fetchone()[0] == 1
    finally:
        store.close()


def test_real_mutual_tls_agent_report_and_sequence_recovery(reporting, tmp_path):
    conn, node, identity, _, bundle, password, _ = reporting
    directory = tmp_path / "agent"
    directory.mkdir(mode=0o700)
    for name, value in (("agent.key", identity["private_key"]), ("agent.crt", identity["certificate"]), ("ca.crt", identity["ca_certificate"])):
        write_private(directory / name, value.encode())
    key_password = tmp_path / "agent-key-password"
    write_private(key_password, identity["key_password"].encode())

    async def scenario():
        runner = web.AppRunner(create_app(conn))
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=server_context(bundle, password))
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        write_private(directory / "config.json", json.dumps({"node_id": node, "url": f"https://127.0.0.1:{port}"}).encode())
        try:
            # A TLS connection without a registered node certificate cannot post.
            from aiohttp import ClientSession, ClientError
            anonymous = ssl.create_default_context(cafile=str(bundle / "ca.crt"))
            async with ClientSession() as session:
                with pytest.raises((ClientError, OSError)):
                    await session.post(f"https://127.0.0.1:{port}/node/report", json=body(node), ssl=anonymous)
            result = await asyncio.to_thread(agent_report, directory, password_file=key_password, addresses=["8.8.8.8"])
            assert result["accepted"] and result["sequence"] == 1
            # Losing a local sequence file is repaired only via authenticated server feedback.
            write_private(directory / "sequence", b"0")
            with pytest.raises(Exception):
                await asyncio.to_thread(agent_report, directory, password_file=key_password, addresses=["1.1.1.1"])
            result = await asyncio.to_thread(agent_report, directory, password_file=key_password, addresses=["1.1.1.1"])
            assert result["sequence"] == 2
            assert conn.execute("SELECT sequence FROM node_reports WHERE node_id=?", (node,)).fetchone()[0] == 2
        finally:
            await runner.cleanup()
    asyncio.run(scenario())

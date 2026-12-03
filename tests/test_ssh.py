import asyncio
import sqlite3
import socket
from unittest.mock import AsyncMock, Mock

import asyncssh
import pytest

from app.inventory import Inventory, migrate as migrate_inventory
from app.ssh import (HostKeyChanged, HostKeyUnconfirmed, HostTrust, SSHUnavailable,
                     Target, connect, discover_host_key, inspect, migrate, public_key_text)
from app.ssh import management_socket


def test_management_socket_mark_and_permission_failure_never_retry_direct(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()
        sock = Mock()
        connect_socket = AsyncMock()
        with monkeypatch.context() as patch:
            patch.setenv("SERVER_MANAGEMENT_MARK", "44060")
            factory = Mock(return_value=sock)
            patch.setattr("app.ssh.socket.socket", factory)
            patch.setattr(loop, "sock_connect", connect_socket)
            target = Target("8.8.8.8", 22, "root")
            assert await management_socket(target) is sock
            sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_MARK, 44060)
            connect_socket.assert_awaited_once_with(sock, ("8.8.8.8", 22))
            sock.setsockopt.side_effect = PermissionError()
            with pytest.raises(SSHUnavailable):
                await management_socket(target)
            assert connect_socket.await_count == 1
            sock.close.assert_called_once()
    asyncio.run(scenario())


@pytest.fixture
def trust():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
    migrate_inventory(conn)
    migrate(conn)
    node = Inventory(conn).add_foreign_node("Foreign")
    clock = [1000]
    trust = HostTrust(conn, clock=lambda: clock[0])
    yield trust, node, clock
    conn.close()


def test_host_key_requires_explicit_unexpired_matching_confirmation(trust):
    store, node, clock = trust
    target = Target("8.8.8.8", 22, "root")
    store.configure(node, target)
    key = asyncssh.generate_private_key("ssh-ed25519")
    with pytest.raises(HostKeyUnconfirmed):
        store.approved(node, expected_revision=1)
    fingerprint = store.observe(node, key, expected_revision=1)
    with pytest.raises(HostKeyUnconfirmed):
        store.approve(node, "SHA256:incorrect", expected_revision=1)
    clock[0] += 901
    with pytest.raises(HostKeyUnconfirmed):
        store.approve(node, fingerprint, expected_revision=1)
    store.observe(node, key, expected_revision=1)
    store.approve(node, fingerprint, expected_revision=1)
    assert store.approved(node, expected_revision=1) == (target, public_key_text(key))
    changed = asyncssh.generate_private_key("ssh-ed25519")
    with pytest.raises(HostKeyChanged):
        store.observe(node, changed, expected_revision=1)
    assert store.approved(node, expected_revision=1)[1] == public_key_text(key)


def test_target_revision_resets_trust_and_rejects_stale_discovery(trust):
    store, node, _ = trust
    store.configure(node, Target("8.8.8.8", 22, "root"))
    key = asyncssh.generate_private_key("ssh-ed25519")
    fingerprint = store.observe(node, key, expected_revision=1)
    store.approve(node, fingerprint, expected_revision=1)
    with pytest.raises(ValueError):
        store.configure(node, Target("1.1.1.1", 2222, "admin"))
    store.configure(node, Target("1.1.1.1", 2222, "admin"), expected_revision=1)
    assert store.get(node)["revision"] == 2
    assert store.get(node)["trusted_key"] is None
    with pytest.raises(ValueError):
        store.observe(node, key, expected_revision=1)
    with pytest.raises(HostKeyUnconfirmed):
        store.approve(node, fingerprint, expected_revision=1)


@pytest.mark.parametrize("address,port,user", [("example.com", 22, "root"),
                         ("0.0.0.0", 22, "root"), ("224.0.0.1", 22, "root"),
                         ("8.8.8.8", 0, "root"), ("8.8.8.8", 22, "root; command"),
                         ("8.8.8.8", 22, "-option")])
def test_target_validation(address, port, user):
    with pytest.raises(ValueError):
        Target(address, port, user)


def test_live_local_ssh_discovery_password_key_and_changed_host(caplog):
    async def scenario():
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        client_key = asyncssh.generate_private_key("ssh-ed25519")
        attempts, commands = [], []

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def public_key_auth_supported(self):
                return True

            def validate_password(self, username, password):
                attempts.append("password")
                return username == "root" and password == "test-only-password"

            def validate_public_key(self, username, key):
                attempts.append("key")
                return username == "root" and public_key_text(key) == public_key_text(client_key)

        async def handler(process):
            commands.append(process.command)
            if process.command == "sudo -S -p '' -- id -u":
                supplied = await process.stdin.readline()
                if supplied == "test-only-sudo\n":
                    process.stdout.write("0\n")
                    process.exit(0)
                else:
                    process.stderr.write("authentication failed\n")
                    process.exit(1)
                return
            if process.command == "id -u":
                process.stdout.write("0\n")
            elif process.command == "cat /etc/os-release":
                process.stdout.write("ID=debian\n")
            else:
                process.stdout.write("x" * 70000)
            process.exit(0)

        listener = await asyncssh.create_server(Server, "127.0.0.1", 0,
            server_host_keys=[host_key], process_factory=handler)
        target = Target("127.0.0.1", listener.get_port(), "root")
        try:
            discovered = await discover_host_key(target)
            assert public_key_text(discovered) == public_key_text(host_key)
            assert attempts == []  # Discovery stops before user authentication.
            async with connect(target, public_key_text(discovered), {"password": "test-only-password"}) as conn:
                result = await inspect(conn, "identity")
                assert result["stdout"] == "0\n" and result["exit_status"] == 0
                with pytest.raises(ValueError):
                    await inspect(conn, "arbitrary shell")
                with pytest.raises(ValueError):
                    await inspect(conn, "identity", password="test-only-sudo")
                with pytest.raises(ValueError):
                    await inspect(conn, "sudo_with_password")
                assert (await inspect(conn, "sudo_with_password", password="test-only-sudo"))["stdout"] == "0\n"
                assert (await inspect(conn, "sudo_with_password", password="wrong-sudo"))["exit_status"] == 1
                with pytest.raises(SSHUnavailable, match="limit"):
                    await inspect(conn, "ports")
            encrypted = client_key.export_private_key(passphrase="test-only-passphrase").decode()
            async with connect(target, public_key_text(discovered), {
                    "private_key": encrypted, "passphrase": "test-only-passphrase"}) as conn:
                assert (await inspect(conn, "os"))["stdout"] == "ID=debian\n"
            previous_attempts = len(attempts)
            wrong_host = asyncssh.generate_private_key("ssh-ed25519")
            with pytest.raises(HostKeyChanged):
                async with connect(target, public_key_text(wrong_host), {"password": "test-only-password"}):
                    pytest.fail("changed host key was accepted")
            assert len(attempts) == previous_attempts
            with pytest.raises(SSHUnavailable):
                async with connect(target, public_key_text(discovered), {"password": "invalid-secret"}):
                    pytest.fail("wrong password was accepted")
            assert commands == ["id -u", "sudo -S -p '' -- id -u", "sudo -S -p '' -- id -u",
                                "ss -H -lntu", "cat /etc/os-release"]
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())
    for secret in ("test-only-password", "test-only-passphrase", "invalid-secret", "test-only-sudo", "wrong-sudo"):
        assert secret not in caplog.text


def test_pinned_key_selects_its_algorithm_on_a_multikey_server():
    async def scenario():
        expected = asyncssh.generate_private_key("ssh-ed25519")
        alternate = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return False
        listener = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=[alternate, expected])
        try:
            async with connect(Target("127.0.0.1", listener.get_port(), "root"),
                               public_key_text(expected), {"password": "unused-test-password"}) as connection:
                assert public_key_text(connection.get_server_host_key()) == public_key_text(expected)
        finally:
            listener.close()
            await listener.wait_closed()
    asyncio.run(scenario())


def test_local_address_follows_public_ip_and_keeps_confirmed_key(trust):
    store, _, _ = trust
    from app.node_reports import migrate as migrate_reports
    migrate_reports(store.conn)
    store.configure("local", Target("8.8.8.8", 22, "root"))
    assert store.follow_local_address("1.1.1.1") is None  # not trusted yet
    key = asyncssh.generate_private_key("ssh-ed25519")
    store.approve("local", store.observe("local", key, expected_revision=1), expected_revision=1)
    assert store.follow_local_address("8.8.8.8") is None
    assert store.follow_local_address("1.1.1.1") == "8.8.8.8"
    row = store.get("local")
    assert (row["address"], row["revision"], row["trusted_key"]) == ("1.1.1.1", 1, public_key_text(key))
    assert store.approved("local", expected_revision=1)[0].address == "1.1.1.1"
    event = store.conn.execute("SELECT node_id,kind,details FROM node_report_events").fetchall()
    assert event == [("local", "controller_address_changed", '{"old": "8.8.8.8", "new": "1.1.1.1"}')]
    with pytest.raises(ValueError):
        store.follow_local_address("10.0.0.1/8")


def test_local_public_ipv4_ignores_private_and_failed_routes(monkeypatch):
    from app import ssh as module

    class Probe:
        address = "31.76.230.1"
        def __init__(self, *_): pass
        def __enter__(self): return self
        def __exit__(self, *_): pass
        def connect(self, _):
            if self.address is None:
                raise OSError("unreachable")
        def getsockname(self): return (self.address, 40000)

    monkeypatch.setattr(module.socket, "socket", Probe)
    assert module.local_public_ipv4() == "31.76.230.1"
    Probe.address = "10.0.0.5"
    assert module.local_public_ipv4() is None
    Probe.address = None
    assert module.local_public_ipv4() is None


def test_worker_follow_address_never_raises(trust, caplog):
    from app.worker import follow_address
    store, _, _ = trust
    follow_address(store.conn, detect=lambda: None)
    follow_address(store.conn, detect=lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert "address check failed" in caplog.text

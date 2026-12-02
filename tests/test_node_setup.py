import asyncio
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid

import asyncssh
import pytest

from app.inventory import Inventory, migrate as migrate_inventory
from app.jobs import JobStore, run_once
from app.node_setup import (_perform_setup, approve_setup, enqueue_setup, preview_details,
                            remote_call)
from app.server_inventory import cleanup_credentials
from app.ssh import HostTrust, Target, migrate as migrate_ssh, public_key_text
from app.vault import SecretVault, create_key


def test_setup_preview_and_verified_service_key_are_required(tmp_path):
    async def scenario():
        path = tmp_path / "bot.db"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
            migrate_inventory(db)
            node_id = Inventory(db).add_foreign_node("Foreign")
        store = JobStore(path)
        migrate_ssh(store.conn)
        key_file = tmp_path / "key" / "master.key"
        create_key(key_file)
        vault = SecretVault(tmp_path / "vault", key_file)
        credential = vault.put(node_id, "ssh_bootstrap", {"password": "bootstrap-only-secret"})
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        installed = []
        probe = {"uid": 0, "version": 1, "machine": "machine", "os": {"ID": "debian", "VERSION_ID": "13"},
                 "architecture": "x86_64", "missing_packages": [], "managed_node": None, "managed_fence": 0}

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True
            def password_auth_supported(self):
                return True
            def public_key_auth_supported(self):
                return True
            def validate_password(self, username, password):
                return username == "root" and password == "bootstrap-only-secret"
            def validate_public_key(self, username, key):
                return (username == "amnezia-control" and installed
                        and public_key_text(key) == installed[-1]["payload"]["public_key"])

        async def rpc(connection, request, **kwargs):
            if request["operation"] == "probe":
                return dict(probe)
            if request["operation"] == "bootstrap":
                installed.append(request)
                return {"node_id": node_id, "helper_hash": hashlib.sha256(
                    (Path(__file__).parents[1] / "app/remote_node.py").read_bytes()).hexdigest()}
            return {"version": 1, "node_id": node_id}

        listener = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=[host_key])
        try:
            trust = HostTrust(store.conn)
            trust.configure(node_id, Target("127.0.0.1", listener.get_port(), "root"))
            fingerprint = trust.observe(node_id, host_key, expected_revision=1)
            trust.approve(node_id, fingerprint, expected_revision=1)
            request_id = str(uuid.uuid4())
            job_id = enqueue_setup(store, node_id, credential, request_id=request_id)
            assert enqueue_setup(store, node_id, credential, request_id=request_id) == job_id
            first = store.claim()
            await _perform_setup(store, first, lambda: vault, rpc=rpc)
            assert store.get(job_id)["state"] == "waiting" and installed == []
            details = preview_details(store, job_id)
            assert len(f"srv:apply:{job_id}:{details['confirmation']}") <= 64
            with pytest.raises(ValueError):
                approve_setup(store, job_id, "outdated")
            approve_setup(store, job_id, details["confirmation"])
            # A changed target machine forces a new preview, without mutation.
            probe["machine"] = "replacement-machine"
            second = store.claim()
            await _perform_setup(store, second, lambda: vault, rpc=rpc)
            assert store.get(job_id)["state"] == "waiting" and installed == []
            current = preview_details(store, job_id)
            assert current["confirmation"] != details["confirmation"]
            approve_setup(store, job_id, current["confirmation"])
            # Simulate controller DB restored behind the remote fencing value.
            probe["managed_node"], probe["managed_fence"] = node_id, 1000
            third = store.claim()
            await _perform_setup(store, third, lambda: vault, rpc=rpc)
            assert installed[0]["fence"] > 1000
            ready = store.conn.execute("SELECT * FROM node_services WHERE node_id=?", (node_id,)).fetchone()
            assert ready["state"] == "ready"
            store.finish(job_id, third["lease_token"])
            cleanup_credentials(store, vault)
            assert not vault._path(credential).exists()
            assert vault.get(ready["credential_ref"], node_id=node_id, purpose="ssh_service")
            assert "bootstrap-only-secret" not in " ".join(store.conn.iterdump())
        finally:
            listener.close()
            await listener.wait_closed()
            store.close()
    asyncio.run(scenario())


def test_remote_call_keeps_payload_and_sudo_password_out_of_command(caplog):
    async def scenario():
        host = asyncssh.generate_private_key("ssh-ed25519")
        commands = []
        frames = []
        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return False
        async def handler(process):
            commands.append(process.command)
            raw = await process.stdin.read()
            frames.append(json.loads(raw.splitlines()[-1]))
            process.stdout.write(b'{"ok":true,"result":{"accepted":true}}')
            process.exit(0)
        listener = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=[host],
                                                process_factory=handler, encoding=None)
        try:
            known = ([host.convert_to_public()], [], [])
            async with asyncssh.connect("127.0.0.1", listener.get_port(), username="root", known_hosts=known,
                                        client_keys=[], agent_path=None) as conn:
                result = await remote_call(conn, {"operation": "probe", "sensitive": "private-payload"},
                                           bootstrap=True, sudo=True, password="private-sudo-password")
                assert result == {"accepted": True}
            assert frames == [{"operation": "probe", "sensitive": "private-payload"}]
            assert "private-sudo-password" not in commands[0] and "private-payload" not in commands[0]
        finally:
            listener.close()
            await listener.wait_closed()
    asyncio.run(scenario())
    assert "private-sudo-password" not in caplog.text and "private-payload" not in caplog.text

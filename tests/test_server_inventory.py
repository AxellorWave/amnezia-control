import asyncio
import json
import sqlite3
import os
import subprocess
import sys
import uuid

import asyncssh
import pytest

from app.inventory import Inventory, migrate as migrate_inventory
from app.jobs import JobStore, run_once
from app.server_inventory import (cleanup_credentials, enqueue_inventory, inventory_handler,
                                  summarize)
from app.ssh import HostTrust, INSPECTIONS, Target
from app.vault import SecretVault, create_key


def _database(path):
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        migrate_inventory(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    return node


def test_real_ssh_inventory_waits_for_trust_then_saves_metadata(tmp_path):
    async def scenario():
        path = tmp_path / "bot.db"
        node = _database(path)
        store = JobStore(path)
        key_file = tmp_path / "key" / "master.key"
        create_key(key_file)
        vault = SecretVault(tmp_path / "vault", key_file)
        reference = vault.put(node, "ssh_bootstrap", {"password": "temporary-test-secret"})
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        attempts = []

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                attempts.append(username)
                return password == "temporary-test-secret"

        responses = {
            INSPECTIONS["os"]: 'ID=debian\nVERSION_ID="13"\nPRIVATE=do-not-save-this\n',
            INSPECTIONS["identity"]: "0\n",
            INSPECTIONS["disk"]: "Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/vda 30000000 100 20000000 1% /\n",
            INSPECTIONS["docker"]: '{"Client": {}, "Server": {}, "Secret": "do-not-save-this"}',
            INSPECTIONS["containers"]: json.dumps({"Names": "existing-awg", "Image": "awg:observed",
                "State": "running", "Ports": "123/udp", "Env": "do-not-save-this"}) + "\n",
            INSPECTIONS["addresses"]: '[{"addr_info": [{"local": "8.8.8.8"}, {"local": "10.0.0.1"}]}]',
            INSPECTIONS["routes"]: "[]",
            INSPECTIONS["ports"]: "udp UNCONN 0 0 0.0.0.0:123 0.0.0.0:*\n",
            INSPECTIONS["firewall"]: "{}",
            INSPECTIONS["sudo"]: "",
        }

        async def handler(process):
            process.stdout.write(responses[process.command])
            process.exit(0)

        listener = await asyncssh.create_server(Server, "127.0.0.1", 0,
            server_host_keys=[host_key], process_factory=handler)

        def dispatch():
            worker = JobStore(path)
            try:
                run_once(worker, {"inventory": inventory_handler(lambda: vault)})
                cleanup_credentials(worker, vault)
            finally:
                worker.close()

        try:
            # enqueue_inventory initializes the SSH plan schema, as the bot does at startup.
            from app.ssh import migrate
            migrate(store.conn)
            trust = HostTrust(store.conn)
            trust.configure(node, Target("127.0.0.1", listener.get_port(), "root"))
            request_id = str(uuid.uuid4())
            job = enqueue_inventory(store, node, reference, request_id=request_id)
            assert enqueue_inventory(store, node, reference, request_id=request_id) == job
            await asyncio.to_thread(dispatch)
            assert store.get(job)["state"] == "waiting" and attempts == []
            assert vault.get(reference, node_id=node, purpose="ssh_bootstrap")
            fingerprint = asyncssh.import_public_key(trust.get(node)["candidate_key"]).get_fingerprint("sha256")
            trust.approve(node, fingerprint, expected_revision=1)
            store.resume(job)
            await asyncio.to_thread(dispatch)
            assert store.get(job)["state"] == "succeeded"
            report = json.loads(store.conn.execute("SELECT data FROM node_inventory_reports").fetchone()[0])
            assert report["uid"] == 0
            assert report["os"] == {"ID": "debian", "VERSION_ID": "13"}
            assert report["available_kib"] == 20000000
            assert report["public_ipv4"] == ["8.8.8.8"]
            assert not report["provider_firewall_verified"]
            assert not vault._path(reference).exists()
            dump = " ".join(store.conn.iterdump())
            assert "temporary-test-secret" not in dump and "do-not-save-this" not in dump
        finally:
            listener.close()
            await listener.wait_closed()
            store.close()

    asyncio.run(scenario())


def test_changed_target_cannot_receive_queued_credentials(tmp_path):
    path = tmp_path / "bot.db"
    node = _database(path)
    store = JobStore(path)
    try:
        from app.ssh import migrate
        migrate(store.conn)
        trust = HostTrust(store.conn)
        trust.configure(node, Target("8.8.8.8", 22, "root"))
        job = enqueue_inventory(store, node, str(uuid.uuid4()), request_id=str(uuid.uuid4()))
        trust.configure(node, Target("1.1.1.1", 22, "root"), expected_revision=1)
        # Validation fails before network access or vault lookup.
        def forbidden_vault():
            pytest.fail("credentials were requested for a changed target")
        run_once(store, {"inventory": inventory_handler(forbidden_vault)})
        assert store.get(job)["error_code"] == "validation_failed"
    finally:
        store.close()


def test_failed_checks_are_unknown_instead_of_success():
    results = {name: {"exit_status": 1, "stdout": "", "stderr": "secret error"} for name in INSPECTIONS}
    report = summarize(results)
    assert report["uid"] is None and report["available_kib"] is None
    assert not report["docker_available"] and not any(report["checks"].values())
    assert "secret error" not in json.dumps(report)


def test_worker_starts_without_telegram_credentials(tmp_path):
    path = tmp_path / "bot.db"
    _database(path)
    env = dict(os.environ, DB_PATH=str(path))
    for key in ("BOT_TOKEN", "ADMIN_IDS", "VPN_HOST", "SERVER_VAULT_DIR", "SERVER_VAULT_KEY_FILE"):
        env.pop(key, None)
    result = subprocess.run([sys.executable, "-m", "app.worker", "--once"], env=env,
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_sudo_requires_a_verified_root_identity():
    results = {name: {"exit_status": 1, "stdout": "", "stderr": ""} for name in INSPECTIONS}
    results["identity"] = {"exit_status": 0, "stdout": "1000", "stderr": ""}
    results["sudo_with_password"] = {"exit_status": 0, "stdout": "", "stderr": ""}
    assert not summarize(results)["privileged"]
    results["sudo_with_password"]["stdout"] = "0\n"
    report = summarize(results)
    assert report["privileged"] and report["sudo_with_password"]
    assert not report["passwordless_sudo"]

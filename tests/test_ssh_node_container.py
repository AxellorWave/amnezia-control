"""Real OpenSSH, service account, forced command and sudo in an isolated container."""
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import uuid

import asyncssh
import pytest

from app.inventory import Inventory, migrate as migrate_inventory
from app.jobs import JobStore
from app.node_setup import _perform_setup, approve_setup, preview_details, remote_call
from app.ssh import HostTrust, Target, connect, migrate as migrate_ssh
from app.vault import SecretVault, create_key


@pytest.mark.skipif(os.getenv("RUN_SSH_NODE_TESTS") != "1", reason="isolated real OpenSSH test is opt-in")
def test_real_bootstrap_and_forced_service_command(tmp_path):
    def docker(*args):
        result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=300)
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    image = "ac-ssh-fixture:test"
    docker("build", "-t", image, str(Path(__file__).parent / "fixtures/ssh-node"))
    name = "ac-ssh-" + uuid.uuid4().hex[:12]
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    public = tmp_path / "root.pub"
    public.write_bytes(root_key.export_public_key())
    docker("run", "-d", "--name", name, "-p", "127.0.0.1::22", image)
    try:
        docker("cp", str(public), name + ":/root/.ssh/authorized_keys")
        docker("exec", name, "chown", "root:root", "/root/.ssh/authorized_keys")
        docker("exec", name, "chmod", "600", "/root/.ssh/authorized_keys")
        port = int(json.loads(docker("inspect", name))[0]["NetworkSettings"]["Ports"]["22/tcp"][0]["HostPort"])
        for _ in range(30):
            result = subprocess.run(["docker", "exec", name, "test", "-f", "/etc/ssh/ssh_host_ed25519_key.pub"],
                                    capture_output=True, timeout=5)
            if result.returncode == 0:
                break
            time.sleep(0.1)
        host_key = asyncssh.import_public_key(docker("exec", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"))
        path = tmp_path / "bot.db"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
            migrate_inventory(db)
            node_id = Inventory(db).add_foreign_node("Fixture")
        store = JobStore(path)
        migrate_ssh(store.conn)
        target = Target("127.0.0.1", port, "root")
        trust = HostTrust(store.conn)
        trust.configure(node_id, target)
        fingerprint = trust.observe(node_id, host_key, expected_revision=1)
        trust.approve(node_id, fingerprint, expected_revision=1)
        key_file = tmp_path / "key" / "master.key"
        create_key(key_file)
        vault = SecretVault(tmp_path / "vault", key_file)
        reference = vault.put(node_id, "ssh_bootstrap", {"private_key": root_key.export_private_key().decode()})

        async def scenario():
            from app.node_setup import enqueue_setup
            job_id = enqueue_setup(store, node_id, reference, request_id=str(uuid.uuid4()))
            first = store.claim()
            await _perform_setup(store, first, lambda: vault)
            assert store.get(job_id)["step"] == "approve_setup"
            details = preview_details(store, job_id)
            approve_setup(store, job_id, details["confirmation"])
            job = store.claim()
            await _perform_setup(store, job, lambda: vault)
            ready = store.conn.execute("SELECT * FROM node_services WHERE node_id=?", (node_id,)).fetchone()
            assert ready["state"] == "ready"
            service = vault.get(ready["credential_ref"], node_id=node_id, purpose="ssh_service")
            async with connect(Target("127.0.0.1", port, "amnezia-control"), trust.get(node_id)["trusted_key"], service) as conn:
                # The requested shell command must be ignored by OpenSSH.
                result = await conn.run("touch /tmp/arbitrary-command-ran", input="\n", check=False, timeout=10)
                assert result.exit_status != 0
                request = {"version": 1, "node_id": node_id, "operation_id": str(uuid.uuid4()),
                           "fence": job["fence"], "operation": "status", "payload": {}}
                assert (await remote_call(conn, request))["node_id"] == node_id
                from app.node_resources import validate
                resource = await remote_call(conn, dict(request, operation='resources'))
                assert validate(resource)['memory_total'] > 0
                assert resource['disk_total'] > 0
            assert subprocess.run(["docker", "exec", name, "test", "-e", "/tmp/arbitrary-command-ran"],
                                  capture_output=True, timeout=5).returncode != 0
            store.finish(job_id, job["lease_token"])
        try:
            asyncio.run(scenario())
        except Exception as error:
            logs = subprocess.run(["docker", "logs", "--tail", "30", name], capture_output=True, text=True, timeout=10)
            pytest.fail(type(error).__name__ + ": " + str(error) + "\n" + logs.stdout + logs.stderr, pytrace=False)
        finally:
            store.close()
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)

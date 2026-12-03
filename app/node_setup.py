"""Approved bootstrap plans and restricted service access for managed nodes."""
import asyncio
import base64
import zlib
import hashlib
import json
from pathlib import Path
import shlex
import uuid

import asyncssh

from .jobs import LeaseLost
from .remote_node import HELPER, SERVICE_USER, VERSION, canonical
from .server_inventory import configured_vault
from .ssh import HostKeyChanged, HostTrust, SSHUnavailable, Target, connect, discover_host_key
from .vault import SecretUnavailable


class SetupError(RuntimeError):
    pass


def migrate(conn):
    from .inventory import _transaction
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS node_setup_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
        versions = {row[0] for row in conn.execute("SELECT version FROM node_setup_migrations")}
        if versions - {1}:
            raise RuntimeError("node setup schema is newer than this application")
        if 1 in versions:
            return
        conn.execute("""CREATE TABLE IF NOT EXISTS node_setup_plans (
            id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id),
            target_revision INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('bootstrap','adopt')),
            preview TEXT, approved_hash TEXT, created_at REAL NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS node_services (
            node_id TEXT PRIMARY KEY REFERENCES nodes(id), credential_ref TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','ready')),
            helper_hash TEXT, updated_at REAL NOT NULL)""")
        import time
        conn.execute("INSERT INTO node_setup_migrations VALUES (1, ?)", (time.time(),))


def enqueue_setup(store, node_id, credential_ref, *, request_id, adopt=False):
    migrate(store.conn)
    request_id, credential_ref = str(uuid.UUID(request_id)), str(uuid.UUID(credential_ref))
    plan_id = str(uuid.uuid5(uuid.UUID(request_id), "node-setup"))
    kind = "adopt" if adopt else "bootstrap"
    with store._write():
        host = HostTrust(store.conn).get(node_id)
        if not host:
            raise ValueError("SSH target is not configured")
        previous = store.conn.execute("SELECT * FROM node_setup_plans WHERE id=?", (plan_id,)).fetchone()
        if previous and (previous["node_id"], previous["target_revision"], previous["kind"]) != (node_id, host["revision"], kind):
            raise ValueError("setup request changed")
        store.conn.execute("INSERT OR IGNORE INTO node_setup_plans VALUES (?, ?, ?, ?, NULL, NULL, ?)",
                           (plan_id, node_id, host["revision"], kind, store.clock()))
    return store.enqueue(node_id, kind, request_id=request_id, max_attempts=10,
                         parameters={"credential_ref": credential_ref, "plan_ref": plan_id})


def _plan(store, job):
    params = json.loads(job["parameters"])
    plan = store.conn.execute("SELECT * FROM node_setup_plans WHERE id=?", (params.get("plan_ref"),)).fetchone()
    host = HostTrust(store.conn).get(job["node_id"])
    if not plan or plan["node_id"] != job["node_id"] or not host or host["revision"] != plan["target_revision"]:
        raise ValueError("setup target changed")
    return plan, host


def preview_details(store, job_id):
    job = store.get(job_id)
    if not job or job["operation"] not in ("bootstrap", "adopt") or job["state"] != "waiting" or job["step"] != "approve_setup":
        raise ValueError("setup is not awaiting approval")
    plan, host = _plan(store, job)
    preview = json.loads(plan["preview"])
    return dict(preview, confirmation=hashlib.sha256(canonical(preview)).hexdigest()[:16],
                address=host["address"], port=host["port"], username=host["username"])


def approve_setup(store, job_id, confirmation):
    with store._write():
        details = preview_details(store, job_id)
        if details["confirmation"] != confirmation:
            raise ValueError("setup preview changed")
        job = store.get(job_id)
        plan, _ = _plan(store, job)
        store.conn.execute("UPDATE node_setup_plans SET approved_hash=? WHERE id=?", (confirmation, plan["id"]))
        store.conn.execute("UPDATE server_jobs SET state='queued', available_at=?, updated_at=? WHERE id=?",
                           (store.clock(), store.clock(), job_id))
        store._event(job_id, "setup_approved", store.clock())


async def remote_call(connection, request, *, bootstrap=False, sudo=False, password=None, tick=None):
    """Only application source appears in the command; sensitive data is stdin."""
    if bootstrap:
        source = (Path(__file__).parent / "remote_node.py").read_bytes()
        code = "import base64,zlib;__managed_source__=zlib.decompress(base64.b64decode(" + repr(base64.b64encode(zlib.compress(source))) + "));exec(compile(__managed_source__,'<managed-node>','exec'))"
        command = "/usr/bin/python3 -c " + shlex.quote(code)
    else:
        command = "/usr/bin/python3 " + HELPER + " --stdio"
    if sudo:
        command = ("sudo -S -p '' -- " if password else "sudo -n -- ") + command
    if password is not None and (not isinstance(password, str) or any(c in password for c in "\r\n\x00")):
        raise ValueError("sudo password must be a single line")
    payload = (password + "\n" if sudo and password else "").encode() + canonical(request) + b"\n"
    process = await connection.create_process(command, encoding=None)
    async def read_bounded(stream):
        chunks, total = [], 0
        while True:
            data = await stream.read(8192)
            if not data:
                return b"".join(chunks)
            total += len(data)
            if total > 128 * 1024:
                raise SetupError("output_limit")
            chunks.append(data)
    async def renew():
        while True:
            await asyncio.sleep(10)
            if tick:
                tick()
    renewal = asyncio.create_task(renew())
    try:
        process.stdin.write(payload)
        await process.stdin.drain()
        process.stdin.write_eof()
        async with asyncio.timeout(1200):
            stdout = asyncio.create_task(read_bounded(process.stdout))
            stderr = asyncio.create_task(read_bounded(process.stderr))
            gathering = asyncio.gather(stdout, stderr)
            done, _ = await asyncio.wait((gathering, renewal), return_when=asyncio.FIRST_COMPLETED)
            if renewal in done:
                await renewal  # Propagate lost ownership before further steps.
            output, _ = await gathering
            await process.wait_closed()
            result = json.loads(output)
            if not result.get("ok"):
                raise SetupError(result.get("error") if result.get("error") in SAFE_ERRORS else "node_operation_failed")
            if process.exit_status != 0:
                raise SetupError("node_operation_failed")
            return result["result"]
    finally:
        renewal.cancel()
        await asyncio.gather(renewal, return_exceptions=True)
        collecting = locals().get("gathering")
        if collecting:
            if not collecting.done():
                collecting.cancel()
            await asyncio.gather(collecting, return_exceptions=True)
        for task in (locals().get("stdout"), locals().get("stderr")):
            if task and not task.done():
                task.cancel()
        await asyncio.gather(*(task for task in (locals().get("stdout"), locals().get("stderr")) if task), return_exceptions=True)
        process.close()


SAFE_ERRORS = {"node_busy", "unsupported_platform", "platform_requirements", "machine_changed",
               "service_account_conflict", "sudoers_conflict", "stale_operation", "command_failed",
               "foreign_container_conflict", "existing_link_config_mismatch", "node_identity_mismatch",
               "compatible_link_not_found", "foreign_interface_conflict", "node_operation_failed",
               "bootstrap_required", "invalid_purge", "purge_preview_changed", "invalid_release", "invalid_alerts", "link_health_missing"}


async def _perform_setup(store, job, vault_factory, rpc=remote_call):
    plan, host = _plan(store, job)
    trust = HostTrust(store.conn, clock=store.clock)
    target = Target(host["address"], host["port"], host["username"])
    if not host["trusted_key"]:
        key = await discover_host_key(target)
        store.checkpoint(job["id"], job["lease_token"], step="verify_host_key", progress=5)
        trust.observe(job["node_id"], key, expected_revision=plan["target_revision"])
        store.wait_for_approval(job["id"], job["lease_token"])
        return
    vault = vault_factory()
    credentials = vault.get(json.loads(job["parameters"])["credential_ref"], node_id=job["node_id"], purpose="ssh_bootstrap")
    service = store.conn.execute("SELECT * FROM node_services WHERE node_id=?", (job["node_id"],)).fetchone()
    if not service:
        key = asyncssh.generate_private_key("ssh-ed25519")
        reference = vault.put(job["node_id"], "ssh_service", {"private_key": key.export_private_key().decode()}, ttl=None)
        with store._write():
            store._owned(job["id"], job["lease_token"], store.clock())
            store.conn.execute("INSERT INTO node_services VALUES (?, ?, 'pending', NULL, ?)", (job["node_id"], reference, store.clock()))
        service = store.conn.execute("SELECT * FROM node_services WHERE node_id=?", (job["node_id"],)).fetchone()
    service_credentials = vault.get(service["credential_ref"], node_id=job["node_id"], purpose="ssh_service")
    key = asyncssh.import_private_key(service_credentials["private_key"])
    public = " ".join(key.export_public_key().decode().split()[:2])
    stage = ["inspect_setup", 20]
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step=stage[0], progress=max(job["progress"], stage[1]))
    tick()
    async with connect(target, host["trusted_key"], credentials) as connection:
        probe = await rpc(connection, {"operation": "probe"}, bootstrap=True, tick=tick)
        elevate = probe["uid"] != 0
        if elevate:
            probe = await rpc(connection, {"operation": "probe"}, bootstrap=True, sudo=True,
                              password=credentials.get("sudo_password"), tick=tick)
        if probe["uid"] != 0 or probe["version"] != VERSION:
            raise SetupError("root_privileges_required")
        if plan["kind"] == "adopt" and probe.get("managed_node") != job["node_id"]:
            raise SetupError("compatible_link_not_found")
        if probe.get("managed_node") not in (None, job["node_id"]):
            raise SetupError("node_identity_mismatch")
        if type(probe.get("managed_fence", 0)) is not int:
            raise SetupError("node_identity_mismatch")
        if probe.get("managed_fence", 0) >= job["fence"]:
            with store._write():
                store._owned(job["id"], job["lease_token"], store.clock())
                value = max(probe["managed_fence"], store.conn.execute("SELECT value FROM node_fences WHERE node_id=?",
                            (job["node_id"],)).fetchone()[0]) + 1
                store.conn.execute("UPDATE node_fences SET value=? WHERE node_id=?", (value, job["node_id"]))
                store.conn.execute("UPDATE server_jobs SET fence=? WHERE id=?", (value, job["id"]))
                job["fence"] = value
        preview = {"machine": probe["machine"], "os": probe["os"], "architecture": probe["architecture"],
                   "missing_packages": probe["missing_packages"], "service_fingerprint": key.get_fingerprint("sha256"),
                   "kind": plan["kind"], "version": VERSION,
                   "helper_hash": hashlib.sha256((Path(__file__).parent / "remote_node.py").read_bytes()).hexdigest()}
        preview_hash = hashlib.sha256(canonical(preview)).hexdigest()[:16]
        if plan["approved_hash"] != preview_hash:
            with store._write():
                store._owned(job["id"], job["lease_token"], store.clock())
                store.conn.execute("UPDATE node_setup_plans SET preview=?, approved_hash=NULL WHERE id=?",
                                   (json.dumps(preview), plan["id"]))
            store.checkpoint(job["id"], job["lease_token"], step="approve_setup", progress=30)
            store.wait_for_approval(job["id"], job["lease_token"])
            return
        request = {"version": VERSION, "node_id": job["node_id"],
                   "operation_id": str(uuid.uuid5(uuid.UUID(job["id"]), "bootstrap")),
                   "fence": job["fence"], "operation": "bootstrap",
                   "payload": {"public_key": public, "machine": probe["machine"], "install_packages": plan["kind"] == "bootstrap"}}
        stage[:] = ["install_executor", 60]
        tick()
        result = await rpc(connection, request, bootstrap=True, sudo=elevate,
                           password=credentials.get("sudo_password"), tick=tick)
        if result.get("node_id") != job["node_id"] or result.get("helper_hash") != preview["helper_hash"]:
            raise SetupError("node_identity_mismatch")
    service_target = Target(target.address, target.port, SERVICE_USER)
    stage[:] = ["verify_service_access", 90]
    tick()
    async with connect(service_target, host["trusted_key"], service_credentials) as connection:
        status = await rpc(connection, dict(request, operation="status", payload={}), tick=tick)
        if status["node_id"] != job["node_id"] or status["version"] != VERSION:
            raise SetupError("node_identity_mismatch")
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        _plan(store, job)
        store.conn.execute("UPDATE node_services SET state='ready', helper_hash=?, updated_at=? WHERE node_id=?",
                           (result["helper_hash"], store.clock(), job["node_id"]))


def setup_handler(vault_factory=configured_vault):
    def handle(store, job):
        from .node_agent_setup import migrate as migrate_agent, agent_handler
        migrate_agent(store.conn)
        plan_id = json.loads(job["parameters"]).get("plan_ref")
        if store.conn.execute("SELECT 1 FROM node_agent_plans WHERE id=?", (plan_id,)).fetchone():
            return agent_handler(vault_factory)(store, job)
        try:
            asyncio.run(_perform_setup(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SetupError as error:
            codes = {"unsupported_platform": "unsupported_platform", "root_privileges_required": "root_privileges_required",
                     "compatible_link_not_found": "compatible_installation_required", "node_identity_mismatch": "node_identity_mismatch",
                     "node_busy": "node_busy"}
            store.finish(job["id"], job["lease_token"], error_code=codes.get(str(error), "node_setup_failed"))
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable")
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

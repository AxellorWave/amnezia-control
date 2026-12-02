"""Read-only connection checks through the existing durable worker."""
import asyncio
import json
import uuid

from .inventory import _transaction
from .link_setup import _desired
from .node_setup import remote_call, SetupError
from .remote_node import VERSION, SERVICE_USER, LINK_SETUP_CAPABILITY
from .server_inventory import configured_vault, inventory_handler
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vault import SecretUnavailable


def migrate(conn):
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS link_check_plans (
            id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id), desired TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS link_check_results (
            job_id TEXT PRIMARY KEY REFERENCES server_jobs(id), node_id TEXT NOT NULL REFERENCES nodes(id),
            paths TEXT NOT NULL, exit_state TEXT NOT NULL, checked_at REAL NOT NULL)""")


def enqueue_check(store, node_id, *, request_id):
    migrate(store.conn)
    node_id, request_id = str(uuid.UUID(node_id)), str(uuid.UUID(request_id))
    gateway = store.conn.execute("SELECT parameters FROM gateway_state WHERE singleton=1 AND node_id=?", (node_id,)).fetchone()
    if not gateway:
        raise ValueError("connection is not configured")
    desired = _desired(store.conn, node_id, json.loads(gateway[0])["parameters"])
    identifier = str(uuid.uuid5(uuid.UUID(request_id), "check-links"))
    with store._write():
        store.conn.execute("INSERT OR IGNORE INTO link_check_plans VALUES (?,?,?)", (identifier, node_id, json.dumps(desired, sort_keys=True)))
        previous = store.conn.execute("SELECT desired FROM link_check_plans WHERE id=?", (identifier,)).fetchone()
        if json.loads(previous[0]) != desired:
            raise ValueError("check target changed")
    job_id = store.enqueue(node_id, "inventory", request_id=request_id, parameters={"plan_ref": identifier})
    with store._write():
        store.conn.execute("UPDATE server_jobs SET step='check_connection' WHERE id=? AND step='pending' AND state='queued'", (job_id,))
    return job_id


async def _perform(store, job, vault_factory):
    plan = store.conn.execute("SELECT desired FROM link_check_plans WHERE id=? AND node_id=?",
                              (json.loads(job["parameters"])["plan_ref"], job["node_id"])).fetchone()
    if not plan:
        raise ValueError("unknown check")
    desired = json.loads(plan[0])
    if desired != _desired(store.conn, job["node_id"], desired["parameters"]):
        raise ValueError("connection changed")
    vault = vault_factory()
    host = HostTrust(store.conn).get("local")
    service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    secret = vault.get(service[0], node_id="local", purpose="ssh_service")
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step="check_connection", progress=30)
    async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
        request = {"version": VERSION, "node_id": "local", "operation_id": str(uuid.uuid4()),
                   "fence": max(1, job["fence"]), "operation": "status", "payload": {}}
        status = await remote_call(connection, request, tick=tick)
        if (status.get("node_id") != "local" or status.get("version") != VERSION
                or LINK_SETUP_CAPABILITY not in status.get("capabilities", [])):
            raise SetupError("node_update_required")
        paths = {}
        for role in ("link_a", "link_b"):
            result = await remote_call(connection, dict(request, operation="probe_link", payload={"role": role}), tick=tick)
            paths[role] = result.get("healthy") is True
        exit_state = "unknown"
        try:
            proof = await remote_call(connection, dict(request, operation="probe_bot_egress", payload={}), tick=tick)
            exit_state = "verified" if proof.get("address") == desired["endpoints"]["exit"]["address"] else "mismatch"
        except SetupError:
            pass  # An external probe error is not proof of a blocked VPN path.
    if desired != _desired(store.conn, job["node_id"], desired["parameters"]):
        raise ValueError("connection changed during check")
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        store.conn.execute("INSERT OR REPLACE INTO link_check_results VALUES (?,?,?,?,?)",
                           (job["id"], job["node_id"], json.dumps(paths), exit_state, store.clock()))


def inventory_dispatch(vault_factory=configured_vault):
    legacy = inventory_handler(vault_factory)
    def handle(store, job):
        migrate(store.conn)
        reference = json.loads(job["parameters"]).get("plan_ref")
        if not store.conn.execute("SELECT 1 FROM link_check_plans WHERE id=?", (reference,)).fetchone():
            return legacy(store, job)
        try:
            asyncio.run(_perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable")
        except SetupError:
            store.finish(job["id"], job["lease_token"], error_code="verification_failed")
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

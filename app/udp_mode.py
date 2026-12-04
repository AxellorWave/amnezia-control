"""UDP path of the service links: Hysteria2, UDP inside VLESS, or automatic.

The choice is a preference of the controller host's executor. The routing
watchdog applies it every minute; this job applies it at once.
"""
import asyncio
import json
import uuid

from .inventory import _transaction
from .node_setup import remote_call, SetupError
from .remote_node import HY2_CAPABILITY, SERVICE_USER, UDP_MODES, VERSION
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vault import SecretUnavailable


def migrate(conn):
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS udp_mode_plans (
            id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id), mode TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS udp_mode_results (
            job_id TEXT PRIMARY KEY REFERENCES server_jobs(id), mode TEXT NOT NULL, paths TEXT NOT NULL)""")


def enqueue_udp_mode(store, node_id, mode, *, request_id):
    if mode not in UDP_MODES:
        raise ValueError("invalid udp mode")
    migrate(store.conn)
    node_id, request_id = str(uuid.UUID(node_id)), str(uuid.UUID(request_id))
    identifier = str(uuid.uuid5(uuid.UUID(request_id), "udp-mode"))
    with store._write():
        store.conn.execute("INSERT OR IGNORE INTO udp_mode_plans VALUES (?,?,?)", (identifier, node_id, mode))
    job_id = store.enqueue(node_id, "inventory", request_id=request_id, parameters={"plan_ref": identifier})
    with store._write():
        store.conn.execute("UPDATE server_jobs SET step='set_udp_mode' WHERE id=? AND step='pending' AND state='queued'", (job_id,))
    return job_id


async def _perform(store, job, mode, vault_factory):
    vault = vault_factory()
    host = HostTrust(store.conn).get("local")
    service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    if not host or not service:
        raise SetupError("service_access_unavailable")
    secret = vault.get(service[0], node_id="local", purpose="ssh_service")

    def tick():
        store.checkpoint(job["id"], job["lease_token"], step="set_udp_mode", progress=40)
    async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
        request = {"version": VERSION, "node_id": "local", "operation_id": str(uuid.uuid4()),
                   "fence": max(1, job["fence"]), "operation": "status", "payload": {}}
        status = await remote_call(connection, request, tick=tick)
        if status.get("node_id") != "local" or HY2_CAPABILITY not in status.get("capabilities", []):
            raise SetupError("node_update_required")
        result = await remote_call(connection, dict(request, operation="set_udp_mode", payload={"mode": mode}), tick=tick)
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        store.conn.execute("INSERT OR REPLACE INTO udp_mode_results VALUES (?,?,?)",
                           (job["id"], result["mode"], json.dumps(result.get("paths", {}), sort_keys=True)))


def inventory_dispatch(previous):
    """Handle UDP mode jobs; every other inventory job goes to `previous`."""
    def handle(store, job):
        migrate(store.conn)
        reference = json.loads(job["parameters"]).get("plan_ref")
        plan = store.conn.execute("SELECT mode FROM udp_mode_plans WHERE id=?", (reference,)).fetchone()
        if not plan:
            return previous(store, job)
        try:
            asyncio.run(_perform(store, job, plan[0], configured_vault))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable")
        except SetupError as error:
            store.finish(job["id"], job["lease_token"],
                         error_code="node_update_required" if str(error) == "node_update_required" else "verification_failed")
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

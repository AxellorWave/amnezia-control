"""Approved controller-only egress, independent of user service lists."""
import asyncio
import hashlib
import json
import uuid

from .inventory import _transaction
from .link_setup import _desired, desired_links
from .node_setup import remote_call, SetupError
from .remote_node import BOT_EGRESS_CAPABILITY, VERSION, SERVICE_USER, canonical
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vault import SecretUnavailable


def migrate(conn):
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS bot_egress_plans (
            id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id),
            desired TEXT NOT NULL, approved_hash TEXT, checked_at REAL)""")


def _snapshot(conn, node_id, active):
    gateway = conn.execute("SELECT parameters FROM gateway_state WHERE singleton=1 AND node_id=?", (node_id,)).fetchone()
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name='vless_gateways'").fetchone():
        vless = conn.execute("SELECT desired FROM vless_gateways WHERE node_id=? AND state='active'", (node_id,)).fetchone()
        if vless:
            gateway = vless
    if not gateway:
        raise ValueError("configured service links are required")
    parameters = json.loads(gateway[0])["parameters"]
    desired = _desired(conn, node_id, parameters)
    roles = desired_links(desired)
    if active not in roles:
        raise ValueError("this link is not used by the address mode")
    configured = conn.execute("SELECT role FROM gateway_links WHERE node_id=? AND state IN ('configured','transport_verified')", (node_id,)).fetchall()
    if {row[0] for row in configured} != set(roles):
        raise ValueError("every link must be configured")
    return dict(desired, active=active)


def enqueue_egress(store, node_id, *, request_id, active="link_a"):
    migrate(store.conn)
    node_id, request_id = str(uuid.UUID(node_id)), str(uuid.UUID(request_id))
    desired = _snapshot(store.conn, node_id, active)
    plan_id = str(uuid.uuid5(uuid.UUID(request_id), "bot-egress"))
    with store._write():
        store.conn.execute("INSERT OR IGNORE INTO bot_egress_plans VALUES (?,?,?,NULL,NULL)",
                           (plan_id, node_id, json.dumps(desired, sort_keys=True)))
        previous = store.conn.execute("SELECT desired FROM bot_egress_plans WHERE id=?", (plan_id,)).fetchone()
        if json.loads(previous[0]) != desired:
            raise ValueError("egress plan changed")
    return store.enqueue(node_id, "apply_routes", request_id=request_id, parameters={"plan_ref": plan_id})


def _plan(store, job):
    plan = store.conn.execute("SELECT * FROM bot_egress_plans WHERE id=?", (json.loads(job["parameters"])["plan_ref"],)).fetchone()
    if not plan or plan["node_id"] != job["node_id"]:
        raise ValueError("unknown egress plan")
    desired = json.loads(plan["desired"])
    if desired != _snapshot(store.conn, job["node_id"], desired["active"]):
        raise ValueError("egress target changed")
    return plan, desired


def preview_details(store, job_id):
    job = store.get(job_id)
    if not job or job["operation"] != "apply_routes" or job["state"] != "waiting" or job["step"] != "approve_bot_egress":
        raise ValueError("egress is not awaiting approval")
    _, desired = _plan(store, job)
    return dict(desired, confirmation=hashlib.sha256(canonical(desired)).hexdigest()[:16])


def approve_egress(store, job_id, confirmation):
    with store._write():
        preview = preview_details(store, job_id)
        if confirmation != preview["confirmation"]:
            raise ValueError("egress preview changed")
        job = store.get(job_id)
        plan, _ = _plan(store, job)
        store.conn.execute("UPDATE bot_egress_plans SET approved_hash=? WHERE id=?", (confirmation, plan["id"]))
        store.conn.execute("UPDATE server_jobs SET state='queued',available_at=?,updated_at=? WHERE id=?", (store.clock(), store.clock(), job_id))
        store._event(job_id, "egress_approved", store.clock())


async def _perform(store, job, vault_factory):
    plan, desired = _plan(store, job)
    vault = vault_factory()
    stage = ["inspect_bot_egress", 10]
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step=stage[0], progress=max(job["progress"], stage[1]))
    async def call(logical, operation, payload, *, mutation=False):
        tick()
        host = HostTrust(store.conn).get(logical)
        service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id=? AND state='ready'", (logical,)).fetchone()
        if not host or not service or host["revision"] != desired["hosts"][logical]:
            raise ValueError("executor changed")
        secret = vault.get(service[0], node_id=logical, purpose="ssh_service")
        request = {"version": VERSION, "node_id": logical,
                   "operation_id": str(uuid.uuid5(uuid.UUID(job["id"]), logical + operation + str(job["attempts"]))),
                   "fence": max(1, job["fence"]), "operation": "status", "payload": {}}
        async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
            status = await remote_call(connection, request, tick=tick)
            if status.get("node_id") != logical or status.get("version") != VERSION:
                raise SetupError("node_identity_mismatch")
            if BOT_EGRESS_CAPABILITY not in status.get("capabilities", []):
                raise SetupError("node_update_required")
            if operation == "status":
                return status
            if mutation:
                with store._write():
                    store._owned(job["id"], job["lease_token"], store.clock())
                    previous = store.conn.execute("SELECT value FROM node_fences WHERE node_id=?", (logical,)).fetchone()
                    fence = max(status["fence"], previous[0] if previous else 0) + 1
                    store.conn.execute("INSERT INTO node_fences VALUES (?,?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value", (logical, fence))
                    request["fence"] = fence
            return await remote_call(connection, dict(request, operation=operation, payload=payload), tick=tick)
    from .vless_links import active_transport
    targets = ("local",) if active_transport(store.conn, job["node_id"]) == "vless" else (job["node_id"], "local")
    for logical in targets:
        await call(logical, "status", {})
    if plan["approved_hash"] != hashlib.sha256(canonical(desired)).hexdigest()[:16]:
        store.checkpoint(job["id"], job["lease_token"], step="approve_bot_egress", progress=20)
        store.wait_for_approval(job["id"], job["lease_token"])
        return
    stage[:] = ["check_selected_link", 35]
    selected = await call("local", "probe_link", {"role": desired["active"]})
    if selected.get("healthy") is not True:
        raise SetupError("selected_link_unavailable")
    stage[:] = ["configure_bot_egress", 50]
    policy = {role: entry["address"] for role, entry in desired["endpoints"].items()}
    policy["active"] = desired["active"]
    if "address_mode" in desired:
        policy["address_mode"] = desired["address_mode"]
    for logical in targets:
        await call(logical, "configure_bot_egress", policy, mutation=True)
    stage[:] = ["verify_bot_egress", 80]
    proof = await call("local", "probe_bot_egress", {})
    if proof.get("address") != policy["exit"]:
        raise SetupError("verification_failed")
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        store.conn.execute("UPDATE bot_egress_plans SET checked_at=? WHERE id=?", (store.clock(), plan["id"]))


def egress_handler(vault_factory=configured_vault):
    def handle(store, job):
        try:
            asyncio.run(_perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable", retry=True)
        except SetupError as error:
            code = str(error) if str(error) in ("node_update_required", "verification_failed", "selected_link_unavailable") else "egress_setup_failed"
            store.finish(job["id"], job["lease_token"], error_code=code)
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

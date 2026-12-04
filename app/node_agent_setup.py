"""Enroll/revoke node agents over already verified, restricted service SSH."""
import asyncio
import json
import time
import urllib.parse
import uuid

from .inventory import _transaction, address_mode
from .node_pki import issue_agent
from .node_reports import migrate as migrate_reports
from .node_setup import remote_call, SetupError
from .remote_node import VERSION, SERVICE_USER, REPORT_SOURCE_CAPABILITY
from .server_inventory import configured_vault
from .ssh import HostKeyChanged, HostTrust, Target, connect, SSHUnavailable
from .vault import SecretUnavailable


def _reporting_exit(conn, node_id):
    endpoint = conn.execute("SELECT address FROM node_endpoints WHERE node_id=? AND role='exit'", (node_id,)).fetchone()
    if not endpoint:
        raise ValueError("configure the protected EXIT before agent enrollment")
    return endpoint[0]


def migrate(conn):
    migrate_reports(conn)
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS node_agent_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
        versions = {row[0] for row in conn.execute("SELECT version FROM node_agent_migrations")}
        if versions - {1}:
            raise RuntimeError("node agent schema is newer than this application")
        if 1 in versions:
            return
        conn.execute("""CREATE TABLE IF NOT EXISTS node_agent_plans (
            id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
            target_revision INTEGER NOT NULL, url TEXT NOT NULL,
            identity_ref TEXT NOT NULL, created_at REAL NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS node_agent_deployments (
            node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id), url TEXT NOT NULL,
            identity_ref TEXT NOT NULL, verified_at REAL)""")
        conn.execute("INSERT INTO node_agent_migrations VALUES (1, ?)", (time.time(),))


def enqueue_agent(store, vault, node_id, url, *, request_id):
    migrate(store.conn)
    request_id = str(uuid.UUID(request_id))
    plan_id = str(uuid.uuid5(uuid.UUID(request_id), "node-agent"))
    parsed = urllib.parse.urlsplit(url)
    authority = store.conn.execute("SELECT hostname FROM controller_identity WHERE singleton=1").fetchone()
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or not authority or parsed.hostname != authority[0]):
        raise ValueError("agent URL must match the initialized controller TLS hostname")
    _ = parsed.port  # Validate the optional numeric port before creating an identity.
    host = HostTrust(store.conn).get(node_id)
    service = store.conn.execute("SELECT * FROM node_services WHERE node_id=?", (node_id,)).fetchone()
    if not host or not host["trusted_key"] or not service or service["state"] != "ready":
        raise ValueError("verified service SSH access is required")
    _reporting_exit(store.conn, node_id)
    previous = store.conn.execute("SELECT * FROM node_agent_plans WHERE id=?", (plan_id,)).fetchone()
    if previous:
        if (previous["node_id"], previous["target_revision"], previous["url"]) != (node_id, host["revision"], url):
            raise ValueError("agent enrollment request changed")
    else:
        running = store.conn.execute("""SELECT j.id,p.url,p.target_revision FROM server_jobs j
            JOIN node_agent_plans p ON p.id=json_extract(j.parameters,'$.plan_ref')
            WHERE j.node_id=? AND j.state IN ('queued','running','waiting') ORDER BY j.created_at LIMIT 1""",
                                     (node_id,)).fetchone()
        if running:
            if (running["url"], running["target_revision"]) != (url, host["revision"]):
                raise ValueError("a different agent enrollment is already pending")
            return running["id"]
        reference, _ = issue_agent(store.conn, vault, node_id)
        with store._write():
            store.conn.execute("INSERT INTO node_agent_plans VALUES (?, ?, ?, ?, ?, ?)",
                               (plan_id, node_id, host["revision"], url, reference, store.clock()))
    return store.enqueue(node_id, "bootstrap", request_id=request_id, parameters={"plan_ref": plan_id}, max_attempts=3)


async def _perform(store, job, vault_factory):
    plan_id = json.loads(job["parameters"])["plan_ref"]
    plan = store.conn.execute("SELECT * FROM node_agent_plans WHERE id=?", (plan_id,)).fetchone()
    host = HostTrust(store.conn).get(job["node_id"])
    if not plan or plan["node_id"] != job["node_id"] or not host or plan["target_revision"] != host["revision"] or not host["trusted_key"]:
        raise ValueError("agent SSH target changed")
    service = store.conn.execute("SELECT * FROM node_services WHERE node_id=? AND state='ready'", (job["node_id"],)).fetchone()
    if not service:
        raise ValueError("service SSH unavailable")
    protected_exit = _reporting_exit(store.conn, job["node_id"])
    vault = vault_factory()
    certificate = store.conn.execute("SELECT state FROM node_certificates WHERE id=?", (plan["identity_ref"],)).fetchone()
    if not certificate or certificate[0] == "revoked":
        raise ValueError("agent enrollment was revoked")
    credentials = vault.get(service["credential_ref"], node_id=job["node_id"], purpose="ssh_service")
    identity = vault.get(plan["identity_ref"], node_id=job["node_id"], purpose="agent_identity")
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step="configure_node_agent", progress=50)
    tick()
    request = {"version": VERSION, "node_id": job["node_id"], "operation_id": job["id"],
               "fence": job["fence"], "operation": "status", "payload": {}}
    async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], credentials) as connection:
        status = await remote_call(connection, request, tick=tick)
        if status["node_id"] != job["node_id"]:
            raise SetupError("node_identity_mismatch")
        capabilities = status.get("capabilities")
        if status.get("version") != VERSION or not isinstance(capabilities, list) or REPORT_SOURCE_CAPABILITY not in capabilities:
            raise SetupError("node_update_required")
        if status["fence"] >= job["fence"]:
            with store._write():
                store._owned(job["id"], job["lease_token"], store.clock())
                value = max(status["fence"], store.conn.execute("SELECT value FROM node_fences WHERE node_id=?", (job["node_id"],)).fetchone()[0]) + 1
                store.conn.execute("UPDATE node_fences SET value=? WHERE node_id=?", (value, job["node_id"]))
                store.conn.execute("UPDATE server_jobs SET fence=? WHERE id=?", (value, job["id"]))
                request["fence"] = value
        payload = dict(identity, url=plan["url"], protected_exit=protected_exit)
        mode = address_mode(store.conn, job["node_id"])
        if mode != "three":
            payload["address_mode"] = mode  # A shared EXIT is also the reporting source.
        await remote_call(connection, dict(request, operation="configure_agent", payload=payload), tick=tick)
    deadline = asyncio.get_running_loop().time() + 45
    while True:
        store.checkpoint(job["id"], job["lease_token"], step="verify_node_agent", progress=90)
        certificate = store.conn.execute("SELECT state FROM node_certificates WHERE id=?", (plan["identity_ref"],)).fetchone()
        if certificate and certificate[0] == "active":
            break
        if asyncio.get_running_loop().time() >= deadline:
            raise SetupError("agent_connection_unverified")
        await asyncio.sleep(2)
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        store.conn.execute("""INSERT INTO node_agent_deployments VALUES (?, ?, ?, ?) ON CONFLICT(node_id)
            DO UPDATE SET url=excluded.url,identity_ref=excluded.identity_ref,verified_at=excluded.verified_at""",
                           (job["node_id"], plan["url"], plan["identity_ref"], store.clock()))


def agent_handler(vault_factory=configured_vault):
    def handle(store, job):
        try:
            asyncio.run(_perform(store, job, vault_factory))
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SetupError as error:
            code = "node_update_required" if str(error) == "node_update_required" else "agent_connection_unverified"
            store.finish(job["id"], job["lease_token"], error_code=code, retry=code != "node_update_required")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="agent_connection_unverified", retry=True)
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle


def revoke_agent(conn, node_id):
    with _transaction(conn):
        conn.execute("UPDATE node_certificates SET state='revoked' WHERE node_id=?", (node_id,))
        conn.execute("""UPDATE server_jobs SET state='cancelled',updated_at=? WHERE node_id=?
            AND state='queued' AND json_extract(parameters,'$.plan_ref') IN
            (SELECT id FROM node_agent_plans WHERE node_id=?)""", (time.time(), node_id, node_id))
        conn.execute("INSERT INTO node_report_events VALUES (?, ?, 'agent_revoked', '{}', ?, 0)",
                     (str(uuid.uuid4()), node_id, time.time()))


def schedule_rotations(store, vault):
    # Idempotent request IDs prevent duplicate rotation jobs after restarts.
    rows = store.conn.execute("""SELECT d.node_id,d.url,c.id FROM node_agent_deployments d
        JOIN node_certificates c ON c.id=d.identity_ref WHERE c.state='active' AND c.expires_at<?""",
                              (store.clock() + 7 * 86400,)).fetchall()
    for row in rows:
        request = str(uuid.uuid5(uuid.UUID(row["id"]), "rotate-agent"))
        # A transient outage must not permanently stop rotation after the bounded
        # retries of one job. Start a fresh request after an hour, never per tick.
        previous = store.conn.execute("SELECT state,updated_at FROM server_jobs WHERE request_id=?", (request,)).fetchone()
        if previous and previous[0] in ("failed", "cancelled"):
            if store.clock() - previous[1] < 3600:
                continue
            request = str(uuid.uuid5(uuid.UUID(row["id"]), "rotate-agent:" + str(int(store.clock() // 3600))))
        enqueue_agent(store, vault, row["node_id"], row["url"], request_id=request)

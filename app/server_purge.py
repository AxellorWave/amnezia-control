"""Preview and remove everything this project installed on a managed host.

The node helper computes the removal list itself from fixed names and verified
ownership markers; this side only relays a preview and a confirmation token
that binds the purge to exactly that list. Calls use the restricted service SSH
channel, so the controller host ("local") and a foreign node share one path.
"""
import asyncio
import re
import uuid

from .inventory import _transaction, not_retired
from .node_setup import remote_call, SetupError
from .remote_node import PURGE_CAPABILITY, SERVICE_USER, VERSION
from .ssh import HostTrust, Target, connect

# Compose-managed controller parts. The helper never touches these; the shell
# menu removes them (they hold the database, vault and TLS material).
CONTROLLER_COMPOSE_PARTS = {
    "compose_services": ["bot (container amnezia-bot)", "worker", "node-controller"],
    "image": "amnezia-control:local",
    "directories": ["INSTALL_DIR (default /opt/amnezia-bot)",
                    "CASCADE_PRIVATE_ROOT (default /var/lib/amnezia-control/controller)"],
}


class PurgeError(RuntimeError):
    pass


def foreign_node(conn, node_id=None):
    """The requested foreign node, or the only current one with service access.

    A node retired by a replacement is used only when named explicitly.
    """
    if node_id is not None:
        node_id = str(uuid.UUID(node_id))
        row = conn.execute("SELECT id FROM nodes WHERE id=? AND kind='foreign'", (node_id,)).fetchone()
        if not row:
            raise PurgeError("unknown_foreign_node")
        return node_id
    rows = conn.execute("""SELECT n.id FROM nodes n JOIN node_services s ON s.node_id=n.id
        WHERE n.kind='foreign' AND s.state='ready' AND """ + not_retired(conn, "n.id")).fetchall()
    if len(rows) != 1:
        raise PurgeError("foreign_node_ambiguous" if rows else "no_managed_foreign_node")
    return rows[0][0]


FENCED = ("purge", "unbind_foreign", "configure_alerts", "tune_host")


async def _call(store, vault, logical, operation, payload, *, rpc=remote_call, connector=connect,
                capability=PURGE_CAPABILITY):
    host = HostTrust(store.conn).get(logical)
    service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id=? AND state='ready'",
                                 (logical,)).fetchone()
    if not host or not host["trusted_key"] or not service:
        raise PurgeError("service_access_unavailable")
    secret = vault.get(service[0], node_id=logical, purpose="ssh_service")
    request = {"version": VERSION, "node_id": logical, "operation_id": str(uuid.uuid4()),
               "fence": 1, "operation": "status", "payload": {}}
    async with connector(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
        status = await rpc(connection, request)
        if status.get("node_id") != logical or status.get("version") != VERSION:
            raise PurgeError("node_identity_mismatch")
        if capability not in status.get("capabilities", []):
            raise PurgeError("node_update_required")
        if operation == "status":
            return status
        if operation in FENCED:
            with store._write():
                previous = store.conn.execute("SELECT value FROM node_fences WHERE node_id=?", (logical,)).fetchone()
                fence = max(status["fence"], previous[0] if previous else 0) + 1
                store.conn.execute("INSERT INTO node_fences VALUES (?,?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value",
                                   (logical, fence))
            request["fence"] = fence
        return await rpc(connection, dict(request, operation=operation, payload=payload))


def _run(store, vault, logical, operation, payload, **kwargs):
    try:
        return asyncio.run(_call(store, vault, logical, operation, payload, **kwargs))
    except SetupError as error:  # Node-side codes, e.g. purge_preview_changed.
        raise PurgeError(str(error)) from None


def preview(store, vault, logical, **kwargs):
    result = _run(store, vault, logical, "purge_preview", {}, **kwargs)
    if result.get("node_id") != logical or not re.fullmatch(r"[0-9a-f]{16}", str(result.get("token"))):
        raise PurgeError("node_identity_mismatch")
    if logical == "local":
        result = dict(result, handled_by_menu=CONTROLLER_COMPOSE_PARTS)
    return result


def purge(store, vault, logical, token, **kwargs):
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{16}", token):
        raise PurgeError("invalid_token")
    result = _run(store, vault, logical, "purge", {"token": token}, **kwargs)
    if result.get("node_id") != logical:
        raise PurgeError("node_identity_mismatch")
    if result.get("complete") is True:
        mark_removed(store.conn, logical, store.clock())
    return result


def _table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def mark_removed(conn, logical, now):
    """Stop managing a purged host using existing state columns only.

    Inventory, endpoints, users and history stay; everything that would make
    the bot call the host again is switched to its not-ready state.
    """
    with _transaction(conn):
        conn.execute("UPDATE node_services SET state='pending', helper_hash=NULL, updated_at=? WHERE node_id=?",
                     (now, logical))
        if _table(conn, "server_jobs"):
            conn.execute("""UPDATE server_jobs SET state='cancelled', updated_at=? WHERE node_id=?
                AND state IN ('queued','waiting')""", (now, logical))
        if _table(conn, "node_certificates"):
            conn.execute("UPDATE node_certificates SET state='revoked' WHERE node_id=? AND state<>'revoked'", (logical,))
        if _table(conn, "node_agent_deployments"):
            conn.execute("UPDATE node_agent_deployments SET verified_at=NULL WHERE node_id=?", (logical,))
        # Service links have two ends; removing either end breaks them.
        scope, values = ("", ()) if logical == "local" else (" WHERE node_id=?", (logical,))
        if _table(conn, "gateway_links"):
            conn.execute("UPDATE gateway_links SET state='pending', checked_at=NULL" + scope, values)
        if _table(conn, "vless_gateways"):
            conn.execute("UPDATE vless_gateways SET state='rolled_back'" + scope, values)


def configure_alerts(store, vault, logical, token, admin_ids, **kwargs):
    """Give the foreign node send-only Bot API access for its own link alerts."""
    from .remote_node import ALERT_CAPABILITY
    row = store.conn.execute("SELECT name FROM nodes WHERE id=?", (logical,)).fetchone()
    payload = {"token": token, "chat_ids": sorted(set(int(value) for value in admin_ids)),
               "name": (row[0] if row and row[0] else "Зарубежный сервер")[:64]}
    return _run(store, vault, logical, "configure_alerts", payload, capability=ALERT_CAPABILITY, **kwargs)


def tune_host(store, vault, logical, **kwargs):
    """BBR, fq and larger socket buffers on a managed host; safe to repeat."""
    from .remote_node import TUNING_CAPABILITY
    return _run(store, vault, logical, "tune_host", {}, capability=TUNING_CAPABILITY, **kwargs)

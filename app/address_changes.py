"""Administrator decisions for reported foreign address changes.

A report only records questions. Inventory and links change after an
administrator confirms a plan whose hash still matches the current state.
"""
import hashlib
import json
import time
import uuid

from .inventory import Inventory, address_mode, endpoint_rows
from .node_reports import migrate as migrate_reports


LABELS = {"exit": "EXIT", "link_a": "LINK-A", "link_b": "LINK-B"}
CODES = {"e": "exit", "a": "link_a", "b": "link_b"}
SHORT = {role: code for code, role in CODES.items()}


class Stale(ValueError):
    """The question was answered, superseded or the state changed."""


def _state(conn, prompt_id):
    prompt = conn.execute("SELECT id,node_id,address,condition,state FROM node_address_prompts WHERE id=?",
                          (prompt_id,)).fetchone()
    if not prompt:
        raise Stale("unknown question")
    if prompt[4] != "pending":
        raise Stale("question already decided")
    report = conn.execute("SELECT addresses,condition FROM node_reports WHERE node_id=?", (prompt[1],)).fetchone()
    if not report or report[1] != prompt[3]:
        raise Stale("reported addresses changed")
    endpoints = endpoint_rows(conn, prompt[1])
    reported = set(json.loads(report[0]))
    if prompt[2] not in reported or prompt[2] in {entry["address"] for entry in endpoints.values()}:
        raise Stale("address is no longer new")
    missing = [role for role in ("exit", "link_a", "link_b")
               if role in endpoints and endpoints[role]["address"] not in reported]
    return {"id": prompt[0], "node_id": prompt[1], "address": prompt[2], "condition": prompt[3],
            "endpoints": endpoints, "reported": sorted(reported), "missing": missing,
            "mode": address_mode(conn, prompt[1])}


def _active(conn, node_id):
    row = conn.execute("""SELECT desired FROM bot_egress_plans WHERE node_id=? AND checked_at IS NOT NULL
        ORDER BY checked_at DESC LIMIT 1""", (node_id,)).fetchone() if conn.execute(
        "SELECT 1 FROM sqlite_master WHERE name='bot_egress_plans'").fetchone() else None
    return json.loads(row[0])["active"] if row else "link_a"


def prompt_view(conn, node_id, condition, text):
    """Append role questions for pending prompts of this exact report condition."""
    from .ui import btn, esc, kb
    prompts = conn.execute("""SELECT id,address FROM node_address_prompts WHERE node_id=? AND condition=?
        AND state='pending' ORDER BY address""", (node_id, condition)).fetchall()
    if not prompts:
        return text, None
    missing = json.loads(condition).get("missing", [])
    endpoints = dict(conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (node_id,)).fetchall())
    text += "<p>Не обнаружены: " + ", ".join(
        f"{LABELS[role]} <code>{esc(endpoints.get(role, '?'))}</code>" for role in missing) + ".</p>"
    text += "<p>Новые адреса: " + ", ".join(f"<code>{esc(row[1])}</code>" for row in prompts) + ".</p>"
    mode = address_mode(conn, node_id)
    if mode == "one":
        text += ("<p>У сервера один адрес: он и EXIT, и LINK-A. Сменить его из бота нельзя — "
                 "для другого адреса замени зарубежный сервер через меню управления.</p>")
    elif mode == "two":
        text += "<p>У сервера два адреса: резервного канала нет, LINK-A — единственный канал связи.</p>"
    text += "<p>Выбери, какую роль занимает каждый новый адрес. Перед изменением будет показан план.</p>"
    rows = []
    for prompt_id, address in prompts:
        rows.append([btn(f"{address} → {LABELS[role]}", f"adr:p:{prompt_id}:{SHORT[role]}") for role in missing])
        rows.append([btn(f"{address} · не использовать", f"adr:x:{prompt_id}", icon="no")])
    return text, kb(*rows)


def plan(store, prompt_id, role):
    """Describe one replacement and bind it to the current inventory and report.

    Callers run migrate_reports first; plan itself is also used inside confirm's transaction.
    """
    state = _state(store.conn, prompt_id)
    if role not in state["missing"]:
        raise Stale("role is not missing")
    busy = store.conn.execute("""SELECT 1 FROM server_jobs WHERE node_id IN (?, 'local')
        AND state IN ('queued','running','waiting')""", (state["node_id"],)).fetchone()
    from .vless_links import active_transport
    blocked = None
    if role == "exit":
        blocked = "exit_protected"
    elif state["mode"] == "one":
        blocked = "shared_exit"  # LINK-A is the EXIT address; changing it would move EXIT.
    elif active_transport(store.conn, state["node_id"]) != "vless":
        blocked = "awg_transport"
    elif busy:
        blocked = "busy"
    active = _active(store.conn, state["node_id"])
    snapshot = [state["id"], state["node_id"], role, state["address"], state["condition"],
                sorted((key, value["address"], value["revision"]) for key, value in state["endpoints"].items()), active]
    confirmation = hashlib.sha256(json.dumps(snapshot).encode()).hexdigest()[:12]
    return dict(state, role=role, old=state["endpoints"][role]["address"], new=state["address"],
                active=active, blocked=blocked, confirmation=confirmation)


def confirm(store, vault, prompt_id, role, confirmation, *, admin_id):
    """Change the LINK endpoint and queue the existing VLESS reconnect job atomically."""
    migrate_reports(store.conn)
    with store._write():
        details = plan(store, prompt_id, role)
        if details["confirmation"] != confirmation:
            raise Stale("plan changed")
        if details["blocked"]:
            raise Stale(details["blocked"])
        Inventory(store.conn).assign_endpoint(
            details["node_id"], role, details["new"], expected_revision=details["endpoints"][role]["revision"],
            reason=f"administrator {int(admin_id)} confirmed reported address change {details['old']} -> {details['new']}")
        from .vless_links import enqueue_vless
        request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "address-change:" + prompt_id + ":" + confirmation))
        job_id = enqueue_vless(store, vault, details["node_id"], action="connect",
                               active=details["active"], request_id=request_id)
        store.conn.execute("""UPDATE node_address_prompts SET state='queued',role=?,job_id=?,decided_by=?,decided_at=?
            WHERE id=? AND state='pending'""", (role, job_id, int(admin_id), time.time(), prompt_id))
        store.conn.execute("""UPDATE node_address_candidates SET state=CASE WHEN role=? THEN 'verified' ELSE 'rejected' END
            WHERE node_id=? AND address=? AND state='pending'""", (role, details["node_id"], details["new"]))
    return job_id


def dismiss(store, prompt_id, *, admin_id):
    migrate_reports(store.conn)
    with store._write():
        state = _state(store.conn, prompt_id)
        store.conn.execute("""UPDATE node_address_prompts SET state='dismissed',decided_by=?,decided_at=?
            WHERE id=? AND state='pending'""", (int(admin_id), time.time(), prompt_id))
        store.conn.execute("""UPDATE node_address_candidates SET state='rejected'
            WHERE node_id=? AND address=? AND state='pending'""", (state["node_id"], state["address"]))

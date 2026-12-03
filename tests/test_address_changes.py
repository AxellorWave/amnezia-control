import asyncio
import json
import sqlite3
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app import address_changes as changes
from app import vless_links
from app.db import init_db
from app.handlers import servers_admin as handler
from app.inventory import Inventory
from app.jobs import JobStore
from app.node_pki import initialize_controller, issue_agent
from app.node_reports import accept_report, deliver_notifications, migrate
from app.vault import SecretVault, create_key


ROLES = (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1"))


@pytest.fixture
def node(tmp_path, monkeypatch):
    (tmp_path / "data").mkdir()
    path = tmp_path / "data" / "bot.db"
    conn = sqlite3.connect(path)
    init_db(conn)
    node_id = Inventory(conn).add_foreign_node("Foreign")
    migrate(conn)
    key = tmp_path / "key/master.key"
    create_key(key)
    vault = SecretVault(tmp_path / "vault", key)
    initialize_controller(conn, vault, "127.0.0.1", tmp_path / "bundle", tmp_path / "password/key-password")
    _, identity = issue_agent(conn, vault, node_id)
    cert = x509.load_pem_x509_certificate(identity["certificate"].encode()).public_bytes(serialization.Encoding.DER)
    for role, address in ROLES:
        Inventory(conn).assign_endpoint(node_id, role, address, reason="test roles")
    sequence = [0]

    def report(*addresses):
        sequence[0] += 1
        accept_report(conn, cert, {"version": 1, "node_id": node_id, "sequence": sequence[0],
                                   "addresses": list(addresses), "source": "interfaces"})
        conn.commit()
    report("8.8.8.8", "8.8.4.4", "1.1.1.1")
    store = JobStore(path)
    vless_links.migrate(store.conn)
    with store.conn:
        store.conn.execute("INSERT INTO vless_gateways VALUES (?, 'ref', '{}', 'active', 0, 0)", (node_id,))
    calls = []

    def fake_enqueue(store, vault, node, *, action, active, request_id):
        calls.append({"node_id": node, "action": action, "active": active, "request_id": request_id})
        return store.enqueue(node, "configure_links", request_id=request_id, parameters={"plan_ref": str(uuid.uuid4())})
    monkeypatch.setattr(vless_links, "enqueue_vless", fake_enqueue)
    yield SimpleNamespace(path=path, conn=conn, store=store, node=node_id, report=report, calls=calls, vault=vault)
    store.close()
    conn.close()


def prompts(store, address=None):
    rows = store.conn.execute("SELECT id,address,state FROM node_address_prompts ORDER BY created_at,address").fetchall()
    return {row["address"]: row for row in rows} if address is None else {row["address"]: row for row in rows}[address]


def test_ambiguous_change_creates_candidates_and_role_buttons(node):
    node.report("8.8.8.8", "9.9.9.9", "9.9.9.10")
    assert sorted(node.conn.execute("SELECT role,address,state FROM node_address_candidates")) == [
        ("link_a", "9.9.9.10", "pending"), ("link_a", "9.9.9.9", "pending"),
        ("link_b", "9.9.9.10", "pending"), ("link_b", "9.9.9.9", "pending")]
    assert {row["state"] for row in prompts(node.store).values()} == {"pending"}
    assert node.conn.execute("SELECT kind FROM node_report_events ORDER BY created_at DESC LIMIT 1").fetchone()[0] == "ambiguous_address_change"
    # Discovery alone never changes a role.
    assert Inventory(node.conn).endpoint(node.node, "link_a")["address"] == "8.8.4.4"
    node.conn.row_factory = sqlite3.Row
    send = AsyncMock(return_value=True)
    asyncio.run(deliver_notifications(node.conn, None, [1], send=send))
    markup = [call.args[3] for call in send.await_args_list if len(call.args) > 3]
    assert len(markup) == 1
    buttons = [button for row in markup[0].inline_keyboard for button in row]
    data = {button.callback_data for button in buttons}
    for address in ("9.9.9.9", "9.9.9.10"):
        identifier = prompts(node.store, address)["id"]
        assert {f"adr:p:{identifier}:a", f"adr:p:{identifier}:b", f"adr:x:{identifier}"} <= data
    assert not any(value.endswith(":e") for value in data)
    assert all(len(value.encode()) <= 64 for value in data)
    text = [call.args[2] for call in send.await_args_list if len(call.args) > 3][0]
    assert "8.8.4.4" in text and "1.1.1.1" in text


def test_role_choice_builds_plan_and_confirm_enqueues_link_job(node):
    node.report("8.8.8.8", "9.9.9.9", "9.9.9.10")
    first, second = prompts(node.store, "9.9.9.9")["id"], prompts(node.store, "9.9.9.10")["id"]
    details = changes.plan(node.store, first, "link_b")
    assert (details["old"], details["new"], details["blocked"]) == ("1.1.1.1", "9.9.9.9", None)
    assert details["missing"] == ["link_a", "link_b"]
    with pytest.raises(changes.Stale):
        changes.plan(node.store, first, "exit")  # EXIT is present, so it is not offered.
    job_id = changes.confirm(node.store, node.vault, first, "link_b", details["confirmation"], admin_id=1)
    assert node.calls == [{"node_id": node.node, "action": "connect", "active": "link_a",
                           "request_id": node.calls[0]["request_id"]}]
    job = node.store.get(job_id)
    assert (job["operation"], job["node_id"], job["state"]) == ("configure_links", node.node, "queued")
    endpoint = Inventory(node.store.conn).endpoint(node.node, "link_b")
    assert (endpoint["address"], endpoint["revision"]) == ("9.9.9.9", 2)
    assert prompts(node.store, "9.9.9.9")["state"] == "queued"
    assert sorted(map(tuple, node.store.conn.execute("SELECT role,state FROM node_address_candidates WHERE address='9.9.9.9'"))) == [
        ("link_a", "rejected"), ("link_b", "verified")]
    # Repeated confirmation and a second change while the job is queued are refused.
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, first, "link_b", details["confirmation"], admin_id=2)
    with pytest.raises(changes.Stale):
        changes.plan(node.store, second, "link_b")
    busy = changes.plan(node.store, second, "link_a")
    assert busy["blocked"] == "busy"
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, second, "link_a", busy["confirmation"], admin_id=1)
    assert len(node.calls) == 1


def test_stale_buttons_are_rejected(node):
    node.report("8.8.8.8", "9.9.9.9", "1.1.1.1")
    identifier = prompts(node.store, "9.9.9.9")["id"]
    details = changes.plan(node.store, identifier, "link_a")
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, identifier, "link_a", "0" * 12, admin_id=1)
    node.report("8.8.8.8", "9.9.9.8", "1.1.1.1")
    assert prompts(node.store, "9.9.9.9")["state"] == "stale"
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, identifier, "link_a", details["confirmation"], admin_id=1)
    with pytest.raises(changes.Stale):
        changes.dismiss(node.store, identifier, admin_id=1)
    other = prompts(node.store, "9.9.9.8")["id"]
    changes.dismiss(node.store, other, admin_id=1)
    with pytest.raises(changes.Stale):
        changes.plan(node.store, other, "link_a")
    assert node.calls == [] and Inventory(node.store.conn).endpoint(node.node, "link_a")["address"] == "8.8.4.4"


def test_exit_change_is_explicit_and_never_queued(node, monkeypatch):
    node.report("9.9.9.9", "8.8.4.4", "1.1.1.1")
    assert node.conn.execute("SELECT kind FROM node_report_events ORDER BY created_at DESC LIMIT 1").fetchone()[0] == "exit_missing"
    identifier = prompts(node.store, "9.9.9.9")["id"]
    details = changes.plan(node.store, identifier, "exit")
    assert details["blocked"] == "exit_protected"
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, identifier, "exit", details["confirmation"], admin_id=1)
    monkeypatch.setattr(handler, "DB_PATH", str(node.path))
    text, markup = handler.address_plan_view(identifier, "exit")
    assert "Замена EXIT" in text and "8.8.8.8" in text and "9.9.9.9" in text
    assert not any(button.callback_data.startswith("adr:c:") for row in markup.inline_keyboard for button in row)
    assert node.calls == [] and Inventory(node.store.conn).endpoint(node.node, "exit")["address"] == "8.8.8.8"


def test_awg_transport_blocks_link_replacement(node):
    with node.store.conn:
        node.store.conn.execute("UPDATE vless_gateways SET state='rolled_back'")
    node.report("8.8.8.8", "9.9.9.9", "1.1.1.1")
    identifier = prompts(node.store, "9.9.9.9")["id"]
    details = changes.plan(node.store, identifier, "link_a")
    assert details["blocked"] == "awg_transport"
    with pytest.raises(changes.Stale):
        changes.confirm(node.store, node.vault, identifier, "link_a", details["confirmation"], admin_id=1)
    assert node.calls == []


def _callback(data, user_id=1, chat_id=1, chat_type="private"):
    return SimpleNamespace(data=data, from_user=SimpleNamespace(id=user_id),
                           message=SimpleNamespace(chat=SimpleNamespace(id=chat_id, type=chat_type)),
                           answer=AsyncMock())


def test_address_callbacks_require_private_admin_and_queue_on_confirm(node, monkeypatch):
    node.report("8.8.8.8", "9.9.9.9", "1.1.1.1")
    identifier = prompts(node.store, "9.9.9.9")["id"]
    confirmation = changes.plan(node.store, identifier, "link_a")["confirmation"]
    show, watch = AsyncMock(), []
    monkeypatch.setattr(handler, "DB_PATH", str(node.path))
    monkeypatch.setattr(handler, "show", show)
    monkeypatch.setattr(handler, "watch", lambda *args: watch.append(args))
    monkeypatch.setattr(handler, "configured_vault", lambda: node.vault)

    async def scenario():
        for user_id, chat_id, chat_type in ((2, 2, "private"), (1, -100, "group"), (1, 3, "private")):
            cb = _callback(f"adr:c:{identifier}:a:{confirmation}", user_id, chat_id, chat_type)
            await handler.cb_address_change(cb)
            assert cb.answer.call_args.kwargs["show_alert"]
        assert node.calls == [] and show.await_count == 0
        cb = _callback(f"adr:p:{identifier}:a")
        await handler.cb_address_change(cb)
        assert "adr:c:" in json.dumps(show.await_args.args[2].model_dump())
        cb = _callback(f"adr:c:{identifier}:a:{confirmation}")
        await handler.cb_address_change(cb)
        assert len(node.calls) == 1 and len(watch) == 1
        cb = _callback(f"adr:c:{identifier}:a:{confirmation}")
        await handler.cb_address_change(cb)
        assert cb.answer.call_args.kwargs["show_alert"] and len(node.calls) == 1
    asyncio.run(scenario())

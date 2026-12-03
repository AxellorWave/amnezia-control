import asyncio
import sqlite3
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncssh
import pytest

from app.handlers import servers_admin as handler
from app.inventory import Inventory, migrate as migrate_inventory
from app.jobs import JobStore
from app.server_inventory import approval_details, approve_inventory, enqueue_inventory, register_target
from app.ssh import HostTrust, Target, migrate
from app.vault import SecretVault, create_key


def test_all_server_callbacks_reject_nonadmin_and_group_context():
    from app.handlers.backup_admin import cb_restore_journal
    async def scenario():
        callbacks = (handler.cb_servers, handler.cb_add, handler.cb_auth, handler.cb_job,
                     handler.cb_approve, handler.cb_cancel_job, handler.cb_mode, handler.cb_apply_setup,
                     handler.cb_node, handler.cb_agent, handler.cb_links, handler.cb_egress,
                     handler.cb_history, handler.cb_check, handler.cb_channel, handler.cb_resources, cb_restore_journal)
        for user_id, chat_id, chat_type in ((2, 2, "private"), (1, -100, "group"), (1, 3, "private")):
            for callback in callbacks:
                cb = SimpleNamespace(from_user=SimpleNamespace(id=user_id),
                    message=SimpleNamespace(chat=SimpleNamespace(id=chat_id, type=chat_type)),
                    answer=AsyncMock())
                await callback(cb)
                cb.answer.assert_awaited_once()
                assert cb.answer.call_args.kwargs["show_alert"]
    asyncio.run(scenario())


def test_forged_secret_state_does_not_accept_ordinary_user():
    async def scenario():
        state = AsyncMock()
        message = SimpleNamespace(from_user=SimpleNamespace(id=2), chat=SimpleNamespace(id=2, type="private"))
        await handler.server_input(message, state, AsyncMock())
        state.clear.assert_awaited_once()
        state.get_data.assert_not_awaited()
    asyncio.run(scenario())


def test_password_never_enters_fsm_or_error_output(monkeypatch, tmp_path, caplog):
    key = tmp_path / "key" / "master.key"
    create_key(key)
    vault = SecretVault(tmp_path / "vault", key)
    node_id = str(uuid.uuid4())
    show = AsyncMock()
    queue = AsyncMock()
    monkeypatch.setattr(handler, "configured_vault", lambda: vault)
    monkeypatch.setattr(handler, "show", show)
    monkeypatch.setattr(handler, "_queue", queue)

    async def scenario():
        state = AsyncMock()
        state.get_state.return_value = handler.AddServer.password.state
        state.get_data.return_value = {"node_id": node_id, "username": "root"}
        message = SimpleNamespace(from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1, type="private"),
                                  text="private-test-password", delete=AsyncMock())
        await handler.server_input(message, state, AsyncMock())
        reference = state.update_data.call_args.kwargs["credential_ref"]
        assert vault.get(reference, node_id=node_id, purpose="ssh_bootstrap")["password"] == message.text
        assert "private-test-password" not in repr(state.mock_calls)
        message.delete.assert_awaited_once()
        queue.assert_awaited_once()

        def broken_vault():
            raise RuntimeError("private-test-password")
        monkeypatch.setattr(handler, "configured_vault", broken_vault)
        await handler.server_input(message, state, AsyncMock())
        assert all("private-test-password" not in call.args[1] for call in show.call_args_list)
    asyncio.run(scenario())
    assert "private-test-password" not in caplog.text


def test_confirmation_is_bound_to_displayed_key_and_target(tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        migrate_inventory(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    store = JobStore(path)
    try:
        migrate(store.conn)
        trust = HostTrust(store.conn)
        trust.configure(node, Target("8.8.8.8", 22, "root"))
        job_id = enqueue_inventory(store, node, str(uuid.uuid4()), request_id=str(uuid.uuid4()))
        job = store.claim()
        trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        store.wait_for_approval(job_id, job["lease_token"])
        first = approval_details(store, job_id)
        assert len(f"srv:ok:{job_id}:{first['confirmation']}".encode()) <= 64
        trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        with pytest.raises(ValueError):
            approve_inventory(store, job_id, first["confirmation"])
        assert store.get(job_id)["state"] == "waiting"
        assert trust.get(node)["trusted_key"] is None
        current = approval_details(store, job_id)
        approve_inventory(store, job_id, current["confirmation"])
        assert store.get(job_id)["state"] == "queued"
        assert trust.get(node)["trusted_key"] is not None
    finally:
        store.close()


def test_repeated_wizard_reuses_node_and_preserves_trust(tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        migrate_inventory(conn)
    store = JobStore(path)
    try:
        migrate(store.conn)
        target = Target("8.8.8.8", 22, "root")
        node = register_target(store, str(uuid.uuid4()), target)
        trust = HostTrust(store.conn)
        fingerprint = trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        trust.approve(node, fingerprint, expected_revision=1)
        assert register_target(store, str(uuid.uuid4()), target) == node
        assert trust.get(node)["trusted_key"] is not None
        assert store.conn.execute("SELECT COUNT(*) FROM nodes WHERE kind='foreign'").fetchone()[0] == 1
        with pytest.raises(ValueError):
            register_target(store, str(uuid.uuid4()), Target("8.8.8.8", 22, "other"))
    finally:
        store.close()


def test_expired_fingerprint_keeps_cancellation_available(monkeypatch, tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        migrate_inventory(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    store = JobStore(path)
    try:
        migrate(store.conn)
        trust = HostTrust(store.conn)
        trust.configure(node, Target("8.8.8.8", 22, "root"))
        job_id = enqueue_inventory(store, node, str(uuid.uuid4()), request_id=str(uuid.uuid4()))
        job = store.claim()
        trust.observe(node, asyncssh.generate_private_key("ssh-ed25519"), expected_revision=1)
        store.wait_for_approval(job_id, job["lease_token"])
        with store.conn:
            store.conn.execute("UPDATE ssh_hosts SET candidate_until=0 WHERE node_id=?", (node,))
        monkeypatch.setattr(handler, "DB_PATH", str(path))
        text, markup = handler.job_view(job_id)
        callbacks = [button.callback_data for row in markup.inline_keyboard for button in row]
        assert "истёк" in text
        assert f"srv:stop:{job_id}" in callbacks
        assert not any(value.startswith("srv:ok:") for value in callbacks)
        with pytest.raises(ValueError):
            approve_inventory(store, job_id, "expired")
        store.cancel(job_id)
        assert store.get(job_id)["state"] == "cancelled"
        next_id = enqueue_inventory(store, node, str(uuid.uuid4()), request_id=str(uuid.uuid4()))
        assert store.claim()["id"] == next_id
    finally:
        store.close()

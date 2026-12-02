import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app.handlers import server_policy as ui


def test_policy_actions_require_private_administrator():
    async def scenario():
        for uid, chat_id, kind in ((2, 2, "private"), (1, -100, "group"), (1, 3, "private")):
            callback = SimpleNamespace(from_user=SimpleNamespace(id=uid), message=SimpleNamespace(chat=SimpleNamespace(id=chat_id, type=kind)), answer=AsyncMock(), data="sp:ok:forged")
            state = AsyncMock()
            await ui.callback(callback, state, AsyncMock())
            callback.answer.assert_awaited_once()
            assert callback.answer.call_args.kwargs["show_alert"]
            state.get_data.assert_not_awaited()
    asyncio.run(scenario())


def test_manual_ip_editor_preserves_existing_entries(monkeypatch):
    show = AsyncMock()
    monkeypatch.setattr(ui, "show", show)
    async def scenario():
        state = AsyncMock()
        state.get_data.return_value = {"policy_draft": {"services": [], "manual_foreign": ["1.1.1.1/32"], "manual_direct": []}, "policy_mode": "foreign", "policy_replace": False}
        message = SimpleNamespace(from_user=SimpleNamespace(id=1), chat=SimpleNamespace(type="private"), document=None, text="8.8.8.8")
        await ui.entries(message, state, AsyncMock())
        chosen = state.update_data.call_args.kwargs["policy_draft"]
        assert chosen["manual_foreign"] == ["1.1.1.1/32", "8.8.8.8/32"]
        message.text = "invalid.example"
        state.update_data.reset_mock()
        await ui.entries(message, state, AsyncMock())
        state.update_data.assert_not_awaited()
        assert "Список не изменён" in show.call_args.args[1]
    asyncio.run(scenario())


def test_category_selection_queues_application_and_shows_groups_with_ips(monkeypatch, tmp_path):
    from app import routes
    from app.db import init_db
    from app.jobs import JobStore
    from app.service_groups import requested
    path = tmp_path / 'bot.db'
    store = JobStore(path)
    init_db(store.conn)
    monkeypatch.setattr(ui, 'DB_PATH', str(path))
    monkeypatch.setattr(routes, 'SERVICES', {'one': {'title': 'First'}, 'two': {'title': 'Second'}})
    monkeypatch.setattr(routes, 'TOPICS', [('topic', 'Topic', ['one', 'two'])])
    monkeypatch.setattr(routes, 'TOPIC_OF', {'one': 'topic', 'two': 'topic'})
    monkeypatch.setattr(ui, 'show', AsyncMock())
    watched = []
    monkeypatch.setattr(ui, 'watch', lambda *args: watched.append(args))
    async def scenario():
        state = AsyncMock()
        state.get_data.return_value = {}
        cb = SimpleNamespace(from_user=SimpleNamespace(id=1), message=SimpleNamespace(chat=SimpleNamespace(id=1, type='private')),
                             answer=AsyncMock(), data='sp:all:topic')
        await ui.callback(cb, state, AsyncMock())
        assert requested(store.conn) == ['one', 'two']
        assert watched and len(watched) == 1
        current = ui.selection()
        text, _ = ui.ips_view(current, 'foreign')
        assert 'First' in text and 'Second' in text
        assert store.conn.execute("SELECT count(*) FROM server_jobs WHERE operation='apply_routes' AND state='queued'").fetchone()[0] == 1
        cb.data = 'sp:none:topic'
        await ui.callback(cb, state, AsyncMock())
        assert requested(store.conn) == []
    try:
        asyncio.run(scenario())
    finally:
        store.close()

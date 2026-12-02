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

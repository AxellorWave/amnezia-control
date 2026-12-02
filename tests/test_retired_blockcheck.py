import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app.handlers import incident, admin


def test_stale_blockcheck_buttons_return_internal_navigation(monkeypatch):
    show = AsyncMock()
    monkeypatch.setattr(incident, "show", show)
    async def scenario():
        for data in ("blk", "blk:check"):
            cb = SimpleNamespace(data=data, from_user=SimpleNamespace(id=1), answer=AsyncMock())
            await incident.cb_legacy_blockcheck(cb)
            text, markup = show.await_args.args[1:]
            assert "отключена" in text
            assert "не заблокирован" not in text
            assert markup.inline_keyboard[0][0].callback_data == "srv"
    asyncio.run(scenario())


def test_admin_menu_no_longer_offers_external_list_check():
    _, markup = admin.admin_menu()
    assert not any(button.callback_data == "blk" for row in markup.inline_keyboard for button in row)

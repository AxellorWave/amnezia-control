import asyncio
import sqlite3
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app import guides
from app.handlers import routes as retired
from app.handlers import servers_admin as servers
from app.ui import rich_to_plain
from app.db import init_db
from app.inventory import Inventory


def test_connection_guides_never_offer_client_routing_controls():
    screens = [guides.sub_index(), *[guides.sub_guide(key) for key in guides.SUB_CLIENTS]]
    for text, markup in screens:
        assert "раздельное туннелирование" not in rich_to_plain(text).lower()
        for row in markup.inline_keyboard:
            for button in row:
                assert button.callback_data not in ("routes", "gs", "sgs")
                assert not (button.callback_data or "").startswith(("rt:", "gs:", "sgs:"))


def test_old_route_callbacks_cannot_change_individual_preferences(monkeypatch):
    show = AsyncMock()
    monkeypatch.setattr(retired, "show", show)
    monkeypatch.setattr(retired, "has_access", lambda uid: uid == 2)
    monkeypatch.setattr(retired, "is_admin", lambda uid: False)
    async def scenario():
        for payload in ("routes", "rt:t:telegram", "rt:m:exclude", "rt:c:awg"):
            callback = SimpleNamespace(from_user=SimpleNamespace(id=2), data=payload, answer=AsyncMock())
            await retired.cb_routes(callback)
            assert "Маршруты задаёт администратор" in show.call_args.args[1]
        denied = SimpleNamespace(from_user=SimpleNamespace(id=3), answer=AsyncMock())
        await retired.cb_routes(denied)
        denied.answer.assert_awaited_once_with("Доступ не выдан", show_alert=True)
    asyncio.run(scenario())


def test_server_status_requires_recent_observation(monkeypatch):
    monkeypatch.setattr(servers.time, "time", lambda: 1000)
    assert "работает" in servers._checked_label(True, 990)
    assert "нет связи" in servers._checked_label(False, 990)
    assert "нужна проверка" in servers._checked_label(True, 100)
    assert "нужна проверка" in servers._checked_label(True, 1100)
    assert "не удалось проверить" in servers._checked_label(None, 990)


def test_server_overview_keeps_internal_controls_in_details(monkeypatch, tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
        for role, address in (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1")):
            Inventory(conn).assign_endpoint(node, role, address, reason="fixture")
    monkeypatch.setattr(servers, "DB_PATH", str(path))
    monkeypatch.setattr(servers.detect, "get", lambda protocol: {"state": "running"} if protocol == "awg" else None)
    text, markup = servers.servers_view()
    plain = rich_to_plain(text)
    assert "AmneziaWG" in plain and "Активный канал" in plain and "Резервный канал" in plain
    assert node not in plain and "операци" not in plain.lower()
    buttons = " ".join(button.text for row in markup.inline_keyboard for button in row)
    assert "агент" not in buttons and "Подготовить" not in buttons
    card, card_buttons = servers.node_view(node)
    assert "Проверить связь" in " ".join(button.text for row in card_buttons.inline_keyboard for button in row)

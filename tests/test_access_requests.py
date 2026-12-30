"""Заявку решает один админ, остальные видят итог, повторное нажатие ничего не меняет."""
import asyncio
import sqlite3
from types import SimpleNamespace

import pytest

from app import access_requests as A
from app.config import DB_PATH
from app.db import db, get_user, set_user
from app.handlers import admin


class Bot:
    def __init__(self, on_send=None):
        self.sent, self.edited, self.on_send, self.uneditable = [], [], on_send, False

    async def send_rich_message(self, chat_id, rich_message, reply_markup=None):
        self.sent.append((chat_id, rich_message.html))
        message = SimpleNamespace(message_id=1000 + len(self.sent))
        if self.on_send:
            self.on_send(chat_id)
        return message

    async def edit_message_text(self, chat_id, message_id, reply_markup=None, rich_message=None, text=None, **kw):
        if self.uneditable:
            raise RuntimeError("message is gone")
        self.edited.append((chat_id, message_id, rich_message.html))


class Callback:
    def __init__(self, uid, data):
        self.from_user = SimpleNamespace(id=uid, full_name=f"Админ {uid}")
        self.data, self.answers = data, []

    async def answer(self, text="", show_alert=False):
        self.answers.append((text, show_alert))


@pytest.fixture
def world(monkeypatch):
    changes, screens = [], []

    async def access_changed(chat_id, allowed):
        changes.append((chat_id, allowed))

    async def show(target, text, markup=None):
        screens.append(text)
    monkeypatch.setattr(A, "ADMIN_IDS", [1, 2])
    monkeypatch.setattr(admin, "is_admin", lambda uid: uid in (1, 2))
    monkeypatch.setattr(admin, "access_changed", access_changed)
    monkeypatch.setattr(admin, "show", show)
    monkeypatch.setattr(admin, "user_card", lambda chat_id: ("card", None))
    db.execute("DELETE FROM access_notices")
    db.execute("DELETE FROM users WHERE chat_id=900")
    set_user(900, name="Новый", status="pending")
    yield SimpleNamespace(changes=changes, screens=screens)
    db.execute("DELETE FROM users WHERE chat_id=900")
    db.commit()


def to_user(bot):
    return [text for chat, text in bot.sent if chat == 900]


def test_first_decision_wins_and_the_other_admin_is_told(world):
    bot = Bot()
    asyncio.run(A.announce(bot, 900))
    assert [chat for chat, _ in bot.sent] == [1, 2]
    A.mark_opened(1, 1001)      # the middleware sees the click of the first admin
    asyncio.run(admin.approve(Callback(1, "ok:900"), bot))
    assert get_user(900)["status"] == "approved" and world.changes == [(900, True)]
    assert [(chat, message) for chat, message, _ in bot.edited] == [(2, 1002)]
    assert "одобрена" in bot.edited[0][2] and "Админ 1" in bot.edited[0][2]

    late = Callback(2, "no:900")
    asyncio.run(admin.deny(late, bot))
    assert get_user(900)["status"] == "approved" and world.changes == [(900, True)]
    assert late.answers[0][1] and "уже рассмотрена" in late.answers[0][0]
    assert len(to_user(bot)) == 1 and world.screens[-1] == "card"


def test_late_approval_does_not_reopen_a_denied_request(world):
    bot = Bot()
    asyncio.run(admin.deny(Callback(1, "no:900"), bot))
    asyncio.run(admin.approve(Callback(2, "ok:900"), bot))
    assert get_user(900)["status"] == "denied" and world.changes == []
    assert len(to_user(bot)) == 1


@pytest.mark.parametrize("gone", [False, True])
def test_opened_or_lost_notice_gets_a_new_message(world, gone):
    bot = Bot()
    asyncio.run(A.announce(bot, 900))
    if gone:
        bot.uneditable = True
    else:
        A.mark_opened(2, 1002)
    asyncio.run(admin.deny(Callback(1, "no:900"), bot))
    assert [chat for chat, text in bot.sent[2:] if "Решение принял" in text] == [2]


def test_decision_made_while_admins_are_being_notified(world):
    bot = Bot(on_send=lambda chat: chat == 2 and A.decide(900, "approved"))
    asyncio.run(A.announce(bot, 900))
    assert {(chat, message) for chat, message, _ in bot.edited} == {(1, 1001), (2, 1002)}


def test_stale_reset_and_revoke_buttons_keep_the_current_state(world):
    bot = Bot()
    set_user(900, status="approved")
    asyncio.run(admin.allow_again(Callback(2, "al:900")))
    assert get_user(900)["status"] == "approved"
    set_user(900, status="revoked")
    asyncio.run(admin.do_revoke(Callback(2, "rvok:900"), bot))
    assert to_user(bot) == []


def test_admin_click_outside_a_notice_leaves_the_database_unlocked(world):
    async def handler(event, data):
        # The routing menu and the worker write through their own connections.
        other = sqlite3.connect(DB_PATH, timeout=0)
        try:
            other.execute("BEGIN IMMEDIATE")
            other.rollback()
        finally:
            other.close()
        return "handled"
    click = SimpleNamespace(message=SimpleNamespace(message_id=777), from_user=SimpleNamespace(id=1))
    assert asyncio.run(A.navigation_middleware(handler, click, {})) == "handled"

"""Донаты: создание платежа, повтор запроса, проверка оплаты и благодарность один раз."""
import asyncio
import time
from types import SimpleNamespace

import pytest

from app import config, donations as D
from app.db import db, set_user
from app.handlers import broadcast as BH, donations as H, user


class Bot:
    def __init__(self):
        self.sent = []

    async def me(self):
        return SimpleNamespace(username="vpn_bot")

    async def send_rich_message(self, chat_id, rich_message, reply_markup=None):
        self.sent.append((chat_id, rich_message.html))
        return SimpleNamespace(message_id=1)


@pytest.fixture
def api(monkeypatch):
    calls, replies = [], []

    async def call(method, url, *, body=None, key=None):
        calls.append((method, url, body, key))
        return replies.pop(0)

    async def no_sleep(_):
        pass
    monkeypatch.setattr(config, "YOOKASSA_SHOP_ID", "1")
    monkeypatch.setattr(config, "YOOKASSA_SECRET_KEY", "live_x")
    monkeypatch.setattr(D, "_call", call)
    monkeypatch.setattr(D, "asyncio", SimpleNamespace(sleep=no_sleep))
    D._reported.clear()
    db.execute("DELETE FROM donations")
    set_user(700, name="Донор", status="approved")
    yield SimpleNamespace(calls=calls, replies=replies)
    db.execute("DELETE FROM donations")
    db.execute("DELETE FROM users WHERE chat_id=700")
    db.commit()


def created(payment="p1"):
    return 200, {"id": payment, "status": "pending", "test": True,
                 "confirmation": {"confirmation_url": "https://yoomoney.ru/x"}}


def paid(value="300.00", payment="p1", status="succeeded"):
    return 200, {"id": payment, "status": status, "amount": {"value": value, "currency": "RUB"}}


def test_payment_request_has_no_personal_data_and_is_reused(api):
    api.replies.append(created())
    row = asyncio.run(D.create(Bot(), 700, 300))
    method, url, body, key = api.calls[0]
    assert (method, url, key) == ("POST", D.API, row["id"])
    assert body["amount"] == {"value": "300.00", "currency": "RUB"} and body["capture"] is True
    assert "700" not in str(body).replace(row["id"], "") and "Донор" not in str(body)
    assert asyncio.run(D.create(Bot(), 700, 300))["id"] == row["id"] and len(api.calls) == 1


def test_unknown_outcome_is_retried_with_the_same_key(api):
    api.replies += [(0, {}), created()]
    asyncio.run(D.create(Bot(), 700, 300))
    assert api.calls[0][3] == api.calls[1][3]


def test_refusal_reaches_admins_once_and_hides_details_from_the_user(api):
    bot = Bot()
    api.replies += [(401, {"code": "invalid_credentials", "description": "Bad key"})] * 2
    for _ in range(2):
        with pytest.raises(D.DonationError) as error:
            asyncio.run(D.create(bot, 700, 300))
        assert "Bad key" not in str(error.value)
    assert len(bot.sent) == len(D.ADMIN_IDS) and "invalid_credentials" in bot.sent[0][1]


def test_attempts_are_limited(api):
    api.replies += [created(f"p{i}") for i in range(D.RECENT_LIMIT)]
    for i in range(D.RECENT_LIMIT):
        asyncio.run(D.create(Bot(), 700, 100 + i))
    with pytest.raises(D.DonationError, match="Слишком много"):
        asyncio.run(D.create(Bot(), 700, 999))


def test_paid_donation_thanks_once(api):
    bot = Bot()
    api.replies += [created(), paid()]
    row = asyncio.run(D.create(bot, 700, 300))
    asyncio.run(D.poll(bot))
    asyncio.run(D.poll(bot))
    assert D.get(row["id"])["status"] == "succeeded"
    assert [chat for chat, _ in bot.sent] == [700, *D.ADMIN_IDS]
    assert "300 ₽" in bot.sent[0][1] and "тестовый" in bot.sent[0][1]


def test_wrong_amount_canceled_and_network_error(api):
    bot = Bot()
    api.replies += [created(), paid("3.00"), (0, {}), paid(status="canceled")]
    row = asyncio.run(D.create(bot, 700, 300))
    for expected in ("pending", "pending", "canceled"):
        assert asyncio.run(D.check(bot, D.get(row["id"]))) == expected
    assert bot.sent == []


def test_old_payments_are_polled_rarely_and_then_dropped(api):
    now = time.time()
    db.execute("INSERT INTO donations (id,chat_id,amount,status,payment_id,created_at,checked_at) "
               "VALUES ('slow',700,300,'pending','a',?,?), ('dead',700,300,'pending','b',?,0)",
               (now - 3000, now - 5, now - D.GIVE_UP_SEC - 1))
    asyncio.run(D.poll(Bot(), now=now))
    assert api.calls == []
    api.replies.append((0, {}))
    asyncio.run(D.poll(Bot(), now=now + 60))
    assert [url for _, url, _, _ in api.calls] == [D.API + "/a"]


@pytest.mark.parametrize("text,amount", [("500", 500), ("1 000 ₽", 1000), ("250 руб", 250), ("10р", 10)])
def test_amount_input(text, amount):
    assert D.parse_amount(text) == amount


@pytest.mark.parametrize("text", ["", "9", "100001", "-500", "12.5", "сто", "²00", "9" * 5000])
def test_bad_amount_input(text):
    with pytest.raises(D.DonationError):
        D.parse_amount(text)


def _buttons(markup):
    return [button.callback_data for row in markup.inline_keyboard for button in row]


def test_menu_button_needs_shop_settings(api, monkeypatch):
    monkeypatch.setattr(user.detect, "any_installed", lambda: True)
    monkeypatch.setattr(user.detect, "sub_protocols", lambda: ["xray"])
    assert "donate" in _buttons(user.main_menu(700)[1])
    monkeypatch.setattr(config, "YOOKASSA_SECRET_KEY", "")
    assert "donate" not in _buttons(user.main_menu(700)[1])
    assert "bc:tpl:donate" in _buttons(BH.section_view()[1])


def test_test_shop_is_visible_to_admins_only(api, monkeypatch):
    monkeypatch.setattr(config, "YOOKASSA_SECRET_KEY", "test_x")
    assert D.available(1) and not D.available(700)
    monkeypatch.setattr(user.detect, "any_installed", lambda: True)
    monkeypatch.setattr(user.detect, "sub_protocols", lambda: ["xray"])
    assert "donate" not in _buttons(user.main_menu(700)[1])


def test_another_persons_payment_is_not_shown(api):
    api.replies.append(created())
    row = asyncio.run(D.create(Bot(), 700, 300))
    answers = []

    async def answer(text="", show_alert=False):
        answers.append(text)
    cb = SimpleNamespace(data=f"donate:c:{row['id']}", from_user=SimpleNamespace(id=701), answer=answer)
    asyncio.run(H.cb_check(cb, Bot()))
    assert answers == ["Платёж не найден"] and len(api.calls) == 1


def test_broadcast_template_is_a_draft_with_the_donate_button(api):
    class Drafts(Bot):
        async def send_message(self, chat_id, text, reply_markup=None):
            return SimpleNamespace(message_id=5, chat=SimpleNamespace(id=chat_id), text=text, entities=[],
                                   media_group_id=None, caption=None, caption_entities=None)
    target = SimpleNamespace(from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1))
    bc = asyncio.run(BH.start_template(target, Drafts(), None, BH.DONATE_TEXT.format(icon="x"), "all", "donate"))
    assert BH.B.get(bc)["status"] == "draft"
    assert _buttons(BH.B.link_markup(BH.B.options(bc))) == ["donate"]

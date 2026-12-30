"""Voluntary donations through the YooKassa API.

The bot has no public callback for YooKassa: open payments are checked with
GET requests until they reach a final state. Only a random donation id leaves
the bot, never the donor's name or Telegram id.
"""
import asyncio
import logging
import time
import uuid
from decimal import Decimal, InvalidOperation

import aiohttp
from aiogram import Bot

from . import config
from .config import ADMIN_IDS
from .db import db, get_user
from .ui import btn, em, esc, kb, notify, user_table

log = logging.getLogger("amnezia-bot")

API = "https://api.yookassa.ru/v3/payments"
AMOUNTS = (100, 300, 500, 1000)
MIN_AMOUNT, MAX_AMOUNT = 10, 100_000
DEFAULT_GOAL, MAX_GOAL = 1300, 1_000_000
BAR_CELLS = 10
DESCRIPTION = "Добровольный донат на оплату серверов"
REUSE_SEC = 45 * 60             # YooKassa closes most unpaid payments after an hour
FRESH_SEC = 15 * 60             # check often right after creation, then once a minute
GIVE_UP_SEC = 3 * 86400
POLL_SEC, SLOW_POLL_SEC = 10, 60
RECENT_LIMIT, RECENT_SEC = 5, 600
_reported: set[str] = set()     # API error codes the admins already know about


class DonationError(Exception):
    """Text is safe to show to the user."""


def enabled() -> bool:
    return bool(config.YOOKASSA_SHOP_ID and config.YOOKASSA_SECRET_KEY)


def available(uid: int) -> bool:
    """A test shop takes no real money, so only the admins see it."""
    return enabled() and (uid in ADMIN_IDS or not is_test_shop())


def get(donation_id: str):
    return db.execute("SELECT * FROM donations WHERE id=?", (donation_id,)).fetchone()


def _update(donation_id: str, **fields) -> None:
    sets = ", ".join(f"{name}=?" for name in fields)
    db.execute(f"UPDATE donations SET {sets} WHERE id=?", (*fields.values(), donation_id))
    db.commit()


def parse_amount(text: str, maximum: int = MAX_AMOUNT) -> int:
    """Whole roubles from what the user typed."""
    value = "".join((text or "").lower().split()).removesuffix("₽").removesuffix("рублей").removesuffix("руб.")
    value = value.removesuffix("руб").removesuffix("р")
    if not (value.isascii() and value.isdigit() and len(value) <= 9) or not MIN_AMOUNT <= int(value) <= maximum:
        raise DonationError(f"Нужна сумма целым числом от {MIN_AMOUNT} до {maximum} ₽.")
    return int(value)


def is_test_shop() -> bool:
    return config.YOOKASSA_SECRET_KEY.startswith("test_")


def goal() -> tuple[int, float]:
    """(sum to collect, start of the current count)."""
    row = db.execute("SELECT amount, since FROM donation_goal WHERE id=1").fetchone()
    return (row["amount"], row["since"]) if row else (DEFAULT_GOAL, 0.0)


def _save_goal(amount: int, since: float) -> None:
    db.execute("INSERT OR REPLACE INTO donation_goal (id, amount, since) VALUES (1, ?, ?)", (amount, since))
    db.commit()


def set_goal(amount: int) -> None:
    _save_goal(amount, goal()[1])


def reset_counter(now: float | None = None) -> None:
    """Start counting from zero; the donations themselves stay in the database."""
    _save_goal(goal()[0], time.time() if now is None else now)


def collected() -> int:
    """Paid since the last reset. Test payments count only while the test shop is on."""
    return db.execute("SELECT COALESCE(SUM(amount), 0) FROM donations WHERE status='succeeded' "
                      "AND paid_at>? AND test=?", (goal()[1], int(is_test_shop()))).fetchone()[0]


def money(amount: int) -> str:
    return f"{amount:,}".replace(",", " ") + " ₽"


def progress_text() -> str:
    target, got = goal()[0], collected()
    # A started bar is never empty and an unfinished one never looks full.
    cells = BAR_CELLS if got >= target else min(BAR_CELLS - 1, max(got * BAR_CELLS // target, int(got > 0)))
    left = (f"Осталось собрать на оплату серверов: <b>{money(target - got)}</b>" if got < target
            else "<b>На оплату серверов собрано, спасибо!</b>")
    return (f"<blockquote>{left}<br>{'▰' * cells}{'▱' * (BAR_CELLS - cells)} {got * 100 // target}%<br>"
            f"Собрано {money(got)} из {money(target)}</blockquote>")


async def _call(method: str, url: str, *, body: dict | None = None, key: str | None = None):
    """(HTTP status, JSON object); status 0 when YooKassa did not answer."""
    headers = {"Idempotence-Key": key} if key else {}
    try:
        async with aiohttp.ClientSession(
                auth=aiohttp.BasicAuth(config.YOOKASSA_SHOP_ID, config.YOOKASSA_SECRET_KEY),
                timeout=aiohttp.ClientTimeout(total=10)) as session:
            async with session.request(method, url, json=body, headers=headers) as response:
                data = await response.json(content_type=None)
                return response.status, data if isinstance(data, dict) else {}
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
        log.warning("yookassa: %s", type(e).__name__)
        return 0, {}


async def _report(bot: Bot, status: int, data: dict) -> None:
    """Tell the admins once about an error that only they can fix (keys, shop settings)."""
    code, details = str(data.get("code") or status), str(data.get("description") or "")[:300]
    parameter = str(data.get("parameter") or "")[:60]
    log.warning("yookassa refused a payment: %s %s %s", code, parameter, details)
    if status == 429 or code + parameter in _reported:
        return
    _reported.add(code + parameter)
    for admin in ADMIN_IDS:
        await notify(bot, admin, f"<h3>{em('warn')} ЮKassa не принимает донаты</h3>"
                                 f"<p>Ответ: <code>{esc(code)}</code> {esc(parameter)} {esc(details)}</p>"
                                 f"<p>Проверь YOOKASSA_SHOP_ID и YOOKASSA_SECRET_KEY в .env и "
                                 f"настройки магазина.</p>")


async def create(bot: Bot, chat_id: int, amount: int, *, now: float | None = None):
    """Donation row with a payment link; an unpaid one for the same amount is reused."""
    if not enabled():
        raise DonationError("Донаты сейчас не принимаются.")
    now = time.time() if now is None else now
    row = db.execute("SELECT * FROM donations WHERE chat_id=? AND amount=? AND status='pending' "
                     "AND created_at>? ORDER BY created_at DESC LIMIT 1",
                     (chat_id, amount, now - REUSE_SEC)).fetchone()
    if row:
        return row
    recent = db.execute("SELECT COUNT(*) FROM donations WHERE chat_id=? AND created_at>?",
                        (chat_id, now - RECENT_SEC)).fetchone()[0]
    if recent >= RECENT_LIMIT:
        raise DonationError("Слишком много попыток подряд. Попробуй через несколько минут.")
    donation_id = str(uuid.uuid4())
    db.execute("INSERT INTO donations (id, chat_id, amount, status, created_at) VALUES (?, ?, ?, 'new', ?)",
               (donation_id, chat_id, amount, now))
    db.commit()
    me = await bot.me()
    body = {"amount": {"value": f"{amount}.00", "currency": "RUB"}, "capture": True,
            # One-off payment: without this the checkout page offers to allow automatic charges.
            "save_payment_method": False,
            "confirmation": {"type": "redirect", "return_url": f"https://t.me/{me.username}"},
            "description": DESCRIPTION, "metadata": {"donation_id": donation_id}}
    # The outcome of a timeout or a 5xx is unknown: the same key returns the same payment.
    for attempt in range(2):
        status, data = await _call("POST", API, body=body, key=donation_id)
        if 0 < status < 500:
            break
        if attempt == 0:
            await asyncio.sleep(1)
    confirmation = data.get("confirmation")
    url = confirmation.get("confirmation_url") if isinstance(confirmation, dict) else None
    if status != 200 or not data.get("id") or not str(url or "").startswith("https://"):
        _update(donation_id, status="failed")
        if status >= 400:
            await _report(bot, status, data)
        raise DonationError("Не получилось создать платёж. Попробуй чуть позже.")
    _update(donation_id, status="pending", payment_id=str(data["id"]), url=url, test=int(data.get("test") is True))
    _reported.clear()
    return get(donation_id)


def _paid_in_full(row, data: dict) -> bool:
    amount = data.get("amount")
    try:
        return (data.get("id") == row["payment_id"] and amount["currency"] == "RUB"
                and Decimal(amount["value"]) == row["amount"])
    except (TypeError, KeyError, InvalidOperation):
        return False


async def check(bot: Bot, row) -> str:
    """Ask YooKassa about one open payment; returns the current status."""
    if row["status"] != "pending":
        return row["status"]
    _update(row["id"], checked_at=time.time())
    status, data = await _call("GET", f"{API}/{row['payment_id']}")
    if status == 200 and data.get("status") == "canceled":
        db.execute("UPDATE donations SET status='canceled' WHERE id=? AND status='pending'", (row["id"],))
        db.commit()
    elif status == 200 and data.get("status") == "succeeded":
        if not _paid_in_full(row, data):
            log.warning("yookassa: payment of donation %s does not match", row["id"])
            return "pending"
        db.execute("UPDATE donations SET status='succeeded', paid_at=? WHERE id=? AND status='pending'",
                   (time.time(), row["id"]))
        db.commit()
        await thank(bot, row["id"])
    return get(row["id"])["status"]


async def thank(bot: Bot, donation_id: str) -> None:
    """Thank the donor and tell the admins, once: the mark is set before sending."""
    claimed = db.execute("UPDATE donations SET notified=1 WHERE id=? AND status='succeeded' AND notified=0",
                         (donation_id,)).rowcount
    db.commit()
    if not claimed:
        return
    row = get(donation_id)
    note = " (тестовый платёж)" if row["test"] else ""
    await notify(bot, row["chat_id"], f"<h2>{em('donate')} Спасибо!</h2>"
                                      f"<p>Донат <b>{row['amount']} ₽</b> получен{note}. "
                                      f"Он пойдёт на оплату серверов.</p>",
                 kb([btn("Меню", "menu", icon="back")]))
    u = get_user(row["chat_id"])
    for admin in ADMIN_IDS:
        if admin != row["chat_id"]:
            await notify(bot, admin, f"<h3>{em('donate')} Донат {row['amount']} ₽{note}</h3>"
                         + (user_table(u) if u else ""),
                         kb([btn("Написать", f"msg:{row['chat_id']}", style="primary", icon="message")] if u else [],
                            [btn("Меню", "menu", icon="back")]))


async def poll(bot: Bot, *, now: float | None = None) -> None:
    now = time.time() if now is None else now
    for row in db.execute("SELECT id FROM donations WHERE status='succeeded' AND notified=0").fetchall():
        await thank(bot, row["id"])
    if not enabled():
        return
    rows = db.execute("SELECT * FROM donations WHERE status='pending' AND created_at>? AND "
                      "(created_at>? OR checked_at<=?) ORDER BY checked_at LIMIT 20",
                      (now - GIVE_UP_SEC, now - FRESH_SEC, now - SLOW_POLL_SEC)).fetchall()
    for row in rows:
        await check(bot, row)


async def payments_loop(bot: Bot) -> None:
    while True:
        try:
            await poll(bot)
        except Exception as e:
            log.warning("donations loop: %s", e)
        await asyncio.sleep(POLL_SEC)

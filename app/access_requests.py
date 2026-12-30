"""Access requests: one decision per request, and every admin sees how it ended."""
import logging

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest

from .config import ADMIN_IDS
from .db import db, get_user
from .ui import btn, em, esc, kb, notify, rich, rich_to_plain, send_view, user_table, with_emoji_fallback

log = logging.getLogger("amnezia-bot")

OUTCOMES = {"approved": ("ok", "Заявка одобрена"), "denied": ("no", "Заявка отклонена")}


def decide(chat_id: int, status: str) -> bool:
    """Close a pending request; False if another admin has already decided."""
    changed = db.execute("UPDATE users SET status=? WHERE chat_id=? AND status='pending'",
                         (status, chat_id)).rowcount
    db.commit()
    return bool(changed)


def is_pending(chat_id: int) -> bool:
    u = get_user(chat_id)
    return bool(u and u["status"] == "pending")


async def announce(bot: Bot, chat_id: int) -> None:
    """Send a new request to all admins and remember the messages."""
    for admin in ADMIN_IDS:
        if not is_pending(chat_id):
            return      # decided while the remaining admins were being notified
        try:
            sent = await send_view(
                bot, admin, f"<h3>{em('bell')} Новая заявка на VPN</h3>" + user_table(get_user(chat_id)),
                kb([btn("Одобрить", f"ok:{chat_id}", style="success", icon="ok"),
                    btn("Отклонить", f"no:{chat_id}", style="danger", icon="no")],
                   [btn("Карточка", f"u:{chat_id}", icon="user")]))
        except Exception as e:
            log.warning("access request to admin %s failed: %s", admin, e)
            continue
        db.execute("INSERT OR REPLACE INTO access_notices (chat_id, admin_id, message_id) VALUES (?, ?, ?)",
                   (chat_id, admin, sent.message_id))
        db.commit()
    if not is_pending(chat_id):     # decided while the last message was on its way
        await close(bot, chat_id)


def mark_opened(admin_id: int, message_id: int) -> None:
    """The admin turned the notice into another screen: it must not be overwritten later."""
    db.execute("UPDATE access_notices SET opened=1 WHERE admin_id=? AND message_id=? AND opened=0",
               (admin_id, message_id))
    # An UPDATE that matches nothing still locks the database for other connections until the commit.
    db.commit()


async def navigation_middleware(handler, event, data):
    if event.message and event.from_user.id in ADMIN_IDS:
        try:
            mark_opened(event.from_user.id, event.message.message_id)
        except Exception as e:
            log.debug("access notice: %s", e)
    return await handler(event, data)


async def _edit(bot: Bot, chat_id: int, message_id: int, text: str, markup) -> bool:
    for make in (lambda t: {"rich_message": rich(t)}, lambda t: {"text": rich_to_plain(t)}):
        try:
            await with_emoji_fallback(lambda t, mk: bot.edit_message_text(
                chat_id=chat_id, message_id=message_id, reply_markup=mk, **make(t)), text, markup)
            return True
        except TelegramBadRequest as e:
            if "not modified" in str(e):
                return True
        except Exception as e:
            log.debug("access notice edit: %s", e)
    return False


async def close(bot: Bot, chat_id: int, decided_by=None) -> None:
    """Replace the request with its outcome for every admin except the one who decided."""
    rows = db.execute("SELECT admin_id, message_id, opened FROM access_notices WHERE chat_id=?",
                      (chat_id,)).fetchall()
    db.execute("DELETE FROM access_notices WHERE chat_id=?", (chat_id,))
    db.commit()
    u = get_user(chat_id)
    if not u or u["status"] not in OUTCOMES:
        return
    icon, title = OUTCOMES[u["status"]]
    text = f"<h3>{em(icon)} {title}</h3>" + user_table(u)
    if decided_by:
        text += f"<p>Решение принял(а) {esc(decided_by.full_name)}. Делать ничего не нужно.</p>"
    else:
        text += "<p>Решение уже принято. Делать ничего не нужно.</p>"
    markup = kb([btn("Открыть карточку", f"u:{chat_id}", icon="user")])
    for row in rows:
        own = decided_by is not None and row["admin_id"] == decided_by.id
        if not row["opened"] and await _edit(bot, row["admin_id"], row["message_id"], text, markup):
            continue
        if not own:
            await notify(bot, row["admin_id"], text, markup)

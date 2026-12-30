"""Донаты: выбор суммы, ссылка на оплату ЮKassa и проверка платежа."""
from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, Message

from .. import donations as D
from ..access import has_access, is_admin
from ..broadcast import fmt_msk
from ..ui import btn, em, esc, kb, kv, show
from .admin import admin_only

router = Router()


class Donate(StatesGroup):
    amount = State()
    goal = State()              # админ меняет сумму сбора


def donate_view():
    text = (f"<h2>{em('donate')} Поддержать проект</h2>"
            f"<p>Серверы стоят денег, и донаты помогают их оплачивать. Это добровольно: "
            f"на доступ к VPN сумма никак не влияет.</p>" + D.progress_text() + "<p>Выбери сумму:</p>")
    presets = [btn(f"{amount} ₽", f"donate:a:{amount}") for amount in D.AMOUNTS]
    return text, kb(presets[:2], presets[2:], [btn("Другая сумма", "donate:own", icon="edit")],
                    [btn("Меню", "menu", icon="back")])


def payment_view(row):
    return (f"<h3>{em('donate')} Донат {row['amount']} ₽</h3>"
            f"<p>Оплата откроется на странице ЮKassa. Когда платёж пройдёт, я напишу сюда.</p>",
            kb([btn(f"Оплатить {row['amount']} ₽", url=row["url"], style="success", icon="donate")],
               [btn("Проверить оплату", f"donate:c:{row['id']}", icon="refresh")],
               [btn("Другая сумма", "donate", icon="back")]))


async def denied(cb: CallbackQuery) -> bool:
    if not has_access(cb.from_user.id):
        await cb.answer("Доступ не выдан", show_alert=True)
        return True
    if not D.available(cb.from_user.id):
        await cb.answer("Донаты сейчас не принимаются", show_alert=True)
        return True
    return False


@router.callback_query(F.data == "donate")
async def cb_donate(cb: CallbackQuery, state: FSMContext):
    if await denied(cb):
        return
    await state.clear()
    await show(cb, *donate_view())
    await cb.answer()


@router.callback_query(F.data.startswith("donate:a:"))
async def cb_amount(cb: CallbackQuery, state: FSMContext, bot: Bot):
    if await denied(cb):
        return
    await state.clear()
    await cb.answer("Создаю платёж…")      # ЮKassa может отвечать дольше, чем живёт нажатие
    try:
        row = await D.create(bot, cb.from_user.id, D.parse_amount(cb.data[9:]))
    except D.DonationError as e:
        return await show(cb, f"<p>{em('warn')} {esc(e)}</p>", kb([btn("Назад", "donate", icon="back")]))
    await show(cb, *payment_view(row))


@router.callback_query(F.data == "donate:own")
async def cb_own(cb: CallbackQuery, state: FSMContext):
    if await denied(cb):
        return
    await state.set_state(Donate.amount)
    await show(cb, f"<h3>{em('edit')} Другая сумма</h3>"
                   f"<p>Напиши сумму в рублях, от {D.MIN_AMOUNT} до {D.MAX_AMOUNT}.</p>",
               kb([btn("Отмена", "donate", icon="no")]))
    await cb.answer()


@router.message(Donate.amount, F.text)
async def own_amount(m: Message, state: FSMContext, bot: Bot):
    if not has_access(m.from_user.id) or not D.available(m.from_user.id):
        return await state.clear()
    try:
        amount = D.parse_amount(m.text)
        await state.clear()
        row = await D.create(bot, m.from_user.id, amount)
    except D.DonationError as e:
        return await show(m, f"<p>{em('warn')} {esc(e)}</p>", kb([btn("Назад", "donate", icon="back")]))
    await show(m, *payment_view(row))


@router.callback_query(F.data.startswith("donate:c:"))
async def cb_check(cb: CallbackQuery, bot: Bot):
    row = D.get(cb.data[9:])
    if not row or row["chat_id"] != cb.from_user.id:
        return await cb.answer("Платёж не найден", show_alert=True)
    status = await D.check(bot, row)
    if status == "succeeded":
        await cb.answer("Оплачено, спасибо!")
        return await show(cb, f"<p>{em('ok')} Донат {row['amount']} ₽ оплачен. Спасибо!</p>",
                          kb([btn("Меню", "menu", icon="back")]))
    if status == "canceled":
        await cb.answer("Платёж отменён или истёк")
        return await show(cb, *donate_view())
    await cb.answer("Оплата пока не поступила. Если уже оплатил, подожди минуту.", show_alert=True)


# ============================================================== админка ===

def admin_view():
    text = f"<h2>{em('donate')} Донаты</h2>" + D.progress_text()
    since = D.goal()[1]
    text += kv([("Цель", f"<b>{D.money(D.goal()[0])}</b>"), ("Собрано", f"<b>{D.money(D.collected())}</b>"),
                ("Счёт идёт", f"с {fmt_msk(since)}" if since else "с первого доната")])
    if not D.enabled():
        text += (f"<blockquote>{em('warn')} ЮKassa не настроена: заполни YOOKASSA_SHOP_ID и "
                 f"YOOKASSA_SECRET_KEY в .env.</blockquote>")
    elif D.is_test_shop():
        text += (f"<blockquote>{em('warn')} Подключён тестовый магазин: донаты видят только админы, "
                 f"в счётчике тестовые платежи.</blockquote>")
    return text, kb([btn("Изменить цель", "adm:donate:goal", icon="edit"),
                     btn("Сбросить счётчик", "adm:donate:reset", icon="reset")],
                    [btn("Обновить", "adm:donate", icon="refresh")],
                    [btn("Админка", "adm", icon="back")])


@router.callback_query(F.data == "adm:donate")
@admin_only
async def cb_admin(cb: CallbackQuery, state: FSMContext):
    await state.clear()
    await show(cb, *admin_view())
    await cb.answer()


@router.callback_query(F.data == "adm:donate:goal")
@admin_only
async def cb_goal(cb: CallbackQuery, state: FSMContext):
    await state.set_state(Donate.goal)
    await show(cb, f"<h3>{em('edit')} Сколько нужно собрать?</h3>"
                   f"<p>Сейчас {D.money(D.goal()[0])}. Напиши новую сумму в рублях.</p>",
               kb([btn("Отмена", "adm:donate", icon="no")]))
    await cb.answer()


@router.message(Donate.goal, F.text)
async def goal_input(m: Message, state: FSMContext):
    if not is_admin(m.from_user.id):
        return await state.clear()
    try:
        amount = D.parse_amount(m.text, D.MAX_GOAL)
    except D.DonationError as e:
        return await show(m, f"<p>{em('warn')} {esc(e)}</p>", kb([btn("Отмена", "adm:donate", icon="no")]))
    D.set_goal(amount)
    await state.clear()
    await show(m, *admin_view())


@router.callback_query(F.data == "adm:donate:reset")
@admin_only
async def cb_reset_ask(cb: CallbackQuery):
    await show(cb, f"<h3>{em('reset')} Сбросить счётчик?</h3>"
                   f"<p>Собрано {D.money(D.collected())}. Счёт начнётся с нуля, цель не изменится.</p>",
               kb([btn("Да, сбросить", "adm:donate:resetok", style="danger", icon="reset"),
                   btn("Отмена", "adm:donate", icon="no")]))
    await cb.answer()


@router.callback_query(F.data == "adm:donate:resetok")
@admin_only
async def cb_reset(cb: CallbackQuery):
    D.reset_counter()
    await cb.answer("Счётчик сброшен")
    await show(cb, *admin_view())

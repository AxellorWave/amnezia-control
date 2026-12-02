"""Retired client routing callbacks; ordinary users cannot change routing."""
from aiogram import F, Router
from aiogram.types import CallbackQuery

from ..access import has_access, is_admin
from ..guides import routing_notice
from ..ui import show


router = Router()


@router.callback_query(F.data == "routes")
@router.callback_query(F.data.startswith("rt:"))
async def cb_routes(cb: CallbackQuery):
    if not cb.from_user or not has_access(cb.from_user.id):
        return await cb.answer("Доступ не выдан", show_alert=True)
    if is_admin(cb.from_user.id) and cb.message and cb.message.chat.type == "private":
        from .server_policy import home_view
        await show(cb, *home_view())
    else:
        await show(cb, *routing_notice())
    await cb.answer()

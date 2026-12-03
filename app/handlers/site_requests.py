"""Private user reports and administrator review, without route mutation."""
from datetime import datetime
import sqlite3
import uuid

from aiogram import F, Router
from aiogram.dispatcher.event.bases import UNHANDLED
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup

from .. import site_requests as store
from ..config import ADMIN_IDS
from ..db import DB_PATH
from ..ui import btn, em, esc, kb, notify, show

router = Router()
db = store.connect(DB_PATH)


class Report(StatesGroup):
    address = State()
    description = State()
    confirm = State()
    reply = State()
    reply_confirm = State()


def private(event, *, admin=False):
    message = getattr(event, 'message', event)
    return bool(message and message.chat.type == 'private' and message.chat.id == event.from_user.id
                and store.allowed(db, event.from_user.id, admin=admin))


def card(row, uid):
    admin = uid in ADMIN_IDS
    text = (f"<h2>{em('message')} Заявка №{row['id']}</h2>"
            f"<p><b>{store.STATUSES[row['status']]}</b></p>"
            f"<p>Сайт: <code>{esc(row['website'])}</code></p>"
            f"<p>{esc(row['description']) or 'Описание не добавлено.'}</p>")
    if admin:
        user = db.execute('SELECT name,username FROM users WHERE chat_id=?', (row['chat_id'],)).fetchone()
        name = user['name'] if user else str(row['chat_id'])
        text += f"<p>Отправитель: {esc(name)} · <code>{row['chat_id']}</code></p>"
    last_reply = db.execute("SELECT reply FROM site_request_events WHERE request_id=? AND reply<>'' ORDER BY id DESC LIMIT 1", (row['id'],)).fetchone()
    if last_reply:
        text += f"<p><b>Ответ администратора:</b> {esc(last_reply[0])}</p>"
    history = db.execute('SELECT status,created_at FROM site_request_events WHERE request_id=? ORDER BY id DESC LIMIT 4', (row['id'],)).fetchall()
    text += '<p>' + '<br>'.join(datetime.fromtimestamp(event['created_at']).strftime('%d.%m %H:%M') + ' · ' + store.STATUSES[event['status']] for event in history) + '</p>'
    rows = []
    if admin:
        rows += [[btn('В работу', f"sr:work:{row['id']}", icon='pending'),
                  btn('Ответить / закрыть', f"sr:answer:{row['id']}", icon='message')],
                 [btn('Маршрутизация', 'sp', icon='globe')]]
    rows.append([btn('Все заявки' if admin else 'Мои заявки', 'sr:queue:open:0' if admin else 'sr:mine:0', icon='back')])
    return text, kb(*rows)


def request_list(uid, *, admin=False, closed=False, page=0):
    rows = store.listing(db, uid, admin=admin, closed=closed, page=page)
    title = ('Закрытые заявки' if closed else 'Заявки по сайтам') if admin else 'Мои заявки'
    buttons = [[btn(f"№{row['id']} · {store.STATUSES[row['status']]} · {row['website'][:38]}", f"sr:view:{row['id']}", icon='message')] for row in rows[:10]]
    prefix = 'sr:queue:' + ('closed' if closed else 'open') if admin else 'sr:mine'
    navigation = []
    if page:
        navigation.append(btn('Назад', prefix+f':{page-1}', icon='back'))
    if len(rows) > 10:
        navigation.append(btn('Дальше →', prefix+f':{page+1}'))
    if navigation:
        buttons.append(navigation)
    if admin:
        buttons.append([btn('Открытые', 'sr:queue:open:0', icon='pending'), btn('Закрытые', 'sr:queue:closed:0', icon='ok')])
    else:
        buttons.append([btn('Сообщить о сайте', 'sr:new', icon='add')])
    buttons.append([btn('Админка' if admin else 'Меню', 'adm' if admin else 'menu', icon='back')])
    return f"<h2>{em('message')} {title}</h2>" + ('<p>Выбери заявку.</p>' if rows else '<p>Заявок пока нет.</p>'), kb(*buttons)


async def send_event(bot, recipient, request, event):
    text = (f"<h3>{em('message')} {'Не работает сайт' if event['status']=='new' else 'Обновление заявки'} · №{request['id']}</h3>"
            f"<p><code>{esc(request['website'])}</code></p>"
            f"<p><b>{store.STATUSES[event['status']]}</b></p>")
    text += '<p>' + esc(request['description'] if event['status'] == 'new' else event['reply']) + '</p>'
    if event['status'] == 'new':
        user = db.execute('SELECT name FROM users WHERE chat_id=?', (request['chat_id'],)).fetchone()
        text += f"<p>Отправитель: {esc(user[0] if user else '')} · <code>{request['chat_id']}</code></p>"
    return await notify(bot, recipient, text, kb([btn('Открыть заявку', f"sr:view:{request['id']}", icon='message')]))


async def preview(message, state):
    data = await state.get_data()
    await state.set_state(Report.confirm)
    await show(message, '<h3>Отправить заявку?</h3><p><code>' + esc(data['website']) + '</code></p><p>' + esc(data.get('description', '')) + '</p><p>Администратор проверит сайт и при необходимости добавит адреса в маршрутизацию.</p>',
               kb([btn('Отправить', 'sr:send', icon='ok'), btn('Отмена', 'sr:mine:0', icon='no')]))


@router.callback_query(F.data.startswith('sr:'))
async def callback(cb, state: FSMContext):
    action = cb.data.split(':')[1]
    admin_action = action in ('queue', 'work', 'answer', 'reply')
    if not private(cb, admin=admin_action):
        return await cb.answer('Доступ не выдан', show_alert=True)
    uid = cb.from_user.id
    parts = cb.data.split(':')
    try:
        if action == 'new':
            await state.clear()
            await state.set_state(Report.address)
            await state.update_data(submission=str(uuid.uuid4()))
            await show(cb, '<h3>Не работает сайт</h3><p>Пришли URL или домен, например <code>example.com</code>. Не присылай пароли и ссылки для входа в аккаунт. Параметры после ? и # не сохраняются.</p><p>Если не подключается сам VPN, вернись в меню → «Не работает VPN».</p>', kb([btn('Мои заявки', 'sr:mine:0', icon='back')]))
        elif action in ('mine', 'queue'):
            await state.clear()
            await show(cb, *request_list(uid, admin=action=='queue', closed=action=='queue' and parts[2]=='closed', page=int(parts[-1])))
        elif action == 'view':
            await state.clear()
            await show(cb, *card(store.get(db, uid, int(parts[2])), uid))
        elif action == 'skip':
            if await state.get_state() != Report.description.state:
                raise ValueError('Открой форму заново.')
            await state.update_data(description='')
            await preview(cb, state)
        elif action == 'send':
            if await state.get_state() != Report.confirm.state:
                raise ValueError('Открой «Мои заявки»: возможно, заявка уже отправлена.')
            data = await state.get_data()
            identifier = store.create(db, uid, data['submission'], data['website'], data.get('description', ''))
            await state.clear()
            await show(cb, *card(store.get(db, uid, identifier), uid))
        elif action == 'work':
            row = store.get(db, uid, int(parts[2]))
            store.update(db, uid, row['id'], 'in_progress', expected=row['updated_at'])
            await state.clear()
            await show(cb, *card(store.get(db, uid, row['id']), uid))
        elif action == 'answer':
            row = store.get(db, uid, int(parts[2]))
            await state.clear()
            await state.set_state(Report.reply)
            await state.update_data(request_id=row['id'], expected=row['updated_at'])
            await show(cb, f"<h3>Ответ на заявку №{row['id']}</h3><p>Напиши ответ пользователю, до 800 символов. Затем выбери, закрыть заявку или оставить в работе.</p>", kb([btn('Отмена', f"sr:view:{row['id']}", icon='back')]))
        elif action == 'reply':
            if await state.get_state() != Report.reply_confirm.state:
                raise ValueError('Открой заявку заново.')
            data = await state.get_data()
            if int(parts[2]) != data['request_id']:
                raise ValueError('Открой заявку заново.')
            store.update(db, uid, data['request_id'], parts[3], data['reply'], expected=data['expected'])
            await state.clear()
            await show(cb, *card(store.get(db, uid, data['request_id']), uid))
        else:
            raise ValueError('Действие не найдено.')
    except PermissionError:
        return await cb.answer('Нет доступа к этой заявке', show_alert=True)
    except sqlite3.OperationalError:
        return await cb.answer('Не удалось сохранить заявку. Повтори действие через несколько секунд.', show_alert=True)
    except ValueError as error:
        if str(error).startswith(('Заявки уже', 'Заявка уже')):
            return await cb.answer(str(error), show_alert=True)
        return await cb.answer('Не удалось выполнить действие. Проверь ввод или открой заявку заново.', show_alert=True)
    except (KeyError, IndexError):
        return await cb.answer('Не удалось выполнить действие. Проверь ввод или открой заявку заново.', show_alert=True)
    await cb.answer()


@router.message(Report.address)
@router.message(Report.description)
@router.message(Report.reply)
async def input_message(message, state: FSMContext):
    current = await state.get_state()
    if not private(message, admin=current == Report.reply.state):
        await state.clear()
        return
    if message.text and message.text.startswith('/'):
        await state.clear()
        return UNHANDLED
    if not message.text:
        return await show(message, '<p>Пришли текстом, пожалуйста.</p>')
    try:
        if current == Report.address.state:
            address = store.website(message.text)
            await state.update_data(website=address)
            await state.set_state(Report.description)
            await show(message, '<h3>Что происходит?</h3><p>Коротко опиши проблему. Можно указать приложение и протокол VPN. До 800 символов.</p>', kb([btn('Без описания', 'sr:skip', icon='ok'), btn('Отмена', 'sr:mine:0', icon='no')]))
        elif current == Report.description.state:
            await state.update_data(description=store._text(message.text))
            await preview(message, state)
        elif current == Report.reply.state:
            reply = store._text(message.text)
            if not reply:
                raise ValueError('Ответ не должен быть пустым.')
            data = await state.get_data()
            store.get(db, message.from_user.id, data['request_id'])
            await state.update_data(reply=reply)
            await state.set_state(Report.reply_confirm)
            prefix = f"sr:reply:{data['request_id']}:"
            await show(message, '<h3>Отправить ответ</h3><p>' + esc(reply) + '</p>', kb(
                [btn('Решено', prefix+'resolved', icon='ok'), btn('Отклонить', prefix+'rejected', icon='no')],
                [btn('Оставить в работе', prefix+'in_progress', icon='pending')],
                [btn('Отмена', f"sr:view:{data['request_id']}", icon='back')]))
    except ValueError as error:
        await show(message, '<p>' + esc(str(error)) + '</p>', kb([btn('Отмена', 'sr:mine:0', icon='no')]))
    except PermissionError:
        await state.clear()
    except sqlite3.OperationalError:
        await show(message, '<p>База временно недоступна. Повтори сообщение через несколько секунд.</p>')

"""Private administrator SSH onboarding. Installation follows inventory separately."""
import asyncio
import functools
import io
import ipaddress
import json
import hashlib
import os
import time
import uuid
from datetime import datetime, timezone

from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup

from ..access import is_admin
from .. import detect
from ..config import DB_PATH
from ..jobs import JobStore
from ..job_progress import watch
from ..server_inventory import (approval_details, approve_inventory, configured_vault,
                                enqueue_inventory, register_target)
from ..ssh import SSHUnavailable, Target
from ..ui import btn, em, esc, kb, kv, show, fmt_bytes
from ..vault import SecretUnavailable
from ..node_setup import enqueue_setup, preview_details, approve_setup, SetupError
from ..node_agent_setup import enqueue_agent, revoke_agent, migrate as migrate_agent
from ..link_setup import enqueue_links, approve_links, preview_details as links_preview
from ..bot_egress import enqueue_egress, approve_egress, preview_details as egress_preview
from ..link_checks import enqueue_check, migrate as migrate_checks


router = Router()
MAX_KEY_SIZE = 64 * 1024


class AddServer(StatesGroup):
    address = State()
    port = State()
    username = State()
    mode = State()
    authentication = State()
    password = State()
    key = State()
    passphrase = State()
    sudo_choice = State()
    sudo_password = State()


def private_admin(handler):
    @functools.wraps(handler)
    async def wrapped(cb, *args, **kwargs):
        if (not cb.from_user or not is_admin(cb.from_user.id) or not cb.message
                or cb.message.chat.type != "private"
                or cb.message.chat.id != cb.from_user.id):
            return await cb.answer("Доступно только администратору в личном диалоге", show_alert=True)
        return await handler(cb, *args, **kwargs)
    return wrapped


def _message_allowed(message):
    return (message.from_user and is_admin(message.from_user.id)
            and message.chat.type == "private" and message.chat.id == message.from_user.id)


def _store_action(action):
    store = JobStore(DB_PATH)
    try:
        migrate_checks(store.conn)
        return action(store)
    finally:
        store.close()


async def _discard(state):
    data = await state.get_data()
    if data.get("credential_ref"):
        try:
            await asyncio.to_thread(configured_vault().delete, data["credential_ref"])
        except SecretUnavailable:
            pass
    await state.clear()


def servers_view():
    def view(store):
        nodes = store.conn.execute("SELECT id,name FROM nodes WHERE kind='foreign' ORDER BY created_at").fetchall()
        protocols = []
        for protocol, title in (("awg", "AmneziaWG"), ("xray", "VLESS"), ("hy2", "Hysteria 2")):
            state = detect.get(protocol)
            if state:
                protocols.append((title, f"{em('online') if state['state']=='running' else em('offline')} " +
                                  ("включён" if state["state"] == "running" else "выключен")))
        title = "🇷🇺 Россия · вход VPN" if nodes else "Основной сервер · вход VPN"
        text = f"<h2>{em('server')} Серверы</h2><h3>{title}</h3>"
        text += kv([("Telegram-бот", f"{em('online')} на связи"), *protocols])
        ingress = store.conn.execute("SELECT address FROM ssh_hosts WHERE node_id='local'").fetchone()
        if ingress:
            text += f"<p>Вход VPN и прямой выход: <code>{esc(ingress[0])}</code></p>"
        if not protocols:
            text += "<p>VPN-протоколы ещё не установлены.</p>"
        rows = [[btn("Протоколы", "proto", icon="protocols")],
                [btn("Нагрузка серверов", "srv:load", icon="status")]]
        for node in nodes:
            text += _connection_summary(store, node["id"])
            rows.append([btn("Германия · состояние и настройки", f"srv:node:{node['id']}", icon="server")])
        if not nodes:
            text += "<h3>🇩🇪 Германия · зарубежный выход</h3><p>Сервер ещё не добавлен.</p>"
        rows.append([btn("Добавить зарубежный сервер", "srv:add", icon="add")])
        rows.append([btn("История настройки", "srv:history", icon="history")])
        rows.append([btn("Админка", "adm", icon="back")])
        return text, kb(*rows)
    return _store_action(view)


def resources_view():
    from ..node_resources import migrate, STALE_AFTER
    def view(store):
        migrate(store.conn)
        text = f"<h2>{em('status')} Нагрузка серверов</h2>"
        for node in store.conn.execute('SELECT id,name,kind FROM nodes ORDER BY kind DESC,name'):
            label = '🇷🇺 Россия' if node['kind'] == 'ingress' else '🇩🇪 ' + esc(node['name'])
            # The fixed controller identity is also used by legacy inventory.
            if node['id'] == 'local':
                label = '🇷🇺 Россия'
            text += f'<h3>{label}</h3>'
            row = store.conn.execute('SELECT sample,measured_at,error FROM node_resources WHERE node_id=?', (node['id'],)).fetchone()
            if not row or not row[0]:
                text += '<p>Замеров пока нет. Нужен готовый служебный доступ; после настройки первый замер появится в течение минуты.</p>'
                continue
            sample = json.loads(row[0])
            age = time.time() - row[1]
            if row[2] or not 0 <= age <= STALE_AFTER:
                text += '<p>⚠️ Свежий замер недоступен. Ниже последние полученные данные.</p>'
            cpu = f"{sample['cpu_percent']:.1f}%" if sample['cpu_percent'] is not None else 'ожидаем второй замер'
            memory = f"{fmt_bytes(sample['memory_used'])} / {fmt_bytes(sample['memory_total'])} ({100 * sample['memory_used'] / sample['memory_total']:.0f}%)"
            disk = f"{fmt_bytes(sample['disk_used'])} / {fmt_bytes(sample['disk_total'])} ({100 * sample['disk_used'] / sample['disk_total']:.0f}%)"
            speed = ('ожидаем второй замер' if sample['rx_bps'] is None else
                     f"↓ {sample['rx_bps'] / 1e6:.2f} · ↑ {sample['tx_bps'] / 1e6:.2f} Мбит/с")
            counters = (f"↓ {fmt_bytes(sample['rx_bytes'])} · ↑ {fmt_bytes(sample['tx_bytes'])}"
                        if sample['rx_bytes'] is not None else 'недоступно')
            text += kv([('Процессор', cpu + f" · ядер: {sample['cores']}"), ('Память', memory),
                        ('Диск /', disk), ('Сеть · средняя скорость', speed), ('Трафик с запуска ОС', counters)])
            stamp = datetime.fromtimestamp(row[1], timezone.utc).strftime('%d.%m %H:%M:%S UTC')
            window = f" · окно {sample['window_seconds']:.0f} с" if sample['window_seconds'] is not None else ''
            text += f'<footer>Замер {stamp}{window}</footer>'
        text += '<p>Обновление в фоне примерно раз в 30 секунд. Скорость включает весь обмен физического интерфейса; это не тест пропускной способности и не счётчик тарифа.</p>'
        return text, kb([btn('Обновить экран', 'srv:load', icon='refresh')], [btn('Серверы', 'srv', icon='back')])
    return _store_action(view)


@router.callback_query(F.data == 'srv:load')
@private_admin
async def cb_resources(cb):
    await show(cb, *(await asyncio.to_thread(resources_view)))
    await cb.answer()


def _checked_label(healthy, stamp):
    if not stamp or not 0 <= time.time() - stamp <= 90:
        return f"{em('clock')} нужна проверка"
    if healthy is True:
        return f"{em('online')} работает"
    if healthy is False:
        return f"{em('offline')} нет связи"
    return f"{em('warn')} не удалось проверить"


def _connection_summary(store, node_id):
    endpoints = dict(store.conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (node_id,)).fetchall())
    paths = {"link_a": None, "link_b": None}
    stamp, exit_state, active = None, "unknown", "link_a"
    proof = store.conn.execute("SELECT desired,checked_at FROM bot_egress_plans WHERE node_id=? AND checked_at IS NOT NULL ORDER BY checked_at DESC LIMIT 1", (node_id,)).fetchone()
    if proof:
        active = json.loads(proof[0])["active"]
    latest = store.conn.execute("SELECT paths,exit_state,checked_at FROM link_check_results WHERE node_id=? ORDER BY checked_at DESC LIMIT 1", (node_id,)).fetchone()
    if latest:
        paths, exit_state, stamp = json.loads(latest[0]), latest[1], latest[2]
    else:
        links = store.conn.execute("SELECT role,state,checked_at FROM gateway_links WHERE node_id=?", (node_id,)).fetchall()
        stamps = [row[2] for row in links if row[2]]
        stamp = min(stamps) if stamps else None
        paths.update({row[0]: True if row[1] == "transport_verified" else None for row in links})
        if proof and proof[1] and (stamp is None or abs(proof[1] - stamp) < 90):
            exit_state = "verified"
    reserve = "link_b" if active == "link_a" else "link_a"
    text = "<h3>🇩🇪 Германия · зарубежный выход</h3>"
    from ..vless_links import active_transport
    text += "<p>Связь с Германией: " + ("VLESS / TCP" if active_transport(store.conn, node_id) == "vless" else "AmneziaWG / UDP") + ".</p>"
    text += kv([("Активный канал " + active.upper().replace("_", "-"),
                 f"<code>{esc(endpoints.get(active, 'не назначен'))}</code><br/>" + _checked_label(paths.get(active), stamp)),
                ("Резервный канал " + reserve.upper().replace("_", "-"),
                 f"<code>{esc(endpoints.get(reserve, 'не назначен'))}</code><br/>" + _checked_label(paths.get(reserve), stamp)),
                ("Постоянный выход", _checked_label(True if exit_state == "verified" else False if exit_state == "mismatch" else None, stamp))])
    if endpoints.get("exit"):
        text += f"<p>Выходной IP: <code>{esc(endpoints['exit'])}</code></p>"
    if stamp:
        text += f"<footer>Проверено {datetime.fromtimestamp(stamp, timezone.utc).strftime('%d.%m %H:%M UTC')}</footer>"
    else:
        text += "<p>Первичная настройка ещё не завершена.</p>"
    return text


def history_view():
    def view(store):
        jobs = store.conn.execute("SELECT id,operation,step,state FROM server_jobs ORDER BY created_at DESC LIMIT 15").fetchall()
        rows = [[btn(f"{_job_title(job)} · {STATE_NAMES[job['state']]}", f"srv:job:{job['id']}", icon="history")] for job in jobs]
        rows.append([btn("Серверы", "srv", icon="back")])
        return f"<h2>{em('history')} История настройки</h2><p>Проверки, настройки и их результаты.</p>", kb(*rows)
    return _store_action(view)


def node_view(node_id, *, revoke=False):
    if revoke:
        return technical_node_view(node_id, revoke=True)
    def view(store):
        if not store.conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign'", (node_id,)).fetchone():
            raise ValueError("unknown node")
        text = _connection_summary(store, node_id)
        pending = store.conn.execute("SELECT id FROM server_jobs WHERE node_id=? AND state IN ('queued','running','waiting') ORDER BY created_at LIMIT 1", (node_id,)).fetchone()
        rows = []
        if pending:
            text += "<p>Есть незавершённая проверка или настройка.</p>"
            rows.append([btn("Продолжить", f"srv:job:{pending[0]}", icon="play")])
        else:
            rows.append([btn("Проверить связь", f"srv:check:{node_id}", style="primary", icon="refresh")])
            if store.conn.execute("SELECT 1 FROM bot_egress_plans WHERE node_id=? AND checked_at IS NOT NULL", (node_id,)).fetchone():
                rows.append([btn("Выбрать канал A / B", f"srv:channels:{node_id}", icon="edit")])
        rows += [[btn("Технические подробности", f"srv:tech:{node_id}", icon="edit")],
                 [btn("Серверы", "srv", icon="back")]]
        return text, kb(*rows)
    return _store_action(view)


def channels_view(node_id):
    def view(store):
        node_id_checked = str(uuid.UUID(node_id))
        if not store.conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign'", (node_id_checked,)).fetchone():
            raise ValueError("unknown node")
        text = _connection_summary(store, node_id_checked)
        text += ("<p>Выбери канал связи России с Германией. Списки сервисов и постоянный EXIT сохраняются. "
                 "После подтверждения проверим выбранный путь перед изменением маршрута. "
                 "При переключении текущие соединения могут прерваться.</p>")
        endpoints = dict(store.conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (node_id_checked,)).fetchall())
        rows = [[btn(f"Через {label} · {endpoints[role]}", f"srv:channel:{node_id_checked}:{suffix}")]
                for role, label, suffix in (("link_a", "A", "a"), ("link_b", "B", "b")) if role in endpoints]
        rows.append([btn("Назад", f"srv:node:{node_id_checked}", icon="back")])
        return text, kb(*rows)
    return _store_action(view)


@router.callback_query(F.data.startswith("srv:channels:"))
@router.callback_query(F.data.startswith("srv:channel:"))
@private_admin
async def cb_channel(cb):
    try:
        values = cb.data.split(":")
        node_id = str(uuid.UUID(values[2]))
        if values[1] == "channels":
            result = await asyncio.to_thread(channels_view, node_id)
        else:
            if len(values) != 4 or values[3] not in ("a", "b"):
                raise ValueError("invalid channel")
            job_id = await asyncio.to_thread(_store_action, lambda store: enqueue_egress(
                store, node_id, request_id=str(uuid.uuid4()), active="link_" + values[3]))
            result = await asyncio.to_thread(job_view, job_id)
        await show(cb, *result)
        if values[1] == "channel":
            watch(cb.message, job_id, job_view)
    except (ValueError, KeyError, IndexError, SecretUnavailable):
        return await cb.answer("Каналы ещё не готовы или параметры изменились. Обнови состояние сервера.", show_alert=True)
    await cb.answer()


def _agent_target(store, node_id):
    migrate_agent(store.conn)
    node_id = str(uuid.UUID(node_id))
    node = store.conn.execute("SELECT name FROM nodes WHERE id=? AND kind='foreign'", (node_id,)).fetchone()
    if not node:
        raise ValueError("unknown foreign node")
    authority = store.conn.execute("SELECT hostname FROM controller_identity WHERE singleton=1").fetchone()
    url = os.getenv("NODE_CONTROL_URL", "").strip()
    if not url and authority:
        url = f"https://{authority[0]}:18443"
    service = store.conn.execute("SELECT state FROM node_services WHERE node_id=?", (node_id,)).fetchone()
    certificate = store.conn.execute("SELECT id,state FROM node_certificates WHERE node_id=? ORDER BY created_at DESC LIMIT 1", (node_id,)).fetchone()
    target = store.conn.execute("SELECT revision FROM ssh_hosts WHERE node_id=?", (node_id,)).fetchone()
    # Confirmation is tied to the displayed URL, SSH revision and identity state.
    confirmation = hashlib.sha256(json.dumps([node_id, url, list(target) if target else None,
        list(certificate) if certificate else None]).encode()).hexdigest()[:12]
    return node[0], url, bool(authority and service and service[0] == "ready"), confirmation


def technical_node_view(node_id, *, revoke=False):
    def view(store):
        name, url, ready, confirmation = _agent_target(store, node_id)
        text = f"<h3>{esc(name)}</h3><p>Исходящая служебная связь Германия → РФ.</p>"
        rows = []
        endpoints = store.conn.execute("SELECT role,address,state FROM node_endpoints WHERE node_id=? ORDER BY role", (node_id,)).fetchall()
        for endpoint in endpoints:
            role = {"exit": "EXIT (защищён)", "link_a": "LINK-A", "link_b": "LINK-B"}[endpoint["role"]]
            text += f"<p>{role}: <code>{esc(endpoint['address'])}</code>.</p>"
        local_service = store.conn.execute("SELECT state FROM node_services WHERE node_id='local'").fetchone()
        if revoke:
            text += "<p>Отозвать все служебные TLS-сертификаты этого узла? Отчёты будут отклоняться до нового подключения агента.</p>"
            rows.append([btn("Отозвать сертификаты", f"srv:revoke:{node_id}:{confirmation}", icon="revoke")])
        elif ready:
            text += "<p>Служебное подключение настроено. Отчёты об IP поступают автоматически.</p>"
        else:
            text += "<p>Сначала подготовь служебный SSH-доступ и TLS-контроллер по docs/node-reporting.md.</p>"
        report = store.conn.execute("SELECT seen_at,condition FROM node_reports WHERE node_id=?", (node_id,)).fetchone()
        if report:
            from datetime import datetime, timezone
            stamp = datetime.fromtimestamp(report[0], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            condition = json.loads(report[1])
            missing = condition.get("missing", [])
            new = condition.get("new", [])
            description = "Все назначенные IP присутствуют. Новых адресов нет."
            if missing or new:
                description = ("Не обнаружены: " + ", ".join(missing) + ". " if missing else "")
                description += ("Новые адреса: " + ", ".join(new) + "." if new else "")
            text += f"<p>Последний отчёт: {stamp}.<br/>{esc(description)}</p>"
        rows.append([btn("Состояние сервера", f"srv:node:{node_id}", icon="back")])
        return text, kb(*rows)
    return _store_action(view)


@router.callback_query(F.data.startswith("srv:node:"))
@router.callback_query(F.data.startswith("srv:tech:"))
@router.callback_query(F.data.startswith("srv:revask:"))
@private_admin
async def cb_node(cb):
    try:
        view = technical_node_view if cb.data.startswith("srv:tech:") else node_view
        await show(cb, *(await asyncio.to_thread(view, str(uuid.UUID(cb.data.split(":")[2])),
                                                revoke=cb.data.startswith("srv:revask:"))))
    except (ValueError, KeyError):
        return await cb.answer("Узел не найден", show_alert=True)
    await cb.answer()


@router.callback_query(F.data == "srv:history")
@private_admin
async def cb_history(cb):
    await show(cb, *(await asyncio.to_thread(history_view)))
    await cb.answer()


@router.callback_query(F.data.startswith("srv:check:"))
@private_admin
async def cb_check(cb):
    try:
        node_id = str(uuid.UUID(cb.data.split(":")[2]))
        job_id = await asyncio.to_thread(_store_action, lambda store: enqueue_check(store, node_id, request_id=str(uuid.uuid4())))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
        watch(cb.message, job_id, job_view)
    except (ValueError, KeyError, IndexError, SecretUnavailable):
        return await cb.answer("Первичная настройка соединения ещё не завершена. Открой настройки сервера.", show_alert=True)
    await cb.answer()


@router.callback_query(F.data.startswith("srv:enroll:"))
@router.callback_query(F.data.startswith("srv:revoke:"))
@private_admin
async def cb_agent(cb):
    try:
        _, action, node_id, confirmation = cb.data.split(":")
        node_id = str(uuid.UUID(node_id))
        def apply(store):
            _, url, ready, current = _agent_target(store, node_id)
            if confirmation != current:
                raise ValueError("agent plan changed")
            if action == "revoke":
                revoke_agent(store.conn, node_id)
                return None
            if not ready:
                raise ValueError("controller not ready")
            return enqueue_agent(store, configured_vault(), node_id, url,
                                 request_id=str(uuid.uuid5(uuid.UUID(node_id), "agent:" + confirmation)))
        job_id = await asyncio.to_thread(_store_action, apply)
        await show(cb, *(await asyncio.to_thread(job_view, job_id) if job_id else await asyncio.to_thread(node_view, node_id)))
    except SetupError:
        return await cb.answer("Обнови исполнитель узла через SSH-мастер с проверкой плана, затем повтори подключение агента.", show_alert=True)
    except (ValueError, SecretUnavailable):
        return await cb.answer("План изменился или контроллер не готов. Обнови карточку узла.", show_alert=True)
    await cb.answer()


STATE_NAMES = {"queued": "в очереди", "running": "выполняется", "waiting": "ждёт подтверждения",
               "succeeded": "готово", "failed": "ошибка", "cancelled": "отменена"}


def _job_title(job):
    if job["step"] == "check_connection":
        return "Проверка связи с Германией"
    return {"inventory": "Проверка сервера", "bootstrap": "Настройка сервера",
            "adopt": "Подключение сервера", "configure_links": "Настройка связи с Германией",
            "apply_routes": "Настройка зарубежного выхода"}.get(job["operation"], "Настройка")


def _step_title(step):
    return {"pending": "Ожидаем запуска", "verify_host_key": "Проверь отпечаток SSH-сервера",
            "approve_setup": "Подтверди план настройки", "approve_links": "Подтверди настройку соединения",
            "approve_bot_egress": "Подтверди зарубежный выход", "check_connection": "Проверяем оба канала и выходной адрес",
            "check_selected_link": "Проверяем выбранный канал перед переключением",
            "inspect_vless_links": "Проверяем готовность серверов",
            "configure_vless_links": "Настраиваем защищённую связь с Германией",
            "verify_vless_links": "Проверяем TCP и UDP по каждому каналу",
            "activate_vless_links": "Переключаем межсерверную связь",
            "restore_legacy_links": "Восстанавливаем прежние каналы",
            'migration_network': 'Готовим каналы и защищённую маршрутизацию нового хоста',
            'migration_restore_awg': 'Восстанавливаем AmneziaWG с прежними ключами',
            'migration_restore_xray': 'Восстанавливаем VLESS с прежней идентичностью',
            'migration_restore_hy2': 'Восстанавливаем Hysteria2 и сертификаты',
            "verify_service_links": "Проверяем основное и резервное соединения",
            "verify_bot_egress": "Проверяем фактический выходной адрес",
            "verify_node_agent": "Проверяем обмен состоянием серверов",
            "install_executor": "Готовим сервер", "verify_service_access": "Проверяем доступ после настройки"}.get(step, "Проверяем и настраиваем сервер")


ERROR_NAMES = {
    'migration_conflict': 'На новом хосте найдена существующая или частично установленная конфигурация. Она сохранена. Проверь её через инвентаризацию и согласованный adopt либо выбери чистый хост.',
    'migration_setup_failed': 'Локальная подготовка переезда не завершена. Проверь исполнителя и журнал задачи. Управление Германией и polling в standby не включаются.',
    "vless_path_unavailable": "Не удалось подтвердить TCP и UDP по выбранному каналу VLESS. Проверь связь и настройку зарубежного сервера.",
    "vless_setup_failed": "Настройка VLESS не завершена. Проверь доступность исполнителей, занятые порты и журнал задачи. Прямой обход через РФ не включается.",
    "selected_link_unavailable": "Выбранный канал не прошёл проверку обмена. Активный канал не изменён. Проверь связь и повтори попытку.",
    "egress_setup_failed": "Не удалось настроить выход бота. Проверь версии исполнителей, конфликты firewall и наличие EXIT. Прямой обход не включается.",
    "verification_failed": "Фактический выход через EXIT не подтверждён. Готовность не заявлена.",
    "link_setup_failed": "Не удалось подготовить AWG-каналы. Проверь конфликты портов, интерфейсов и версию исполнителей. Чужие ресурсы не удаляются.",
    "link_verification_failed": "Реальный обмен по одному из служебных AWG-каналов не подтверждён. Проверь UDP-порты и firewall провайдера; готовность выхода не заявлена.",
    "node_update_required": "Версия исполнителя узла требует обновления через SSH-мастер и новый предпросмотр плана.",
    "agent_connection_unverified": "Исходящая TLS-связь агента не подтверждена. Проверь адрес контроллера, сертификаты и доступность TCP-порта управления (по умолчанию 18443).",
    "unsupported_platform": "Платформа не поддерживается установщиком. Нужен Debian 12+ или Ubuntu 22+ на amd64.",
    "root_privileges_required": "Не удалось получить root для установщика. Проверь права sudo именно на Python-исполнитель.",
    "compatible_installation_required": "Совместимая управляемая установка не найдена. Существующий пользовательский AWG сохраняется; выбери «Настроить новый» для отдельных служебных компонентов.",
    "node_identity_mismatch": "Идентичность удалённого узла не совпала. Требуется проверка администратора.",
    "node_busy": "На узле ещё выполняется другая операция. Дождись её завершения и повтори проверку.",
    "node_setup_failed": "Не удалось подготовить узел. Сохранившийся план можно проверить и повторить с новыми SSH-данными; чужие ресурсы не удаляются.",
    "host_key_changed": "Host key изменился. Проверь сервер через независимый канал.",
    "credential_unavailable": "Учётные данные отсутствуют или истёк срок их хранения. Запусти мастер заново.",
    "ssh_unavailable": "Не удалось подключиться или выполнить проверку по SSH. Проверь доступ и права.",
    "validation_failed": "Параметры изменились или ответ сервера некорректен. Запусти новую проверку.",
    "lease_expired": "Исполнитель остановился или потерял владение задачей.",
}


def job_view(job_id):
    def view(store):
        job = store.get(str(uuid.UUID(job_id)))
        if not job:
            raise ValueError("unknown operation")
        text = (f"<h2>{em('server')} {_job_title(job)}</h2>"
                f"<p><b>{STATE_NAMES[job['state']].capitalize()}</b> · {job['progress']}%</p>"
                f"<p>{_step_title(job['step'])}</p>")
        rows = []
        if job["state"] == "waiting" and job["step"] == "approve_bot_egress":
            details = egress_preview(store, job["id"])
            label = details['active'].upper().replace('_', '-')
            text += (f"<p>Канал связи: <b>{label}</b> · <code>{esc(details['endpoints'][details['active']]['address'])}</code>. "
                     f"Постоянный выход: <code>{esc(details['endpoints']['exit']['address'])}</code>.</p>"
                     "<p>Выбранный канал будет проверен перед изменением маршрута. Через него пойдут назначения германского списка и связь бота с Telegram. "
                     "Остальные назначения продолжат выходить через РФ. Списки не изменятся. Текущие соединения могут прерваться.</p>")
            rows.append([btn(f"Подтвердить {label}", f"srv:egrok:{job['id']}:{details['confirmation']}", icon="install")])
        elif job["state"] == "waiting" and job["step"] == "approve_links":
            details = links_preview(store, job["id"])
            text += "<p>План: два отдельных AWG-канала с разными служебными ключами. После установки проверяется реальный обмен по каждому.</p>"
            for role in ("link_a", "link_b"):
                settings = details["parameters"][role]
                text += f"<p>{role.upper()}: <code>{esc(details['endpoints'][role]['address'])}:{settings['port']}/UDP</code>, сеть {esc(settings['subnet'])}.</p>"
            text += "<p>Ключи пользователей сохраняются. Политика выхода и SNAT на EXIT требуют следующего шага; этот план ещё не переводит пользовательский трафик.</p>"
            rows.append([btn("Создать каналы", f"srv:lnkok:{job['id']}:{details['confirmation']}", icon="install")])
        elif job["state"] == "waiting" and job["step"] == "approve_setup":
            details = preview_details(store, job["id"])
            packages = ', '.join(details['missing_packages']) or 'уже установлены'
            text += (f"<p>ОС: {esc(details['os'].get('ID','?'))} {esc(details['os'].get('VERSION_ID','?'))}. "
                     f"Архитектура: {esc(details['architecture'])}.</p>"
                     f"<p>Пакеты: {esc(packages)}.</p>"
                     "<p>План: установить управляемый исполнитель, создать отдельную служебную учётную запись "
                     "и SSH-ключ с принудительной командой, проверить доступ этим ключом.</p>"
                     f"<p>Fingerprint служебного ключа: <code>{esc(details['service_fingerprint'])}</code>.</p>"
                     "<p>Пользовательские контейнеры сохраняются. Настройка AWG и маршрутов будет отдельным шагом.</p>")
            rows.append([btn("Применить план", f"srv:apply:{job['id']}:{details['confirmation']}", icon="install")])
        elif job["state"] == "waiting":
            try:
                details = approval_details(store, job["id"])
            except ValueError:
                text += ("<p>Срок подтверждения fingerprint истёк или параметры SSH изменились. "
                         "Отмени операцию и запусти новую проверку. Старый ключ не будет принят.</p>")
            else:
                text += (f"<p>SSH: <code>{esc(details['username'])}@{esc(details['address'])}:{details['port']}</code></p>"
                         f"<p>Fingerprint: <code>{esc(details['fingerprint'])}</code></p>"
                         "<p>Сравни его с fingerprint в консоли провайдера. Подтверждай только после проверки. "
                         "Пароль или ключ для авторизации ещё не отправлены.</p>")
                rows.append([btn("Fingerprint проверен", f"srv:ok:{job['id']}:{details['confirmation']}", icon="lock")])
        if job["state"] in ("queued", "waiting"):
            rows.append([btn("Отменить операцию", f"srv:stop:{job['id']}", icon="no")])
        if job["state"] == "queued":
            text += "<p>Настройка запустится автоматически. Можно вернуться к серверу и посмотреть результат позже.</p>"
        if job["error_code"]:
            text += f"<p>{esc(ERROR_NAMES.get(job['error_code'], 'Операция завершилась ошибкой; изменения не подтверждены.'))}</p>"
        if job["state"] == "succeeded" and job["operation"] in ("bootstrap", "adopt"):
            if job["step"] == "verify_node_agent":
                text += "<p>Агент подтвердил исходящую защищённую связь с российским контроллером.</p>"
            else:
                text += "<p>Управляемый исполнитель установлен, служебный SSH-доступ проверен отдельным подключением.</p>"
        if job["state"] == "succeeded" and job["operation"] == "configure_links":
            text += "<p>По обоим AWG-интерфейсам подтверждён реальный обмен. Пользовательский выход через EXIT этим шагом ещё не проверяется.</p>"
        if job["state"] == "succeeded" and job["operation"] == "apply_routes":
            text += "<p>Выбранный канал применён. Внешний адрес проверен из РФ и совпал с постоянным EXIT. Списки маршрутизации сохранены.</p>"
        checked = store.conn.execute("SELECT 1 FROM link_check_results WHERE job_id=?", (job["id"],)).fetchone()
        if checked:
            text += _connection_summary(store, job["node_id"])
        report_row = store.conn.execute("SELECT data FROM node_inventory_reports WHERE job_id=?", (job["id"],)).fetchone()
        if report_row:
            report = json.loads(report_row[0])
            os_name = report["os"].get("PRETTY_NAME", report["os"].get("ID", "не определена"))
            text += (f"<p>ОС: {esc(os_name)}. UID: {esc(str(report['uid']))}. "
                     f"Docker: {'доступен' if report['docker_available'] else 'не подтверждён'}.</p>"
                     f"<p>Права root/sudo: {'подтверждены' if report.get('privileged') else 'не подтверждены'}.</p>"
                     f"<p>Контейнеров: {len(report['containers'])}. "
                     f"Публичные IPv4: {esc(', '.join(report['public_ipv4']) or 'не обнаружены')}.</p>"
                     "<p>Это отчёт инвентаризации. ПО не устанавливалось, сеть не менялась. "
                     "Firewall провайдера требует отдельной проверки.</p>")
        rows.append([btn("Обновить", f"srv:job:{job['id']}", icon="refresh")])
        if store.conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign'", (job["node_id"],)).fetchone():
            rows.append([btn("Состояние сервера", f"srv:node:{job['node_id']}", icon="server")])
        rows.append([btn("Серверы", "srv", icon="back")])
        return text, kb(*rows)
    return _store_action(view)


@router.callback_query(F.data.startswith("srv:links:"))
@router.callback_query(F.data.startswith("srv:lnkok:"))
@private_admin
async def cb_links(cb):
    try:
        values = cb.data.split(":")
        if values[1] == "links":
            node_id = str(uuid.UUID(values[2]))
            from ..vless_links import enqueue_vless
            job_id = await asyncio.to_thread(_store_action, lambda store: enqueue_vless(
                store, configured_vault(), node_id, action='connect', request_id=str(uuid.uuid4())))
        else:
            job_id = str(uuid.UUID(values[2]))
            await asyncio.to_thread(_store_action, lambda store: approve_links(store, job_id, values[3]))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
    except (ValueError, KeyError, IndexError, SecretUnavailable):
        return await cb.answer("Параметры изменились или исполнители не готовы. Обнови карточку и проверь подготовку РФ и Германии.", show_alert=True)
    await cb.answer()


@router.callback_query(F.data.startswith("srv:egress:"))
@router.callback_query(F.data.startswith("srv:egrok:"))
@private_admin
async def cb_egress(cb):
    try:
        values = cb.data.split(":")
        if values[1] == "egress":
            job_id = await asyncio.to_thread(_store_action, lambda store: enqueue_egress(
                store, str(uuid.UUID(values[2])), request_id=str(uuid.uuid4())))
        else:
            job_id = str(uuid.UUID(values[2]))
            await asyncio.to_thread(_store_action, lambda store: approve_egress(store, job_id, values[3]))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
    except (ValueError, KeyError, IndexError, SecretUnavailable):
        return await cb.answer("План изменился или оба AWG-канала ещё не настроены. Обнови карточку.", show_alert=True)
    watch(cb.message, job_id, job_view)
    await cb.answer()


@router.callback_query(F.data.in_({"srv", "srv:cancel"}))
@private_admin
async def cb_servers(cb, state: FSMContext):
    await _discard(state)
    await show(cb, *(await asyncio.to_thread(servers_view)))
    await cb.answer()


@router.callback_query(F.data == "srv:add")
@private_admin
async def cb_add(cb, state: FSMContext):
    await _discard(state)
    try:
        await asyncio.to_thread(configured_vault)
    except SecretUnavailable:
        await cb.answer()
        return await show(cb, "<p>Сначала настрой защищённое хранилище SSH на российском VPS. "
                         "Инструкция: docs/server-onboarding.md.</p>", kb([btn("Серверы", "srv", icon="back")]))
    await state.update_data(node_id=str(uuid.uuid4()), request_id=str(uuid.uuid4()))
    await state.set_state(AddServer.address)
    await show(cb, "<h3>Добавить зарубежный сервер</h3><p>Пришли публичный IPv4 сервера.</p>",
               kb([btn("Отмена", "srv:cancel", icon="no")]))
    await cb.answer()


@router.callback_query(F.data.in_({"srv:password", "srv:key", "srv:no-passphrase", "srv:sudo", "srv:no-sudo"}))
@private_admin
async def cb_auth(cb, state: FSMContext):
    current = await state.get_state()
    if cb.data == "srv:no-passphrase":
        if current != AddServer.passphrase.state:
            return await cb.answer("Этот шаг уже устарел", show_alert=True)
        return await _after_credentials(cb, state)
    if cb.data in ("srv:sudo", "srv:no-sudo"):
        if current != AddServer.sudo_choice.state:
            return await cb.answer("Этот шаг уже устарел", show_alert=True)
        if cb.data == "srv:no-sudo":
            return await _queue(cb, state)
        await state.set_state(AddServer.sudo_password)
        await show(cb, "<p>Пришли отдельный пароль sudo. Он передаётся только в stdin фиксированной команды проверки.</p>",
                   kb([btn("Отмена", "srv:cancel", icon="no")]))
        return await cb.answer()
    if current != AddServer.authentication.state:
        return await cb.answer("Этот шаг уже устарел", show_alert=True)
    password = cb.data == "srv:password"
    await state.set_state(AddServer.password if password else AddServer.key)
    await show(cb, "<p>Пришли пароль.</p>" if password else "<p>Прикрепи приватный SSH-ключ файлом до 64 КиБ.</p>",
               kb([btn("Отмена", "srv:cancel", icon="no")]))
    await cb.answer()


async def _queue(target, state):
    data = await state.get_data()
    try:
        def enqueue(store):
            if data.get("operation", "inventory") == "inventory":
                return enqueue_inventory(store, data["node_id"], data["credential_ref"], request_id=data["request_id"])
            return enqueue_setup(store, data["node_id"], data["credential_ref"], request_id=data["request_id"],
                                 adopt=data["operation"] == "adopt")
        job_id = await asyncio.to_thread(_store_action, enqueue)
    except Exception:
        return await show(target, "<p>Не удалось создать задачу. Отмени мастер и начни заново.</p>",
                          kb([btn("Отмена", "srv:cancel", icon="no")]))
    await state.clear()  # The worker now owns cleanup of the credential reference.
    await show(target, *(await asyncio.to_thread(job_view, job_id)))
    if hasattr(target, "data"):
        await target.answer()


async def _after_credentials(target, state):
    data = await state.get_data()
    if data.get("username") == "root":
        return await _queue(target, state)
    await state.set_state(AddServer.sudo_choice)
    await show(target, "<p>Для этого пользователя нужен отдельный пароль sudo?</p>",
               kb([btn("Указать пароль sudo", "srv:sudo", icon="key")],
                  [btn("Проверить без пароля", "srv:no-sudo", icon="lock")],
                  [btn("Отмена", "srv:cancel", icon="no")]))
    if hasattr(target, "data"):
        await target.answer()


class _KeyBuffer(io.BytesIO):
    def write(self, data):
        if self.tell() + len(data) > MAX_KEY_SIZE:
            raise ValueError("key file too large")
        return super().write(data)


async def _delete_message(message):
    try:
        await message.delete()
    except Exception:
        pass  # Telegram deletion is best-effort and does not guarantee erasure.


@router.message(AddServer.address)
@router.message(AddServer.port)
@router.message(AddServer.username)
@router.message(AddServer.mode)
@router.message(AddServer.password)
@router.message(AddServer.key)
@router.message(AddServer.passphrase)
@router.message(AddServer.authentication)
@router.message(AddServer.sudo_choice)
@router.message(AddServer.sudo_password)
async def server_input(message, state: FSMContext, bot: Bot):
    if not _message_allowed(message):
        return await state.clear()
    current = await state.get_state()
    data = await state.get_data()
    text = message.text
    if text in ("/cancel", "/start", "/menu", "/admin"):
        await _discard(state)
        return await show(message, *(await asyncio.to_thread(servers_view)))
    try:
        if current == AddServer.address.state:
            address = ipaddress.ip_address((text or "").strip())
            if address.version != 4 or not address.is_global or address.is_multicast:
                raise ValueError()
            await state.update_data(address=str(address))
            await state.set_state(AddServer.port)
            return await show(message, "<p>Пришли SSH-порт, обычно 22.</p>")
        if current == AddServer.port.state:
            port = int(text or "")
            if not 1 <= port <= 65535:
                raise ValueError()
            await state.update_data(port=port)
            await state.set_state(AddServer.username)
            return await show(message, "<p>Пришли имя SSH-пользователя, например root. Это отдельное поле от IP.</p>")
        if current == AddServer.username.state:
            target = Target(data["address"], data["port"], (text or "").strip())
            node_id = await asyncio.to_thread(_store_action, lambda store: register_target(store, data["node_id"], target))
            await state.update_data(node_id=node_id, username=target.username)
            await state.set_state(AddServer.mode)
            return await show(message, "<p>Выбери действие. Сначала будут проверены fingerprint и состояние сервера; "
                              "перед изменениями появится конкретный план.</p>",
                              kb([btn("Настроить новый", "srv:mode:bootstrap", icon="install")],
                                 [btn("Подключить существующий", "srv:mode:adopt", icon="server")],
                                 [btn("Только проверить", "srv:mode:inventory", icon="status")],
                                 [btn("Отмена", "srv:cancel", icon="no")]))
        if current == AddServer.mode.state:
            return await show(message, "<p>Выбери действие кнопкой.</p>")
        if current == AddServer.authentication.state:
            return await show(message, "<p>Выбери пароль или файл ключа кнопкой.</p>")
        if current == AddServer.sudo_choice.state:
            return await show(message, "<p>Выбери способ проверки sudo кнопкой.</p>")
        await _delete_message(message)
        vault = await asyncio.to_thread(configured_vault)
        if current == AddServer.password.state:
            if not text or len(text) > 4096:
                raise ValueError()
            reference = await asyncio.to_thread(vault.put, data["node_id"], "ssh_bootstrap", {"password": text})
            await state.update_data(credential_ref=reference)
            return await _after_credentials(message, state)
        if current == AddServer.key.state:
            document = message.document
            if not document or (document.file_size and document.file_size > MAX_KEY_SIZE):
                raise ValueError()
            stream = _KeyBuffer()
            await bot.download(document, destination=stream)
            private_key = stream.getvalue().decode("utf-8")
            reference = await asyncio.to_thread(vault.put, data["node_id"], "ssh_bootstrap", {"private_key": private_key})
            await state.update_data(credential_ref=reference)
            await state.set_state(AddServer.passphrase)
            return await show(message, "<p>Пришли passphrase ключа или нажми «Без passphrase».</p>",
                              kb([btn("Без passphrase", "srv:no-passphrase", icon="key")],
                                 [btn("Отмена", "srv:cancel", icon="no")]))
        if current in (AddServer.passphrase.state, AddServer.sudo_password.state):
            if not text or len(text) > 4096:
                raise ValueError()
            credentials = await asyncio.to_thread(vault.get, data["credential_ref"],
                                                  node_id=data["node_id"], purpose="ssh_bootstrap")
            credentials["sudo_password" if current == AddServer.sudo_password.state else "passphrase"] = text
            reference = await asyncio.to_thread(vault.put, data["node_id"], "ssh_bootstrap", credentials)
            old_reference = data["credential_ref"]
            await state.update_data(credential_ref=reference)
            await asyncio.to_thread(vault.delete, old_reference)
            if current == AddServer.sudo_password.state:
                return await _queue(message, state)
            return await _after_credentials(message, state)
    except Exception:
        await show(message, "<p>Не удалось принять данные. Проверь формат, размер файла и доступность хранилища. "
                   "Секрет повторно в ответе не показывается.</p>", kb([btn("Отмена", "srv:cancel", icon="no")]))


@router.callback_query(F.data.startswith("srv:job:"))
@private_admin
async def cb_job(cb):
    try:
        await show(cb, *(await asyncio.to_thread(job_view, cb.data[8:])))
        watch(cb.message, cb.data[8:], job_view)
    except ValueError:
        await show(cb, "<p>Операция не найдена или подтверждение истекло.</p>", kb([btn("Серверы", "srv", icon="back")]))
    await cb.answer()


@router.callback_query(F.data.startswith("srv:ok:"))
@private_admin
async def cb_approve(cb):
    try:
        job_id, confirmation = cb.data[7:].split(":", 1)
        await asyncio.to_thread(_store_action, lambda store: approve_inventory(store, job_id, confirmation))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
    except (ValueError, SSHUnavailable):
        return await cb.answer("Подтверждение устарело или ключ изменился", show_alert=True)
    await cb.answer()


@router.callback_query(F.data.startswith("srv:stop:"))
@private_admin
async def cb_cancel_job(cb):
    try:
        job_id = str(uuid.UUID(cb.data[9:]))
        await asyncio.to_thread(_store_action, lambda store: store.cancel(job_id))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
    except ValueError:
        return await cb.answer("Операция уже запущена или завершена", show_alert=True)
    await cb.answer()


@router.callback_query(F.data.startswith("srv:mode:"))
@private_admin
async def cb_mode(cb, state: FSMContext):
    operation = cb.data[9:]
    if await state.get_state() != AddServer.mode.state or operation not in ("inventory", "bootstrap", "adopt"):
        return await cb.answer("Этот шаг уже устарел", show_alert=True)
    await state.update_data(operation=operation)
    await state.set_state(AddServer.authentication)
    data = await state.get_data()
    await show(cb, "<p>Выбери способ SSH-доступа.</p>"
               "<p>Личный диалог с ботом не имеет сквозного шифрования. Попробую удалить сообщение "
               "с секретом, но это не гарантирует удаления всех копий. Для ввода непосредственно "
               "на VPS используй инструкцию docs/server-onboarding.md.</p>"
               f"<p>ID сервера: <code>{esc(data['node_id'])}</code>.</p>",
               kb([btn("Пароль", "srv:password", icon="key"), btn("Файл ключа", "srv:key", icon="file")],
                  [btn("Отмена", "srv:cancel", icon="no")]))
    await cb.answer()


@router.callback_query(F.data.startswith("srv:apply:"))
@private_admin
async def cb_apply_setup(cb):
    try:
        job_id, confirmation = cb.data[10:].split(":", 1)
        await asyncio.to_thread(_store_action, lambda store: approve_setup(store, job_id, confirmation))
        await show(cb, *(await asyncio.to_thread(job_view, job_id)))
    except ValueError:
        return await cb.answer("План изменился или подтверждение устарело", show_alert=True)
    await cb.answer()


def address_plan_view(prompt_id, role):
    from .. import address_changes as changes
    def view(store):
        changes.migrate_reports(store.conn)
        details = changes.plan(store, prompt_id, role)
        label = changes.LABELS[role]
        text = f"<h2>{em('server')} Новый адрес Германии</h2>"
        items = []
        for key in ("exit", "link_a", "link_b"):
            entry = details["endpoints"].get(key)
            if key == role:
                value = f"<code>{esc(details['old'])}</code> → <code>{esc(details['new'])}</code>"
            elif not entry:
                value = "не назначен"
            elif key in details["missing"]:
                value = f"<code>{esc(entry['address'])}</code> · не обнаружен, без изменений"
            else:
                value = f"<code>{esc(entry['address'])}</code> · без изменений"
            items.append((changes.LABELS[key], value))
        text += kv(items)
        rows = []
        if role == "exit":
            text += (f"<p>⚠️ <b>Замена EXIT</b> {esc(details['old'])} → {esc(details['new'])}: маршрутизация сервера "
                     "и зарубежный выход переключатся на новый EXIT. Трафик через зарубежный выход кратковременно "
                     "прервётся, внешний IP всех зарубежных назначений изменится.</p>"
                     "<p>Автоматическая замена EXIT запрещена. Из бота она сейчас недоступна: база и исполнители "
                     "узлов защищают EXIT от изменения. Нужна отдельная процедура переноса EXIT.</p>")
        else:
            channel = role[-1].upper()
            text += (f"<p>{label} {esc(details['old'])} → {esc(details['new'])}: VLESS-канал {channel} будет "
                     "пересоздан на новом адресе на обоих серверах. Затем оба канала проверяются, и активным "
                     f"остаётся канал {esc(changes.LABELS[details['active']])}. EXIT не меняется. "
                     "Соединения через этот канал могут кратковременно прерваться.</p>")
            if details["blocked"] == "awg_transport":
                text += ("<p>Связь с Германией работает через AmneziaWG, ключи которого привязаны к прежним адресам. "
                         "Замена LINK из бота доступна только для VLESS-каналов.</p>")
            elif details["blocked"] == "busy":
                text += "<p>Сейчас выполняется другая настройка. Дождись её завершения и открой этот вопрос снова.</p>"
            else:
                rows.append([btn(f"Подтвердить: {label} → {details['new']}",
                                 f"adr:c:{prompt_id}:{changes.SHORT[role]}:{details['confirmation']}", icon="install")])
        rows.append([btn(f"{details['new']} · не использовать", f"adr:x:{prompt_id}", icon="no")])
        rows.append([btn("Состояние сервера", f"srv:node:{details['node_id']}", icon="server")])
        return text, kb(*rows)
    return _store_action(view)


@router.callback_query(F.data.startswith("adr:"))
@private_admin
async def cb_address_change(cb):
    from .. import address_changes as changes
    job_id = None
    try:
        values = cb.data.split(":")
        action, prompt_id = values[1], values[2]
        if len(prompt_id) != 12 or any(char not in "0123456789abcdef" for char in prompt_id):
            raise ValueError("invalid question")
        if action == "p" and len(values) == 4:
            result = await asyncio.to_thread(address_plan_view, prompt_id, changes.CODES[values[3]])
        elif action == "c" and len(values) == 5:
            role = changes.CODES[values[3]]
            job_id = await asyncio.to_thread(_store_action, lambda store: changes.confirm(
                store, configured_vault(), prompt_id, role, values[4], admin_id=cb.from_user.id))
            result = await asyncio.to_thread(job_view, job_id)
        elif action == "x" and len(values) == 3:
            await asyncio.to_thread(_store_action, lambda store: changes.dismiss(store, prompt_id, admin_id=cb.from_user.id))
            result = ("<p>Адрес не будет использоваться. Роли и каналы не изменены.</p>",
                      kb([btn("Серверы", "srv", icon="back")]))
        else:
            raise ValueError("invalid action")
    except (ValueError, KeyError, IndexError, SecretUnavailable):
        return await cb.answer("Вопрос устарел: адреса изменились, решение уже принято или идёт другая настройка. "
                               "Дождись нового уведомления или открой состояние сервера.", show_alert=True)
    await show(cb, *result)
    if job_id:
        watch(cb.message, job_id, job_view)
    await cb.answer()

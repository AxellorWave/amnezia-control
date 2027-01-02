"""Private admin controls for the shared server-side destination policy."""
import asyncio
import ipaddress
import json
import uuid
from datetime import datetime, timezone

from aiogram import Bot, F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import BufferedInputFile, CallbackQuery, Message

from .. import routes, server_routes as policy
from ..access import is_admin
from ..config import DB_PATH
from ..jobs import JobStore
from ..job_progress import watch
from ..server_route_jobs import enqueue_policy
from ..service_groups import requested, enqueue_change, build_candidate
from .. import route_domains
from ..ui import btn, em, esc, kb, kv, send_view, show
from .servers_admin import private_admin


router = Router()


class EditPolicy(StatesGroup):
    entries = State()
    domains_add = State()
    domains_remove = State()


def store_action(action):
    store = JobStore(DB_PATH)
    try:
        policy.migrate(store.conn)
        return action(store)
    finally:
        store.close()


def selection():
    def load(store):
        row = store.conn.execute("SELECT * FROM server_route_settings WHERE singleton=1").fetchone()
        return {"services": requested(store.conn), **{key: json.loads(row[key]) for key in ("manual_foreign", "manual_direct")}}
    return store_action(load)


async def draft(state):
    data = await state.get_data()
    return data.get("policy_draft") or await asyncio.to_thread(selection)


def home_view(current=None):
    def view(store):
        settings = store.conn.execute("SELECT * FROM server_route_settings WHERE singleton=1").fetchone()
        applied = store.conn.execute("SELECT policy,applied_at FROM server_route_versions WHERE id=?", (settings["current_version"],)).fetchone()
        actual = json.loads(applied[0]) if applied else {"foreign": [], "direct": []}
        chosen = current or {key: json.loads(settings[key]) for key in ("services", "manual_foreign", "manual_direct")}
        text = (f"<h2>{em('globe')} Маршрутизация</h2>"
                "<p>Адреса из германского списка идут через Германию. Остальные — через российский сервер.</p>"
                + kv([("Состояние", "Правила применены" if applied else "Правила ещё не применены"),
                      ("Подсетей через Германию", str(len(actual["foreign"]))),
                      ("Исключений через Россию", str(len(actual["direct"]))),
                      ("Групп в выбранном списке", str(len(chosen["services"])))])
                + "<p>Группы применяются автоматически при выборе. Ручные IP — после предпросмотра и нажатия «Применить». "
                  "Списки групп из внешних источников обновляются сами раз в сутки; если источник недоступен, "
                  "остаются последние рабочие адреса.</p>"
                + f"<details><summary>{em('question')} Ограничения</summary><ul>"
                  "<li>Домены групп тоже идут через Германию: сервер смотрит DNS-ответы клиентов. Браузеры с "
                  "DNS-over-HTTPS этот путь обходят — для них работают только IP-списки.</li>"
                  "<li>Сайты за CDN делят IP с другими сайтами: добавив такой адрес, ты отправишь через Германию "
                  "и соседние сайты на этом IP.</li>"
                  "<li>Если сайт сменил адреса, он идёт через Россию, пока список не обновится "
                  "(автоматически раз в сутки или кнопкой «Обновить IP групп»).</li>"
                  "<li>IPv6 у пользователей заблокирован, поэтому учитываются только IPv4.</li></ul></details>")
        text += group_status()
        return text, kb([btn("YouTube: Россия / Германия", "sp:youtube", icon="globe")],
                        [btn("Домены через Германию", "sp:domains", icon="globe")],
                        [btn("IP через Германию", "sp:ips:foreign", icon="globe")],
                        [btn("Группы сервисов", "sp:groups", icon="group")],
                        [btn("Дополнительные настройки", "sp:advanced", icon="edit")],
                        [btn("Обновить IP групп", "sp:refresh", icon="refresh")],
                        [btn("Предпросмотр и применение", "sp:preview", style="primary", icon="ok")],
                        [btn("Скачать действующий список", "sp:export", icon="download")],
                        [btn("Откатить предыдущие правила", "sp:rollback", icon="history")],
                        [btn("Админка", "adm", icon="back")])
    return store_action(view)


def ips_view(chosen, mode):
    values = chosen["manual_" + mode]
    title = "IP через Германию" if mode == "foreign" else "Исключения через Россию"
    shown = "\n".join(values[:25]) or "Ручной список пуст"
    text = (f"<h2>{em('globe')} {title}</h2><pre>{esc(shown)}</pre>"
            f"<p>Ручных записей: {len(values)}. Дополнительно учитываются выбранные группы.</p>"
            "<p>Принимаются IPv4 и подсети CIDR. Можно прислать текст или файл .txt.</p>")
    if mode == 'foreign':
        names = ', '.join(routes.SERVICES[key]['title'] for key in chosen['services'] if key in routes.SERVICES) or 'не выбраны'
        text += f"<p><b>Выбранные группы:</b> {esc(names)}.</p><p>Группы добавляются к ручным IP и применяются автоматически. Статус применения — в разделе групп.</p>"
    return text, kb([btn("Добавить IP / файл", f"sp:add:{mode}", style="primary", icon="add")],
                    [btn("Заменить ручной список", f"sp:replace:{mode}", icon="edit")],
                    [btn("Очистить ручной список", f"sp:clear:{mode}", icon="trash")],
                    [btn("Маршрутизация", "sp", icon="back")])


DNS_JOB_TEXT = {"queued": "Отправляем список на сервер…", "running": "Отправляем список на сервер…",
                "succeeded": "Список применён на сервере.",
                "failed": "Не удалось отправить список на сервер. Он сохранён и уйдёт при следующем применении маршрутов."}


def domains_view(job_id=None):
    def view(store):
        names = route_domains.load(store.conn)
        groups = [key for key in requested(store.conn) if key in routes.SERVICES]
        group_domains = len(routes.collect(groups)["domains"]) if groups else 0
        shown = "\n".join(names[:40]) or "Свой список пуст"
        more = f"\n… и ещё {len(names) - 40}" if len(names) > 40 else ""
        text = (f"<h2>{em('globe')} Домены через Германию</h2><pre>{esc(shown + more)}</pre>"
                + kv([("Своих доменов", str(len(names))), ("Доменов из выбранных групп", str(group_domains))])
                + "<p>Пришли домен или ссылку на сайт — он и все его поддомены пойдут через Германию. "
                  "Сервер смотрит DNS-ответы клиентов и сразу направляет адреса этих доменов через Германию, "
                  "даже если сайт сменил IP или стоит за CDN.</p>"
                  "<p>Не сработает в браузере с включённым DNS-over-HTTPS (безопасный DNS): там нужен IP сайта "
                  "в «IP через Германию». Видео и картинки сайт часто грузит с других доменов — их тоже нужно добавить.</p>")
        if job_id:
            job = store.get(job_id)
            if job:
                text += f"<p><b>{DNS_JOB_TEXT.get(job['state'], DNS_JOB_TEXT['failed'])}</b></p>"
        rows = [[btn("Добавить домены", "sp:dadd", style="primary", icon="add")]]
        if names:
            rows += [[btn("Убрать домены", "sp:drem", icon="edit")], [btn("Очистить свой список", "sp:dclear", icon="trash")]]
        return text, kb(*rows, [btn("Маршрутизация", "sp", icon="back")])
    return store_action(view)


def youtube_view(job_id=None):
    def view(store):
        direct = "youtube" in route_domains.direct_services(store.conn)
        grouped = "youtube" in requested(store.conn)
        state = "через Россию" if direct else "через Германию" if grouped else "по общим правилам: группа YouTube выключена"
        text = (f"<h2>{em('globe')} YouTube</h2>" + kv([("Сейчас выбрано", state)])
                + "<p><b>Через Россию</b> — YouTube видит российский IP, и рекламы быть не должно. Работает, пока "
                  "провайдер сервера не блокирует YouTube.</p>"
                  "<p><b>Через Германию</b> — как раньше: с рекламой, но без зависимости от блокировок в России.</p>"
                  "<p>Переключение действует на новые соединения: закрой и снова открой YouTube. Если в браузере включён "
                  "безопасный DNS (DNS-over-HTTPS) или на телефоне — частный DNS, сервер не видит домены, и YouTube "
                  "останется на германском маршруте.</p>"
                  "<p>Часть адресов у YouTube общая с Gemini и AI Studio. Если ими недавно пользовались, такой адрес "
                  "временно идёт через Германию.</p>")
        job = store.get(job_id) if job_id else None
        if job:
            text += ("<p><b>Сначала обнови исполнитель на российском сервере: deploy.sh --update-executor.</b></p>"
                     if job["error_code"] == "node_update_required"
                     else f"<p><b>{DNS_JOB_TEXT.get(job['state'], DNS_JOB_TEXT['failed'])}</b></p>")
        switch = (btn("Пустить через Германию", "sp:youtube:foreign", icon="globe") if direct
                  else btn("Пустить через Россию", "sp:youtube:direct", style="primary", icon="ok"))
        return text, kb([switch], [btn("Маршрутизация", "sp", icon="back")])
    return store_action(view)


def switch_youtube(direct):
    """Save the exit for YouTube and queue sending it to the server; job id."""
    from ..udp_mode import enqueue_dns_domains
    def action(store):
        route_domains.set_direct(store.conn, "youtube", direct)
        return enqueue_dns_domains(store, request_id=str(uuid.uuid4()))
    return store_action(action)


def apply_domains(**change):
    """Save the change and queue sending the full list to the server; (job id, rejected)."""
    from ..udp_mode import enqueue_dns_domains
    def action(store):
        route_domains.update(store.conn, clock=store.clock, **change)
        return enqueue_dns_domains(store, request_id=str(uuid.uuid4()))
    return store_action(action)


def groups_view(chosen, topic=None, job_id=None):
    status = group_status(job_id)
    if topic:
        group = next((item for item in routes.TOPICS if item[0] == topic), None)
        if not group:
            raise ValueError('unknown topic')
        rows = [[btn(routes.SERVICES[key]["title"], f"sp:toggle:{key}", icon="online" if key in chosen["services"] else "offline"),
                 btn("Источники IP", f"sp:source:{key}")] for key in group[2]]
        rows += [[btn("Выбрать все", f"sp:all:{topic}", icon="ok"), btn("Снять все", f"sp:none:{topic}", icon="trash")],
                 [btn("Обновить IP выбранных групп", "sp:refresh", icon="refresh")], [btn("Все группы", "sp:groups", icon="back")]]
        return (f"<h2>{em('group')} {esc(group[1])}</h2><p>Отметь группы для Германии. IP загрузятся и применятся автоматически. Общие сети CDN могут затронуть другие сайты.</p>" + status), kb(*rows)
    return (f"<h2>{em('group')} Группы сервисов</h2><p>Выбрано: {len(chosen['services'])}. Выбор применяется автоматически.</p>" + status), kb(
        *[[btn(title, f"sp:topic:{key}", icon="group")] for key, title, _ in routes.TOPICS],
        [btn("Маршрутизация", "sp", icon="back")])


def group_status(job_id=None):
    def view(store):
        row = store.conn.execute('''SELECT p.services,p.unavailable,p.applied_version,j.state,j.progress,j.error_code
            FROM server_route_group_plans p JOIN server_jobs j ON json_extract(j.parameters,'$.plan_ref')=p.id
            WHERE (? IS NULL OR j.id=?) ORDER BY p.revision DESC LIMIT 1''', (job_id, job_id)).fetchone()
        if not row:
            return ''
        if row['state'] in ('queued', 'running'):
            text = f"<p><b>Загружаем IP и применяем выбор · {row['progress']}%</b></p>"
        elif row['applied_version']:
            text = '<p><b>Доступные группы применены к серверной маршрутизации.</b></p>'
            applied = store.conn.execute('SELECT policy FROM server_route_versions WHERE id=?', (row['applied_version'],)).fetchone()
            wide = [value for value in json.loads(applied[0])['foreign'] if ipaddress.IPv4Network(value).prefixlen < 16]
            if wide:
                text += '<p>Широкие сети: ' + esc(', '.join(wide[:8])) + f' (всего {len(wide)}). Они могут направлять через Германию и другие сайты.</p>'
        elif row['state'] == 'succeeded':
            text = '<p>Выбор обновлён следующей задачей.</p>'
        else:
            text = '<p><b>Применить выбор не удалось. Предыдущие маршруты сохранены.</b></p>'
        missing = [routes.SERVICES[key]['title'] for key in json.loads(row['unavailable']) if key in routes.SERVICES]
        if missing:
            text += '<p>Пока нет доступных IPv4: ' + esc(', '.join(missing)) + '. Эти группы ещё не направлены через Германию. Проверь их источники или добавь IP вручную.</p>'
        return text
    return store_action(view)


def source_view(key):
    service = routes.SERVICES[key]
    def view(store):
        builtin = service.get('cidrs', []) + service.get('extra_cidrs', [])
        text = f"<h2>{esc(service['title'])} · источники IP</h2><p>Встроенных записей IPv4: {len(builtin)}.</p>"
        sources = [url for kind, url in service.get('sources', []) if kind == 'cidr']
        for url in sources:
            cached = store.conn.execute("SELECT networks,succeeded_at,error_code FROM server_route_sources WHERE service=? AND url=?", (key, url)).fetchone()
            stamp = datetime.fromtimestamp(cached[1], timezone.utc).strftime('%d.%m.%Y %H:%M UTC') if cached and cached[1] else 'ещё не обновлялся'
            count = len(json.loads(cached[0])) if cached else 0
            text += f"<p><code>{esc(url)}</code><br/>Подсетей: {count}. Успешное обновление: {stamp}."
            if cached and cached[2]:
                text += " Последняя попытка не удалась; сохранены прежние корректные IP."
            text += "</p>"
            filtered = store.conn.execute('SELECT ignored_ipv6,excluded FROM server_route_source_filters WHERE service=? AND url=?', (key, url)).fetchone()
            if filtered and (filtered[0] or json.loads(filtered[1])):
                text += f"<p>Пропущено IPv6: {filtered[0]}. Исключены служебные диапазоны: {esc(', '.join(json.loads(filtered[1])) or 'нет')}.</p>"
        if not sources:
            text += "<p>Внешних IPv4-источников нет. Используются встроенные IP; адреса можно добавить вручную.</p>"
        text += "<p>Доменные списки и автоматическое определение сайта не используются. Общие сети CDN могут затронуть другие сайты.</p>"
        return text, kb([btn("Назад", f"sp:topic:{routes.TOPIC_OF[key]}", icon="back")])
    return store_action(view)


def preview_view(chosen, rollback=False):
    def view(store):
        unavailable = []
        if rollback:
            row = store.conn.execute("""SELECT previous.* FROM server_route_settings s
                JOIN server_route_versions current ON current.id=s.current_version
                JOIN server_route_versions previous ON previous.id=current.parent_id WHERE s.singleton=1""").fetchone()
            if not row:
                raise ValueError("Предыдущей применённой версии пока нет.")
            selected = json.loads(row["selection"])
            candidate = {"policy": json.loads(row["policy"]), "services": selected["services"],
                         "manual_foreign": selected["manual_foreign"], "origins": json.loads(row["origins"]),
                         "warnings": [], "conflicts": [], "wide_networks": [], "added": [], "removed": []}
        else:
            candidate, unavailable = build_candidate(store.conn, **chosen)
        identifier, digest = policy.save_draft(store.conn, candidate)
        text = (f"<h2>{em('edit')} {'Откат правил' if rollback else 'Изменения маршрутов'}</h2>"
                + kv([("Подсетей через Германию", str(len(candidate["policy"]["foreign"]))),
                      ("Исключений через Россию", str(len(candidate["policy"]["direct"]))),
                      ("Добавлено / удалено", f"{len(candidate['added'])} / {len(candidate['removed'])}")]))
        if candidate["conflicts"]:
            text += "<p>Есть пересечения. Явные исключения через Россию имеют приоритет.</p>"
        if unavailable:
            text += '<p>Нет доступных IPv4 для групп: ' + esc(', '.join(routes.SERVICES[key]['title'] for key in unavailable)) + '. Доступные группы включены в план.</p>'
        if candidate["warnings"]:
            text += "<p>Часть источников недоступна или устарела. Сохранены последние корректные IP; ручные записи не удаляются.</p>"
        if not candidate["policy"]["foreign"]:
            text += "<p><b>Германский список пуст: пользовательский IPv4-трафик будет идти через Россию.</b></p>"
        wide = candidate["wide_networks"]
        if wide:
            text += "<p><b>Широкие сети:</b> " + esc(", ".join(wide[:20])) + ". Они могут затронуть другие сервисы.</p>"
        text += "<p>Пользовательский IPv6 блокируется. Конфиги на устройствах менять не нужно.</p>"
        action = "wide" if wide else "ok"
        return text, kb([btn("Применить широкие сети" if wide else "Применить", f"sp:{action}:{identifier}:{digest[:16]}", style="success", icon="ok")],
                        [btn("Назад", "sp", icon="back")])
    return store_action(view)


def job_view(identifier):
    def view(store):
        job = store.get(str(uuid.UUID(identifier)))
        if not job or job["node_id"] != "local":
            raise ValueError("Проверка не найдена.")
        state = {"queued": "В очереди", "running": "Выполняется", "succeeded": "Готово", "failed": "Не удалось завершить", "cancelled": "Отменено", "waiting": "Нужно подтверждение"}[job["state"]]
        title = "Обновление IP групп" if job["step"] == "refresh_route_sources" or job["operation"] == "inventory" else "Применение маршрутов"
        text = f"<h2>{em('globe')} {title}</h2><p>{state} · {job['progress']}%</p>"
        summary = store.conn.execute("SELECT total,succeeded,failed FROM server_route_refresh_results WHERE job_id=?", (identifier,)).fetchone()
        if summary:
            text += f"<p>Источников: {summary[0]}. Обновлено: {summary[1]}. С ошибкой: {summary[2]}.</p>"
            if summary[2]:
                text += "<p>Неудачные источники не очищают сохранённые IP.</p>"
            if job['state'] == 'succeeded' and job['operation'] == 'inventory':
                text += "<p>Для применения обновлённых IP открой «Предпросмотр и применение».</p>"
        if job["error_code"]:
            text += "<p>Применение не подтверждено. Проверь связь с сервером и повтори действие. Прямой обход через РФ не включается.</p>"
        return text, kb([btn("Обновить", f"sp:job:{identifier}", icon="refresh")], [btn("Маршрутизация", "sp", icon="back")])
    return store_action(view)


@router.callback_query(F.data == "sp")
@router.callback_query(F.data.startswith("sp:"))
@private_admin
async def callback(cb: CallbackQuery, state: FSMContext, bot: Bot):
    await cb.answer()
    await state.set_state(None)
    chosen = await draft(state)
    chosen['services'] = await asyncio.to_thread(store_action, lambda store: requested(store.conn))
    values = cb.data.split(":")
    action = values[1] if len(values) > 1 else "home"
    try:
        if action == "advanced":
            result = ("<h2>Дополнительные настройки</h2><p>Все адреса вне германского списка уже идут через РФ. "
                      "Исключение нужно только для адреса внутри германской сети: оно имеет приоритет.</p>",
                      kb([btn("Исключения через Россию", "sp:ips:direct", icon="edit")], [btn("Назад", "sp", icon="back")]))
        elif action in ("add", "replace"):
            mode = values[2]
            if mode not in ("foreign", "direct"):
                raise ValueError("Неверный список.")
            await state.update_data(policy_draft=chosen, policy_mode=mode, policy_replace=action == "replace")
            await state.set_state(EditPolicy.entries)
            return await show(cb, "<p>Пришли IPv4/CIDR по одному в строке или файл .txt. Пустой и повреждённый файл не изменит список.</p>", kb([btn("Отмена", "sp", icon="back")]))
        elif action == "youtube":
            identifier = None
            if values[2:]:
                if values[2] not in ("direct", "foreign"):
                    raise ValueError("unknown exit")
                identifier = await asyncio.to_thread(switch_youtube, values[2] == "direct")
            result = await asyncio.to_thread(youtube_view, identifier)
        elif action == "domains":
            result = await asyncio.to_thread(domains_view)
        elif action in ("dadd", "drem"):
            await state.set_state(EditPolicy.domains_add if action == "dadd" else EditPolicy.domains_remove)
            verb = "добавить" if action == "dadd" else "убрать"
            return await show(cb, f"<p>Пришли домены или ссылки, которые нужно {verb}: по одному в строке или через пробел. "
                                  "Например: <code>example.com</code> или <code>https://www.example.com/page</code>.</p>",
                              kb([btn("Отмена", "sp:domains", icon="back")]))
        elif action == "dclear":
            if values[2:] != ["yes"]:
                return await show(cb, "<p>Очистить свой список доменов? Домены выбранных групп останутся.</p>",
                                  kb([btn("Очистить", "sp:dclear:yes", icon="trash")], [btn("Отмена", "sp:domains", icon="back")]))
            identifier = await asyncio.to_thread(apply_domains, clear=True)
            result = await asyncio.to_thread(domains_view, identifier)
        elif action == "clear":
            chosen["manual_" + values[2]] = []
            result = ips_view(chosen, values[2])
        elif action == "ips":
            result = ips_view(chosen, values[2])
        elif action in ("groups", "topic", "toggle", "all", "none"):
            topic = values[2] if action == "topic" else None
            if action in ('toggle', 'all', 'none'):
                if action == 'toggle':
                    key = values[2]
                    topic, keys, mode = routes.TOPIC_OF[key], [key], 'toggle'
                else:
                    topic = values[2]
                    keys = next((item[2] for item in routes.TOPICS if item[0] == topic), None)
                    if keys is None:
                        raise ValueError('unknown topic')
                    mode = 'enable' if action == 'all' else 'disable'
                identifier = await asyncio.to_thread(store_action, lambda store: enqueue_change(store, keys, mode, request_id=str(uuid.uuid4())))
                chosen['services'] = await asyncio.to_thread(store_action, lambda store: requested(store.conn))
            result = await asyncio.to_thread(groups_view, chosen, topic, identifier if action in ('toggle', 'all', 'none') else None)
        elif action == "source":
            result = await asyncio.to_thread(source_view, values[2])
        elif action in ("preview", "rollback"):
            result = await asyncio.to_thread(preview_view, chosen, action == "rollback")
        elif action in ("ok", "wide"):
            identifier = await asyncio.to_thread(store_action, lambda store: enqueue_policy(store, values[2], values[3], request_id=str(uuid.uuid5(uuid.UUID(values[2]), "apply-policy")), accept_wide=action == "wide"))
            result = await asyncio.to_thread(job_view, identifier)
        elif action == "refresh":
            identifier = await asyncio.to_thread(store_action, lambda store: enqueue_change(store, chosen["services"], 'refresh', request_id=str(uuid.uuid4())))
            result = await asyncio.to_thread(job_view, identifier)
        elif action == "job":
            result = await asyncio.to_thread(job_view, values[2])
        elif action == "export":
            def export(store):
                row = store.conn.execute("SELECT v.policy FROM server_route_settings s JOIN server_route_versions v ON v.id=s.current_version WHERE s.singleton=1").fetchone()
                return "\n".join(json.loads(row[0])["foreign"]) if row else "# Правила ещё не применены"
            text = await asyncio.to_thread(store_action, export)
            await bot.send_document(cb.from_user.id, BufferedInputFile(text.encode(), filename="germany-ipv4.txt"))
            return
        else:
            result = await asyncio.to_thread(home_view, chosen)
        await state.update_data(policy_draft=chosen)
        await show(cb, *result)
        if action in ("ok", "wide", "refresh", "job"):
            watch(cb.message, values[2] if action == "job" else identifier, job_view)
        elif action == "youtube" and identifier:
            watch(cb.message, identifier, youtube_view)
        elif action == "dclear":
            watch(cb.message, identifier, domains_view)
        elif action in ('toggle', 'all', 'none'):
            watch(cb.message, identifier, lambda job: groups_view(chosen, topic, job))
    except (ValueError, KeyError, IndexError) as error:
        messages = {"service_has_no_ipv4": "В выбранной группе пока нет IPv4. Обнови IP групп или добавь адреса вручную.",
                    "choose service groups": "Сначала выбери группы сервисов.",
                    "too_many_networks": "Список превышает лимит 20 000 записей. Список не обрезан."}
        text = messages.get(str(error), "Не удалось подготовить изменение. Обнови страницу и проверь данные; действующие правила не изменены.")
        await show(cb, f"<p>{esc(text)}</p>", kb([btn("Маршрутизация", "sp", icon="back")]))


@router.message(EditPolicy.entries)
async def entries(message: Message, state: FSMContext, bot: Bot):
    if not message.from_user or not is_admin(message.from_user.id) or message.chat.type != "private":
        return
    try:
        if message.document:
            if not (message.document.file_name or "").lower().endswith(".txt") or (message.document.file_size or 0) > policy.MAX_FILE_BYTES:
                raise ValueError("Требуется .txt размером до 2 МБ.")
            import io
            buffer = io.BytesIO()
            await bot.download(message.document, destination=buffer)
            raw = buffer.getvalue()
        else:
            raw = (message.text or "").encode()
        networks = policy.parse_ip_file(raw)
        data = await state.get_data()
        chosen = await draft(state)
        key = "manual_" + data["policy_mode"]
        chosen[key] = policy.normalize_networks(networks if data["policy_replace"] else chosen[key] + networks)
        await state.update_data(policy_draft=chosen)
        await state.set_state(None)
        await show(message, *ips_view(chosen, data["policy_mode"]))
    except (ValueError, KeyError):
        await show(message, "<p>Список не изменён. Нужны публичные IPv4 или CIDR, например <code>8.8.8.0/24</code>. Домены и IPv6 здесь не принимаются.</p>", kb([btn("Отмена", "sp", icon="back")]))


@router.message(EditPolicy.domains_add)
@router.message(EditPolicy.domains_remove)
async def domain_entries(message: Message, state: FSMContext):
    if not message.from_user or not is_admin(message.from_user.id) or message.chat.type != "private":
        return
    adding = await state.get_state() == EditPolicy.domains_add.state
    names, rejected = route_domains.parse(message.text or "")
    if not names:
        return await show(message, "<p>Не нашёл ни одного домена. Пришли, например, <code>example.com</code>.</p>",
                          kb([btn("Отмена", "sp:domains", icon="back")]))
    await state.set_state(None)
    try:
        identifier = await asyncio.to_thread(apply_domains, **({"add": names} if adding else {"remove": names}))
    except ValueError:
        return await show(message, f"<p>Список не изменён: больше {route_domains.MAX_DOMAINS} доменов.</p>",
                          kb([btn("Домены через Германию", "sp:domains", icon="back")]))
    text, markup = await asyncio.to_thread(domains_view, identifier)
    if rejected:
        text += "<p>Пропущено (не домен): " + esc(", ".join(rejected[:10])) + "</p>"
    sent = await send_view(message.bot, message.chat.id, text, markup)
    if sent is not None and not isinstance(sent, bool):
        watch(sent, identifier, domains_view)

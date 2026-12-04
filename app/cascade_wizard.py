"""Console bootstrap for a fresh cascade; structured jobs, never shell commands."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import time
import uuid

from dotenv import load_dotenv


class WizardError(ValueError):
    """An operator-facing error containing only controlled, non-secret text."""


def _yes(prompt):
    return input(prompt + ' [да/нет]: ').strip().lower() in ('да', 'yes')


def _status(conn):
    from .cascade_bootstrap import status
    result = status(conn)
    return {'phase': result['phase'], 'jobs': [
        {key: job[key] for key in ('stage', 'attempt', 'id', 'state', 'step', 'progress', 'error_code')}
        for job in result['jobs']]}


def _target(title):
    from .ssh import Target
    print(title, flush=True)
    address = str(ipaddress.IPv4Address(input('Публичный IPv4 сервера: ').strip()))
    if not ipaddress.IPv4Address(address).is_global:
        raise WizardError('Нужен публичный IPv4 сервера')
    port = int(input('SSH-порт [22]: ').strip() or '22')
    username = input('SSH-пользователь [root]: ').strip() or 'root'
    return Target(address, port, username)


def _credentials(target):
    from .vault import _read_private
    print(f'Вход SSH: {target.username}@{target.address}:{target.port}', flush=True)
    print('1 — пароль; 2 — приватный SSH-ключ. Секреты вводятся здесь без отправки в Telegram.', flush=True)
    method = input('Способ входа [1]: ').strip() or '1'
    if method == '1':
        secret = {'password': getpass.getpass('Пароль SSH: ')}
        if not secret['password']:
            raise WizardError('Пустой SSH-пароль')
    elif method == '2':
        print('Файл должен иметь закрытые права (например, 0600). В установщике ключи доступны в /bootstrap-ssh/.', flush=True)
        key = Path(input('Путь к приватному SSH-ключу: ').strip())
        secret = {'private_key': _read_private(key, 1024 * 1024).decode()}
        passphrase = getpass.getpass('Passphrase ключа (Enter, если нет): ')
        if passphrase:
            secret['passphrase'] = passphrase
    else:
        raise WizardError('Выбери пароль или SSH-ключ')
    if target.username != 'root':
        password = getpass.getpass('Пароль sudo (Enter при sudo без пароля): ')
        if password:
            secret['sudo_password'] = password
    return secret


def _run_stage(store, name, title, producer, *, refresh=False):
    from .cascade_bootstrap import enqueue_stage
    from .target_wizard import wait
    identifier = enqueue_stage(store, name, producer, refresh=refresh)
    print(title + ' · задача ' + identifier, flush=True)
    wait(store, identifier)
    return identifier


def _ssh_stage(store, stage, title, node, *, cache, inventory=False, refresh=False, run=None):
    from .server_inventory import configured_vault, enqueue_inventory
    from .node_setup import enqueue_setup
    from .ssh import HostTrust, Target
    reference = []
    vault = configured_vault()
    def produce():
        host = HostTrust(store.conn).get(node)
        if not host:
            raise WizardError('SSH-адрес узла не настроен')
        target = Target(host['address'], host['port'], host['username'])
        if node not in cache:
            cache[node] = _credentials(target)
        credential = vault.put(node, 'ssh_bootstrap', cache[node])
        reference.append(credential)
        try:
            return (enqueue_inventory(store, node, credential, request_id=str(uuid.uuid4())) if inventory else
                    enqueue_setup(store, node, credential, request_id=str(uuid.uuid4())))
        except Exception:
            vault.delete(credential)
            raise
    identifier = (run or _run_stage)(store, stage, title, produce, refresh=refresh)
    used = json.loads(store.get(identifier)['parameters']).get('credential_ref')
    if used:
        reference.append(used)
    for credential in set(reference):
        vault.delete(credential)
    return identifier


def _foreign_node(store):
    from .cascade_bootstrap import load, set_foreign_node
    from .server_inventory import register_target
    state = load(store.conn)
    if state.get('foreign_node'):
        return state['foreign_node']
    target = _target('Зарубежный сервер: межсерверная связь и выход в интернет')
    with store._write():
        node = register_target(store, str(uuid.uuid4()), target)
        set_foreign_node(store.conn, node)
    return node


PURGE_KINDS = {'unit': 'служба', 'nft_table': 'таблица nftables', 'iptables_rule': 'правило iptables',
               'iptables_chain': 'цепочка iptables', 'ip_rule': 'правило маршрутизации', 'route_table': 'таблица маршрутов',
               'container': 'контейнер', 'image': 'образ', 'file': 'файл', 'final': 'служебный доступ'}


def _take_over(store, node, cache):
    """Free the foreign node from a lost controller; True when it was taken over."""
    from .node_release import ReleaseDeclined, release_previous
    from .ssh import HostTrust, Target
    if (store.conn.execute('SELECT 1 FROM vless_gateways WHERE node_id=?', (node,)).fetchone()
            or store.conn.execute('SELECT 1 FROM node_services WHERE node_id=?', (node,)).fetchone()):
        return False  # Setup already started from here: a resumed or migrated install.
    if node not in cache:
        host = HostTrust(store.conn).get(node)
        cache[node] = _credentials(Target(host['address'], host['port'], host['username']))

    def confirm(plan):
        print('Зарубежным сервером управлял другой бот (например, потерянный российский сервер).', flush=True)
        print('Чтобы этот бот взял управление, будут удалены компоненты прежнего бота:', flush=True)
        for item in plan['items']:
            if item['kind'] not in ('final', 'image'):
                print('   - %s: %s' % (PURGE_KINDS.get(item['kind'], item['kind']), item['name']), flush=True)
        for item in plan.get('skipped', []):
            print('   ~ не наше, останется: ' + item['name'], flush=True)
        print('Служебный доступ прежнего бота будет отозван. Другие проекты и Docker не трогаются. '
              'VPN через прежний российский сервер перестанет работать.', flush=True)
        return _yes('Перепривязать зарубежный сервер к этому боту?')
    try:
        result = release_previous(store.conn, node, cache[node], confirm)
    except ReleaseDeclined:
        raise WizardError('Перепривязка отменена; зарубежный сервер не изменён') from None
    if result:
        print('Зарубежный сервер освобождён: прежний бот больше не может им управлять.', flush=True)
    return bool(result)


ROLE_LABELS = {'exit': 'EXIT', 'link_a': 'LINK-A', 'link_b': 'LINK-B'}
MODE_TEXT = {
    'three': ('Режим «три адреса» (рекомендуется): EXIT — постоянный выход к сайтам, LINK-A и LINK-B — '
              'адреса связи с Россией. Если активный канал перестанет работать, трафик сам перейдёт на резервный. '
              'EXIT резервом не становится и не меняется.'),
    'two': ('Режим «два адреса»: EXIT — постоянный выход к сайтам, второй адрес — LINK-A, единственный канал связи '
            'с Россией. Резервного канала нет: если LINK-A перестанет работать, зарубежные сайты и связь бота с '
            'Telegram будут недоступны, пока канал не восстановится или LINK-A не будет заменён.'),
    'one': ('Режим «один адрес»: один и тот же IPv4 будет и EXIT, и LINK-A. Резервного канала нет: если канал '
            'перестанет работать, зарубежные сайты и связь бота с Telegram будут недоступны. EXIT не отделён от '
            'входящих подключений из России: адрес выхода совпадает с адресом связи. Сменить адрес канала, '
            'сохранив EXIT, в этом режиме нельзя.'),
}


def roles_text(values):
    return ', '.join(f'{ROLE_LABELS[role]} {values[role]}' for role in ('exit', 'link_a', 'link_b') if role in values)


def _choose(addresses, title, taken=()):
    value = input(title + ': ').strip()
    if value not in addresses or value in taken:
        raise WizardError('Выбери разные адреса из обнаруженного списка')
    return value


def _roles(store, node, inventory_job, *, taken_over=False):
    from .inventory import Inventory, address_mode, mode_for, node_roles
    roles = node_roles(store.conn, node)
    if roles:
        try:
            valid = mode_for(roles) == address_mode(store.conn, node)
        except ValueError:
            valid = False
        if not valid:
            raise WizardError('Сохранены неполные роли адресов; нужна отдельная проверка администратора')
        print('Сохранённые роли: ' + json.dumps(roles, ensure_ascii=False), flush=True)
        return
    row = store.conn.execute('SELECT data,created_at FROM node_inventory_reports WHERE job_id=? AND node_id=?',
                             (inventory_job, node)).fetchone()
    if not row or time.time()-row[1] > 300:
        raise WizardError('Для назначения ролей нужна свежая инвентаризация адресов (не старше 5 минут)')
    report = json.loads(row[0])
    if not report.get('privileged'):
        raise WizardError('Нужны root или проверенные права sudo')
    addresses = sorted(set(str(ipaddress.IPv4Address(value)) for value in report.get('public_ipv4', [])))
    if not addresses or any(not ipaddress.IPv4Address(value).is_global for value in addresses):
        raise WizardError('На зарубежном VPS не найден публичный IPv4 на интерфейсах. '
                         'Адреса за NAT требуют отдельной настройки.')
    names = {item.get('names') for item in report.get('containers', [])}
    if not taken_over and names & {'ac-vless-a', 'ac-vless-b'} and not store.conn.execute('SELECT 1 FROM vless_gateways WHERE node_id=?', (node,)).fetchone():
        raise WizardError('На зарубежном сервере уже есть управляемые каналы. Для сохранения их идентичности '
                         'используй перенос контроллера с зашифрованным пакетом, а не новую установку.')
    print('Обнаруженные публичные IPv4: ' + ', '.join(addresses), flush=True)
    mode = 'three' if len(addresses) >= 3 else 'two' if len(addresses) == 2 else 'one'
    print(MODE_TEXT[mode], flush=True)
    selected = {}
    if mode == 'three':
        if len(addresses) > 3:
            print('Адресов больше трёх: лишние остаются на сервере и не используются.', flush=True)
        for role, title in (('exit', 'Постоянный EXIT'), ('link_a', 'LINK-A'), ('link_b', 'LINK-B')):
            selected[role] = _choose(addresses, title, selected.values())
    elif mode == 'two':
        selected['exit'] = _choose(addresses, 'Постоянный EXIT (второй адрес станет LINK-A)')
        selected['link_a'] = next(value for value in addresses if value != selected['exit'])
    else:
        selected = {'exit': addresses[0], 'link_a': addresses[0]}
    print('Роли: ' + roles_text(selected), flush=True)
    if mode == 'three':
        print('Проверь в панели хостера: каждый LINK можно заменить отдельно, сохраняя EXIT и данные VPS. '
              'SSH и TCP 443 на LINK должны быть разрешены внешним firewall.', flush=True)
    elif mode == 'two':
        print('Проверь в панели хостера: LINK-A можно заменить отдельно, сохраняя EXIT и данные VPS. '
              'SSH и TCP 443 на LINK-A должны быть разрешены внешним firewall.', flush=True)
    else:
        print('SSH и TCP 443 на этом адресе должны быть разрешены внешним firewall. '
              'Когда появятся ещё адреса, режим меняется только заменой зарубежного сервера.', flush=True)
    question = 'Использовать один адрес и для EXIT, и для LINK-A?' if mode == 'one' else 'Назначить эти роли?'
    if not _yes(question):
        raise WizardError('Назначение ролей отменено')
    with store._write():
        Inventory(store.conn).assign_roles(node, selected, reason='initial cascade setup')


def _local_host(store, foreign):
    from .ssh import HostTrust
    trust = HostTrust(store.conn)
    if trust.get('local'):
        return
    target = _target('Российский сервер: клиентские протоколы и Telegram-бот')
    remote = trust.get(foreign)
    if remote and target.address == remote['address']:
        raise WizardError('Для каскада нужны разные российский и зарубежный серверы')
    trust.configure('local', target)


EARLY_SETUP_STEPS = frozenset({'pending', 'verify_host_key', 'inspect_setup', 'approve_setup'})


def _edit_plan(store, side):
    from .cascade_bootstrap import load
    from .ssh import HostTrust
    state = load(store.conn)
    if state['phase'] != 'configuring':
        raise WizardError('SSH можно исправить этим мастером только до завершения первоначальной настройки')
    node = state['foreign_node'] if side == 'foreign' else 'local'
    host = HostTrust(store.conn).get(node) if node else None
    if not host:
        raise WizardError('SSH-адрес ещё не задан. Запусти configure без флага исправления.')
    stage = 'inventory_foreign' if side == 'foreign' else 'setup_local'
    jobs = store.conn.execute('''SELECT j.id,j.state,j.step FROM cascade_jobs c
        JOIN server_jobs j ON j.id=c.job_id WHERE c.run_id=? AND c.stage=?''', (state['id'], stage)).fetchall()
    unsafe = 'Настройка могла изменить прежний сервер. Исправь доступ к сохранённому SSH-адресу через консоль хостера и повтори configure; замену сервера выполняй отдельным переносом после сохранения копии.'
    if side == 'foreign':
        if (store.conn.execute('SELECT 1 FROM node_endpoints WHERE node_id=?', (node,)).fetchone()
                or store.conn.execute("SELECT 1 FROM cascade_jobs WHERE run_id=? AND stage='setup_foreign'", (state['id'],)).fetchone()
                or store.conn.execute('SELECT 1 FROM node_services WHERE node_id=?', (node,)).fetchone()):
            raise WizardError(unsafe)
    else:
        service = store.conn.execute('SELECT state,helper_hash FROM node_services WHERE node_id=?', (node,)).fetchone()
        if service and (service[0] == 'ready' or service[1]):
            raise WizardError(unsafe)
        if any(row['step'] not in EARLY_SETUP_STEPS for row in jobs):
            raise WizardError(unsafe)
    if store.conn.execute("SELECT 1 FROM server_jobs WHERE node_id=? AND state='running'", (node,)).fetchone():
        raise WizardError('На узле выполняется задача. Дождись её завершения и снова проверь status перед исправлением SSH.')
    owned = {row['id'] for row in jobs}
    other_mutations = store.conn.execute("SELECT id FROM server_jobs WHERE node_id=? AND operation<>'inventory'", (node,)).fetchall()
    if any(row['id'] not in owned for row in other_mutations):
        raise WizardError(unsafe)
    return state, node, host, jobs


def _edit_ssh(store, side):
    from .ssh import HostTrust
    state, node, previous, _ = _edit_plan(store, side)
    title = 'Исправление SSH зарубежного сервера' if side == 'foreign' else 'Исправление SSH российского сервера'
    target = _target(title)
    with store._write():
        current_state, current_node, current, jobs = _edit_plan(store, side)
        if current_state['id'] != state['id'] or current_node != node or current['revision'] != previous['revision']:
            raise WizardError('SSH-настройки изменились во время ввода. Проверь status и повтори исправление.')
        other = HostTrust(store.conn).get('local' if side == 'foreign' else current_state['foreign_node']) if current_state['foreign_node'] else None
        if other and target.address == other['address']:
            raise WizardError('Для каскада нужны разные российский и зарубежный серверы')
        if (target.address, target.port, target.username) == (current['address'], current['port'], current['username']):
            return
        for job in jobs:
            if job['state'] in ('queued', 'waiting'):
                store.cancel(job['id'])
        HostTrust(store.conn).configure(node, target, expected_revision=current['revision'])
    print('SSH-адрес исправлен. Отпечаток нового подключения потребуется подтвердить заново; пароль или ключ вводится для новой задачи.', flush=True)


def configure(store, *, edit_foreign_ssh=False, edit_local_ssh=False):
    from . import cascade_bootstrap as cascade
    from .node_agent_setup import enqueue_agent
    from .server_inventory import configured_vault
    from .server_route_jobs import enqueue_policy
    from .server_routes import build_preview, save_draft
    from .vless_links import enqueue_vless
    state = cascade.load(store.conn)
    if edit_foreign_ssh:
        _edit_ssh(store, 'foreign')
    if edit_local_ssh:
        _edit_ssh(store, 'local')
    if state['phase'] in ('ready', 'active'):
        print(json.dumps(_status(store.conn), ensure_ascii=False), flush=True)
        return
    print('Настраивается каскад Россия → Германия. Telegram polling остаётся выключенным. '
          'Чужие контейнеры и рабочие VPN автоматически не удаляются.', flush=True)
    print('Домен контроллера должен указывать на российский VPS; входящий TCP 18443 нужен германскому агенту.', flush=True)
    cache = {}
    try:
        node = _foreign_node(store)
        no_roles = not store.conn.execute('SELECT 1 FROM node_endpoints WHERE node_id=?', (node,)).fetchone()
        identifier = _ssh_stage(store, 'inventory_foreign', 'Проверка зарубежного сервера', node,
                                inventory=True, cache=cache, refresh=no_roles)
        taken_over = _take_over(store, node, cache)
        _roles(store, node, identifier, taken_over=taken_over)
        _ssh_stage(store, 'setup_foreign', 'Подготовка зарубежного сервера', node, cache=cache)
        _local_host(store, node)
        _ssh_stage(store, 'setup_local', 'Подготовка российского сервера', 'local', cache=cache)
        _run_stage(store, 'vless', 'Настройка и проверка VLESS-каналов',
                   lambda: enqueue_vless(store, configured_vault(), node, action='connect', request_id=str(uuid.uuid4())))
        def policy():
            current = store.conn.execute('SELECT current_version FROM server_route_settings WHERE singleton=1').fetchone()
            if current and current[0]:
                raise WizardError('Политика уже менялась вне мастера; сначала проверь существующие правила')
            preview = build_preview(store.conn, {}, [])
            identifier, digest = save_draft(store.conn, preview)
            return enqueue_policy(store, identifier, digest[:16], request_id=str(uuid.uuid4()))
        _run_stage(store, 'policy', 'Защищённая серверная политика и блокировка IPv6', policy)
        url = os.environ.get('NODE_CONTROL_URL', '')
        _run_stage(store, 'agent', 'Защищённая связь германского агента с контроллером',
                   lambda: enqueue_agent(store, configured_vault(), node, url, request_id=str(uuid.uuid4())))
        cascade.mark_ready(store.conn, {})
        print('Каналы, серверная политика и служебная связь подготовлены. '
              'Начальный германский список пуст: выбери сервисы в админке после активации. '
              'Перед включением бота выполни отдельную команду activate.', flush=True)
    finally:
        for secret in cache.values():
            secret.clear()
        cache.clear()


# ---------------------------------------------------- foreign node replacement
REPLACE_RETRY = 'Повтори пункт меню «Заменить зарубежный сервер»: завершённые этапы не повторяются.'
NO_EGRESS = ('Российский сервер уже переключён на новый зарубежный сервер, а прежние каналы удалены: '
             'бот не отвечает в Telegram, сайты из «зарубежного» списка у пользователей недоступны. '
             'Прямые маршруты и VPN-протоколы работают. ' + REPLACE_RETRY)
UNBIND_KINDS = {'container': 'контейнер канала', 'file': 'файл канала', 'egress_binding': 'защищённый EXIT бота'}


def _replacement_runner(identifier):
    def run(store, name, title, producer, *, refresh=False):
        from .foreign_replacement import enqueue_stage
        from .target_wizard import wait
        job = enqueue_stage(store, identifier, name, producer, refresh=refresh)
        print(title + ' · задача ' + job, flush=True)
        wait(store, job)
        return job
    return run


def _new_foreign(store, row):
    from .foreign_replacement import set_new_node
    from .server_inventory import register_target
    from .ssh import HostTrust
    if row['new_node']:
        return row['new_node']
    target = _target('Новый зарубежный сервер: межсерверная связь и выход в интернет')
    trust = HostTrust(store.conn)
    for other in (row['old_node'], 'local'):
        host = trust.get(other)
        if host and host['address'] == target.address:
            raise WizardError('Нужен другой VPS: этот адрес уже используется каскадом')
    with store._write():
        try:
            node = register_target(store, str(uuid.uuid4()), target)
        except ValueError:
            raise WizardError('Этот SSH-адрес уже зарегистрирован для другого узла') from None
        set_new_node(store, row['id'], node)
    return node


def _rebind_local(store, row, node):
    """The point of no return: local links move from the old node to the new one."""
    from . import foreign_replacement as replacement
    from .server_inventory import configured_vault
    vault = configured_vault()
    values = replacement.endpoints(store.conn, node)
    plan = replacement.unbind_preview(store, vault, values)
    print('Перепривязка российского сервера к новому зарубежному серверу (' + roles_text(values) + ').', flush=True)
    print('Будет удалено и изменено только это:', flush=True)
    for item in plan['items']:
        print('   - %s: %s' % (UNBIND_KINDS.get(item['kind'], item['kind']), item['name']), flush=True)
    if not plan['items']:
        print('   (прежних каналов уже нет)', flush=True)
    for item in plan.get('skipped', []):
        print('   ~ не наше, мешает: ' + item['name'], flush=True)
    if plan.get('skipped'):
        raise WizardError('Имя канала занято чужим контейнером; удали его вручную и повтори')
    print('VPN-протоколы (AmneziaWG, VLESS, Hysteria) и прямые маршруты не трогаются. С этого шага до '
          'подключения новых каналов (обычно несколько минут) бот не отвечает в Telegram, а сайты из '
          '«зарубежного» списка недоступны. Вернуться к прежнему серверу после этого шага нельзя.', flush=True)
    if row['state'] == 'preparing':
        if input('Перепривязать российский сервер? Введи ЗАМЕНИТЬ: ').strip() != 'ЗАМЕНИТЬ':
            raise WizardError('Перепривязка отменена; работает прежний зарубежный сервер. ' + REPLACE_RETRY)
    elif not _yes('Продолжить начатую перепривязку?'):
        raise WizardError('Перепривязка не завершена. ' + NO_EGRESS)
    result = replacement.unbind(store, vault, row['id'], plan['token'], values)
    if not result.get('complete'):
        failed = [entry['name'] for entry in result.get('results', []) if entry.get('result') == 'failed']
        raise WizardError('Удалено не всё: ' + ', '.join(failed) + '. ' + NO_EGRESS)
    replacement.switch(store, row['id'])
    print('Российский сервер отвязан от прежнего зарубежного сервера; база переключена на новый.', flush=True)


def _reapply_policy(store):
    """Apply the current user policy again, now proven through the new EXIT."""
    from .server_route_jobs import enqueue_policy
    from .server_routes import build_preview, migrate, save_draft
    migrate(store.conn)
    current = store.conn.execute('''SELECT v.policy,v.origins,v.selection FROM server_route_settings s
        JOIN server_route_versions v ON v.id=s.current_version WHERE s.singleton=1''').fetchone()
    if current:
        selection = json.loads(current[2])
        preview = {'policy': json.loads(current[0]), 'services': selection['services'],
                   'manual_foreign': selection['manual_foreign'], 'origins': json.loads(current[1])}
    else:
        preview = build_preview(store.conn, {}, [])
    identifier, digest = save_draft(store.conn, preview)
    # The same lists were already reviewed and applied; only the EXIT changed.
    return enqueue_policy(store, identifier, digest[:16], request_id=str(uuid.uuid4()), accept_wide=True)


def _control_url(store):
    url = os.environ.get('NODE_CONTROL_URL', '').strip()
    if url:
        return url
    authority = store.conn.execute('SELECT hostname FROM controller_identity WHERE singleton=1').fetchone()
    if not authority:
        raise WizardError('Не настроен адрес служебной связи (NODE_CONTROL_URL)')
    return f'https://{authority[0]}:18443'


def _finish_replacement(store, row, node):
    from .node_agent_setup import enqueue_agent
    from .server_inventory import configured_vault
    from .vless_links import enqueue_vless
    run = _replacement_runner(row['id'])
    run(store, 'vless', 'Новые VLESS-каналы и выход Telegram через новый EXIT',
        lambda: enqueue_vless(store, configured_vault(), node, action='connect', request_id=str(uuid.uuid4())))
    print('Бот снова на связи с Telegram через новый зарубежный сервер.', flush=True)
    run(store, 'policy', 'Серверная политика пользователей через новый EXIT', lambda: _reapply_policy(store))
    url = _control_url(store)
    run(store, 'agent', 'Агент нового зарубежного сервера',
        lambda: enqueue_agent(store, configured_vault(), node, url, request_id=str(uuid.uuid4())))


def replace_foreign(store):
    """Swap the foreign node of a working cascade; every stage can be resumed."""
    from . import foreign_replacement as replacement
    from .server_inventory import configured_vault
    row = replacement.open_replacement(store.conn)
    cache = {}
    try:
        if row is None:
            old = replacement.current_foreign(store.conn)
            if not replacement.local_ready(store, configured_vault()):
                raise WizardError('node_update_required: сначала обнови исполнитель на этом сервере')
            print('Замена зарубежного сервера. Пока новый сервер проверяется и готовится, прежний продолжает '
                  'работать. Пользователи и их конфиги остаются: они подключаются к российскому серверу.', flush=True)
            print('Новому VPS нужен вход root или sudo и публичный IPv4. Рекомендуются три адреса (EXIT, LINK-A, '
                  'LINK-B) с резервным каналом; с одним или двумя адресами резерва нет.', flush=True)
            if not _yes('Начать замену?'):
                raise WizardError('Замена не начата; ничего не изменено')
            row = replacement.start(store, old)
        else:
            print('Продолжается начатая замена зарубежного сервера.', flush=True)
        if row['state'] == 'preparing':
            node = _new_foreign(store, row)
            row = replacement.open_replacement(store.conn)
            run = _replacement_runner(row['id'])
            no_roles = not store.conn.execute('SELECT 1 FROM node_endpoints WHERE node_id=?', (node,)).fetchone()
            inventory = _ssh_stage(store, 'inventory', 'Проверка нового зарубежного сервера', node,
                                   inventory=True, cache=cache, refresh=no_roles, run=run)
            taken_over = _take_over(store, node, cache)
            _roles(store, node, inventory, taken_over=taken_over)
            _ssh_stage(store, 'setup', 'Подготовка нового зарубежного сервера', node, cache=cache, run=run)
        node = row['new_node'] or replacement.open_replacement(store.conn)['new_node']
        if row['state'] in ('preparing', 'unbinding'):
            _rebind_local(store, row, node)
        try:
            _finish_replacement(store, row, node)
        except (WizardError, replacement.ReplacementError, ValueError) as error:
            raise WizardError(str(error) + '\n' + NO_EGRESS) from None
        replacement.complete(store, row['id'])
        print('Замена завершена: каскад работает через новый зарубежный сервер. Прежний сервер больше не '
              'используется; его можно очистить отдельно.', flush=True)
        print(json.dumps({'replaced': True, 'old_node': row['old_node'], 'new_node': node}), flush=True)
    finally:
        for secret in cache.values():
            secret.clear()
        cache.clear()


def main():
    parser = argparse.ArgumentParser(description='Fresh cascade bootstrap without Telegram polling')
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init')
    init.add_argument('--private-root', required=True)
    init.add_argument('--controller-hostname', required=True)
    configure_parser = commands.add_parser('configure')
    configure_parser.add_argument('--edit-foreign-ssh', action='store_true', help='correct an initial foreign SSH typo before roles or setup')
    configure_parser.add_argument('--edit-local-ssh', action='store_true', help='correct an initial local SSH typo before remote installation')
    commands.add_parser('status')
    activate = commands.add_parser('activate')
    activate.add_argument('--environment', required=True)
    activate.add_argument('--confirmed', action='store_true')
    replace = commands.add_parser('replace-foreign', help='replace the foreign node of a working cascade')
    replace_mode = replace.add_mutually_exclusive_group()
    replace_mode.add_argument('--check', action='store_true', help='JSON: whether this host executor must be updated first')
    replace_mode.add_argument('--status', action='store_true', help='JSON: the open or last completed replacement')
    replace_mode.add_argument('--cancel', action='store_true', help='abandon a replacement before this host was rebound')
    args = parser.parse_args()
    load_dotenv()
    if args.command == 'replace-foreign':
        return _replace_main(parser, args)
    from .cascade_bootstrap import BootstrapError
    from .controller_migration import MigrationError
    try:
        from . import cascade_bootstrap as cascade
        if args.command == 'init':
            result = cascade.initialize_fresh(os.environ.get('DB_PATH', '/data/bot.db'),
                                              args.private_root, args.controller_hostname)
            print(json.dumps({'initialized': True, 'phase': result['phase']}, ensure_ascii=False), flush=True)
            return
        from .jobs import JobStore
        database = os.environ.get('DB_PATH', '/data/bot.db')
        if not Path(database).is_file():
            raise WizardError('Сначала выполни init для новой установки')
        store = JobStore(database)
        try:
            if args.command == 'configure':
                configure(store, edit_foreign_ssh=args.edit_foreign_ssh, edit_local_ssh=args.edit_local_ssh)
            elif args.command == 'status':
                print(json.dumps(_status(store.conn), ensure_ascii=False), flush=True)
            else:
                import asyncio
                from .cascade_activation import activate
                print(json.dumps(asyncio.run(activate(args.environment, confirmed=args.confirmed)), ensure_ascii=False), flush=True)
        finally:
            store.close()
    except (WizardError, BootstrapError, MigrationError) as error:
        parser.exit(1, str(error) + '\nПрогресс сохранён; бот не включается автоматически.\n')
    except (Exception, KeyboardInterrupt):
        parser.exit(1, 'Этап не завершён. Прогресс сохранён; проверь status и повтори configure. '
                    'Бот автоматически не включается, секреты не выводятся.\n')



def _replace_main(parser, args):
    from .foreign_replacement import ReplacementError
    from .jobs import JobStore
    database = os.environ.get('DB_PATH', '/data/bot.db')
    if not Path(database).is_file():
        parser.exit(1, 'База бота не найдена; замена возможна только на установленном контроллере.\n')
    store = JobStore(database)
    try:
        from . import foreign_replacement as replacement
        if args.check:
            from .server_inventory import configured_vault
            print(json.dumps(dict(replacement.summary(store.conn),
                                  local_update_required=not replacement.local_ready(store, configured_vault()))), flush=True)
        elif args.status:
            print(json.dumps(replacement.summary(store.conn)), flush=True)
        elif args.cancel:
            row = replacement.open_replacement(store.conn)
            if not row:
                raise WizardError('Незавершённой замены нет')
            replacement.cancel(store, row['id'])
            print('Замена отменена; работает прежний зарубежный сервер.', flush=True)
        else:
            replace_foreign(store)
    except (WizardError, ReplacementError) as error:
        hint = _replace_hint(store)
        parser.exit(1, str(error) + ('' if hint in str(error) or args.check or args.status else '\n' + hint) + '\n')
    except UnicodeError:
        parser.exit(1, 'Не удалось прочитать введённые данные; секреты не выводятся. ' + REPLACE_RETRY + '\n')
    except ValueError as error:  # A failed or cancelled job: controlled text from the job follower.
        parser.exit(1, str(error) + '\n' + _replace_hint(store) + '\n')
    except (Exception, KeyboardInterrupt):
        parser.exit(1, 'Этап замены не завершён. Прогресс сохранён, секреты не выводятся.\n' + _replace_hint(store) + '\n')
    finally:
        store.close()


def _replace_hint(store):
    from .foreign_replacement import summary
    try:
        state = summary(store.conn)['state']
    except Exception:
        state = None
    return NO_EGRESS if state in ('unbinding', 'switched') else REPLACE_RETRY


if __name__ == '__main__':
    main()

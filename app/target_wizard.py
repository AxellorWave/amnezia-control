"""Console guide for a staged controller, without Telegram polling."""
import getpass
import json
import time
import uuid

from .jobs import JobStore
from .migration_jobs import _marker, enqueue_target
from .node_setup import enqueue_setup, preview_details, approve_setup
from .server_inventory import approval_details, approve_inventory, configured_vault
from .ssh import HostTrust, Target
from .vault import _read_private


def wait(store, identifier, *, deadline_seconds=1800, fingerprints=(), approve_plan=False):
    """Follow a job; fingerprints already verified by the caller and approve_plan skip prompts."""
    from .handlers.servers_admin import _step_title, ERROR_NAMES
    deadline, previous, announced = time.monotonic() + deadline_seconds, None, 0
    while time.monotonic() < deadline:
        job = store.get(identifier)
        current = (job['state'], job['step'], job['progress'])
        if current != previous:
            print(f"{job['progress']}% · {_step_title(job['step'])}", flush=True)
            previous, announced = current, time.monotonic()
        elif time.monotonic() - announced >= 30:
            print('Этап ещё выполняется; задача и её прогресс сохранены.', flush=True)
            announced = time.monotonic()
        if job['state'] == 'succeeded':
            return
        if job['state'] in ('failed', 'cancelled'):
            raise ValueError(ERROR_NAMES.get(job['error_code'], 'Задача остановлена. Проверь её состояние перед повторным запуском.'))
        if job['state'] == 'waiting':
            if job['step'] == 'approve_setup':
                preview = preview_details(store, identifier)
                print('План: ' + json.dumps({key: preview[key] for key in ('os', 'architecture', 'missing_packages')}, ensure_ascii=False))
                if not approve_plan and input('Настроить выбранный сервер по этому плану? [да/нет]: ').strip().lower() not in ('да', 'yes'):
                    store.cancel(identifier)
                    raise ValueError('Подготовка отменена')
                approve_setup(store, identifier, preview['confirmation'])
            elif job['step'] == 'verify_host_key':
                details = approval_details(store, identifier)
                print(f"SSH {details['username']}@{details['address']}:{details['port']}\nОтпечаток: {details['fingerprint']}")
                if not fingerprints:
                    print('Сверь отпечаток через независимую консоль хостера. Он нужен администратору при настройке, пользователям VPN вводить его не требуется.')
                if fingerprints:
                    # Verified over the operator's own SSH session; a different key is never accepted.
                    if details['fingerprint'] not in fingerprints:
                        store.cancel(identifier)
                        raise ValueError('Отпечаток сервера не совпал с проверенным при подключении')
                    print('Отпечаток совпадает с проверенным при подключении.', flush=True)
                elif input('Введи подтверждённый SHA256-отпечаток: ').strip() != details['fingerprint']:
                    store.cancel(identifier)
                    raise ValueError('Отпечаток не подтверждён')
                approve_inventory(store, identifier, details['confirmation'])
            else:
                raise ValueError('Задача требует отдельной проверки администратора')
        time.sleep(1)
    raise ValueError('Истекло время ожидания. Задача сохранена; проверь status по её ID, не запускай установку поверх неё.')


def run(store, args):
    _marker(store.conn)
    trust = HostTrust(store.conn)
    old = trust.get('local')
    target = Target(args.address, args.port, args.username)
    trust.configure('local', target, expected_revision=old['revision'] if old else None)
    credentials = {'password': getpass.getpass('Пароль SSH: ')} if args.password else {
        'private_key': _read_private(args.key_file, 1024 * 1024).decode()}
    if args.ask_passphrase:
        credentials['passphrase'] = getpass.getpass('Passphrase SSH-ключа: ')
    if args.ask_sudo_password:
        credentials['sudo_password'] = getpass.getpass('Пароль sudo: ')
    vault = configured_vault()
    reference = vault.put('local', 'ssh_bootstrap', credentials)
    del credentials
    identifier = enqueue_setup(store, 'local', reference, request_id=str(uuid.uuid4()))
    print('Локальный SSH-исполнитель · задача ' + identifier, flush=True)
    fingerprints = tuple(getattr(args, 'trusted_fingerprint', None) or ())
    approve_plan = bool(getattr(args, 'approve_plan', False))
    wait(store, identifier, fingerprints=fingerprints, approve_plan=approve_plan)
    vault.delete(reference)
    for kind, title in (('network', 'Каналы и защищённая маршрутизация'), ('protocols', 'Клиентские протоколы и сертификаты')):
        identifier = enqueue_target(store, kind, request_id=str(uuid.uuid4()))
        print(title + ' · задача ' + identifier, flush=True)
        wait(store, identifier, fingerprints=fingerprints, approve_plan=approve_plan)
    print('Локальная подготовка завершена. Polling остаётся выключенным. Проверь прежние клиентские конфиги через временный DNS override; финальный снимок и DNS-переход выполняются отдельно.', flush=True)


def update_node(store, args):
    """Reinstall the current executor on an already managed node (adopt), following progress.

    Uses administrator SSH credentials once; the confirmed host key and the
    node's roles stay. Needed before operations that older executors lack.
    """
    from .server_purge import foreign_node
    node_id = 'local' if args.node == 'local' else foreign_node(store.conn, args.node)
    if not HostTrust(store.conn).get(node_id):
        raise ValueError('Сервер ещё не подключён к управлению')
    credentials = {'password': getpass.getpass('Пароль SSH: ')} if args.password else {
        'private_key': _read_private(args.key_file, 1024 * 1024).decode()}
    vault = configured_vault()
    reference = vault.put(node_id, 'ssh_bootstrap', credentials)
    del credentials
    try:
        identifier = enqueue_setup(store, node_id, reference, request_id=str(uuid.uuid4()), adopt=True)
        print('Обновление исполнителя · задача ' + identifier, flush=True)
        wait(store, identifier, fingerprints=tuple(args.trusted_fingerprint or ()), approve_plan=args.approve_plan)
    finally:
        vault.delete(reference)
    print('Исполнитель обновлён.', flush=True)

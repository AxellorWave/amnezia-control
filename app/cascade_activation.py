"""Final checks for a fresh cascade; never starts a Telegram polling process."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid
from urllib.parse import urlsplit

from . import cascade_bootstrap as cascade
from .controller_handoff import _environment, _write_environment, verify_dns, verify_paths
from .inventory import _transaction
from .remote_node import canonical, write_private
from .vault import _read_private


def verify_environment_bindings(values):
    from . import docker_util
    identity = docker_util._self_container_id()
    container = docker_util.inspect(identity) if identity else None
    if not container:
        raise cascade.BootstrapError('Активацию нужно выполнять через установленный мастер Compose')
    if container.get('HostConfig', {}).get('NetworkMode') != 'host':
        raise cascade.BootstrapError('Проверку выхода Telegram нужно выполнять в сети хоста')
    expected = {
        'HOST_DATA_DIR': str(Path(os.environ['DB_PATH']).parent),
        'SERVER_VAULT_HOST_DIR': os.environ['SERVER_VAULT_DIR'],
        'SERVER_VAULT_HOST_KEY_DIR': str(Path(os.environ['SERVER_VAULT_KEY_FILE']).parent),
        'NODE_TLS_BUNDLE_DIR': os.environ['SERVER_TLS_DIR'],
        'NODE_TLS_PASSWORD_DIR': str(Path(os.environ['SERVER_TLS_PASSWORD_FILE']).parent),
    }
    for key, target in expected.items():
        mounts = [item for item in container.get('Mounts', []) if item.get('Type') == 'bind'
                  and item.get('Destination') == target]
        if len(mounts) != 1 or values.get(key) != mounts[0]['Source']:
            raise cascade.BootstrapError('Пути данных или секретов в .env не совпадают с текущими томами')


async def verify_policy(conn):
    from .migration_jobs import _desired_network
    from .node_setup import remote_call
    from .remote_node import VERSION, SERVICE_USER
    from .server_inventory import configured_vault
    from .ssh import HostTrust, Target, connect
    host = HostTrust(conn).get('local')
    service = conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    if not host or not host['trusted_key'] or not service:
        raise cascade.BootstrapError('Локальный исполнитель ещё не готов')
    credentials = configured_vault().get(service[0], node_id='local', purpose='ssh_service')
    async with connect(Target(host['address'], host['port'], SERVICE_USER), host['trusted_key'], credentials) as connection:
        result = await remote_call(connection, {'version': VERSION, 'node_id': 'local',
            'operation_id': str(uuid.uuid4()), 'fence': 1, 'operation': 'routing_status', 'payload': {}})
    expected = _desired_network(conn)['policy_digest']
    if result != {'intact': True, 'digest': expected, 'ipv6': 'blocked'}:
        raise cascade.BootstrapError('Защищённая серверная маршрутизация не подтверждена')


async def activate(environment, *, confirmed=False):
    from .controller_handoff import COMPOSE
    from .migration_jobs import _desired_network
    from .node_pki import server_context
    # Serializes activation with initialization and avoids concurrent rewrites.
    database = os.environ['DB_PATH']
    with cascade._initializing(Path(database).absolute().parent):
        with sqlite3.connect(database) as conn:
            state = cascade.load(conn)
            values, environment_hash = _environment(environment)
            verify_environment_bindings(values)
            if (state['phase'] == 'active' and cascade._read_marker(cascade.marker_path(conn)).get('activation_environment') == environment_hash):
                return {'activated': True, 'next': 'start_bot'}
            if not confirmed or state['phase'] not in ('ready', 'active'):
                raise cascade.BootstrapError('Сначала заверши мастер и подтверди запуск единственного бота')
            for name in ('BOT_TOKEN', 'ADMIN_IDS', 'VPN_HOST', 'SUB_HOST', 'NODE_CONTROL_URL'):
                if values.get(name) != os.getenv(name):
                    raise cascade.BootstrapError('Окружение изменилось: перезапусти мастер с сохранённым .env')
            control = urlsplit(values.get('NODE_CONTROL_URL', ''))
            try:
                control_port = 443 if control.port is None else control.port
                if not 1 <= control_port <= 65535:
                    raise ValueError()
            except ValueError:
                raise cascade.BootstrapError('Некорректный порт служебной связи') from None
            if (control.scheme != 'https' or control.hostname != state['controller_hostname']
                    or control.username or control.password or control.path not in ('', '/')
                    or control.query or control.fragment or control_port != int(os.getenv('NODE_CONTROL_PORT', '18443'))):
                raise cascade.BootstrapError('Служебный URL не совпадает с сертификатом контроллера')
            server_context(os.environ['SERVER_TLS_DIR'], os.environ['SERVER_TLS_PASSWORD_FILE'])
            proof = await verify_paths(conn)
            await verify_policy(conn)
            verify_dns(proof['address'])
            desired = _desired_network(conn)
            if desired['node_id'] != state['foreign_node']:
                raise cascade.BootstrapError('Зарубежный узел установки изменился')
            report = conn.execute('SELECT seen_at,condition FROM node_reports WHERE node_id=?', (state['foreign_node'],)).fetchone()
            now = time.time()
            if (not report or report[0] < state['created_at'] or not 0 <= now-report[0] <= 90
                    or json.loads(report[1]) != {'missing': [], 'new': []}):
                raise cascade.BootstrapError('Дождись свежего отчёта Германии без ошибок адресов')
            if os.getenv('BOT_EGRESS_MARK') != '44050':
                raise cascade.BootstrapError('Не настроен защищённый выход Telegram')
            from aiogram import Bot
            from .bot_transport import create_session
            bot = Bot(values['BOT_TOKEN'], session=create_session())
            try:
                account = await asyncio.wait_for(bot.get_me(), timeout=30)
            finally:
                await bot.session.close()
            # Environment first, DB second, marker last. Any interruption before
            # the last write still blocks polling, even across a host reboot.
            _write_environment(environment, {'CONTROLLER_STANDBY': '0',
                'SUB_LISTEN': '0.0.0.0',
                'COMPOSE_FILE': ':'.join(name for name in COMPOSE if name != 'docker-compose.transfer.yml')})
            with _transaction(conn):
                conn.execute("UPDATE cascade_run SET phase='active',updated_at=? WHERE singleton=1", (time.time(),))
            marker = cascade._publish(conn)
            marker.update(purpose=cascade.PURPOSE,
                activation_environment=hashlib.sha256(_read_private(environment, 1024*1024)).hexdigest())
            write_private(cascade.marker_path(conn), canonical(marker))
            return {'activated': True, 'next': 'start_bot', 'bot_username': account.username}

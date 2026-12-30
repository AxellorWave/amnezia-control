"""Frozen-source handoff and reverse data transfer for a compatible controller."""
import asyncio
from contextlib import contextmanager
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlsplit
import uuid

from dotenv import dotenv_values

from .controller_migration import MigrationError, prepared_package
from .migration_jobs import _desired_network, _identity
from .remote_node import canonical, write_private
from .vault import _read_private

BUSINESS = ('users', 'devices', 'sub_devices', 'limit_notices', 'traffic', 'route_prefs',
            'broadcasts', 'bc_items', 'bc_queue', 'conversations', 'incidents', 'incident_notified',
            'block_checks', 'site_requests', 'site_request_events', 'site_request_outbox',
            'access_notices', 'donations', 'donation_goal')
# Packages made by earlier releases do not have these tables.
OPTIONAL_BUSINESS = ('access_notices', 'donations', 'donation_goal')
CONFIGURATION = ('controller_identity', 'node_endpoints', 'route_overrides', 'server_route_settings',
                 'node_certificates', 'node_agent_deployments')
# Activation switches one Compose file into the working mode through .env.
ACTIVE_ENVIRONMENT = {'CONTROLLER_STANDBY': '0', 'SUB_LISTEN': '0.0.0.0', 'BOT_EGRESS_MARK': '44050'}
# Layered Compose selection from earlier releases; dropped on every rewrite.
OBSOLETE_ENVIRONMENT = ('COMPOSE_FILE', 'MIGRATION_DATA_DIR')


def data_dir():
    return Path(os.environ['DB_PATH']).absolute().parent


def marker_path():
    return data_dir() / 'controller-migration.json'


def marker():
    try:
        value = json.loads(marker_path().read_text())
        if value.get('version') != 1 or value.get('incomplete'):
            raise ValueError()
        return value
    except Exception:
        raise MigrationError('Нет проверенного состояния переноса') from None


@contextmanager
def locked():
    import fcntl
    path = data_dir() / 'controller-transfer/handoff.lock'
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    except BlockingIOError:
        raise MigrationError('Другая операция переноса ещё выполняется') from None
    finally:
        os.close(fd)


def service_inventory(*, stopped=False):
    """Find services by Compose ownership and the actual /data bind, not archive paths."""
    from . import docker_util as docker
    own = docker.inspect(docker._self_container_id()) if docker._self_container_id() else None
    own_id = own.get('Id') if own else None
    bot = docker.inspect(os.getenv('BOT_CONTAINER', 'amnezia-bot'))
    labels = ((bot or {}).get('Config') or {}).get('Labels') or {}
    project = labels.get('com.docker.compose.project')
    expected_data = docker.host_data_dir(str(data_dir()))
    if not project or labels.get('com.docker.compose.service') != 'bot':
        raise MigrationError('Нужна инвентаризация установки Compose')
    result, services = [], set()
    for entry in docker.ps_all():
        value = docker.inspect(entry['name'])
        if not value:
            raise MigrationError('Не удалось проверить контейнеры')
        if value.get('Id') == own_id:
            continue
        if not any(item.get('Destination') == str(data_dir()) and item.get('Source') == expected_data
                   for item in value.get('Mounts', [])):
            continue
        current = (value.get('Config') or {}).get('Labels') or {}
        service = current.get('com.docker.compose.service')
        if current.get('com.docker.compose.project') != project or service not in ('bot', 'worker', 'node-controller') or current.get('com.docker.compose.oneoff', '').lower() == 'true':
            if value.get('State', {}).get('Running'):
                raise MigrationError('Другой процесс использует данные. Останови его перед снимком.')
            continue
        if service in services:
            raise MigrationError('Найдены дубликаты управляющих служб')
        services.add(service)
        if stopped and value.get('State', {}).get('Running'):
            raise MigrationError('Сначала останови bot, worker и node-controller')
        result.append({'service': service, 'id': value['Id'], 'running': bool(value.get('State', {}).get('Running'))})
    if services != {'bot', 'worker', 'node-controller'}:
        raise MigrationError('Не найдены все три управляющие службы')
    return sorted(result, key=lambda value: value['service'])


def _rows(conn, table):
    return sorted(conn.execute(f'SELECT * FROM "{table}"').fetchall(), key=repr)


def _proof(conn):
    desired = _desired_network(conn)
    host = conn.execute("SELECT address,revision FROM ssh_hosts WHERE node_id='local'").fetchone()
    return {'host_revision': host[1], 'policy_digest': desired['policy_digest'], 'address': host[0]}


def _sign(value):
    key = _read_private(os.environ['SERVER_VAULT_KEY_FILE'], 1024)
    return dict(value, signature=hmac.new(key, canonical(value), hashlib.sha256).hexdigest())


def _signed_receipt(path):
    try:
        value = json.loads(_read_private(path, 65536))
        signature = value.pop('signature')
        if not hmac.compare_digest(signature, _sign(value)['signature']):
            raise ValueError()
        return value
    except Exception:
        raise MigrationError('Подтверждение узла повреждено или относится к другому контроллеру') from None


def prepare_handoff(output):
    """Bind the next final transfer to this particular prepared installation."""
    with locked():
        state = marker()
        if (state['phase'] not in ('standby', 'frozen') or state.get('finalizing')
                or not state.get('network_ready') or not state.get('protocols_ready')):
            raise MigrationError('Сначала подготовь шлюз и проверь прежние клиентские профили')
        acceptance = state.setdefault('acceptance', {'target_id': state['id'], 'challenge': str(uuid.uuid4())})
        value = dict(acceptance, version=1, kind='prepared_target', created_at=time.time())
        write_private(marker_path(), canonical(state))
        write_private(Path(output), canonical(_sign(value)))
        return {'prepared': True, 'receipt': str(output), 'polling_enabled': False}


def _idle(conn):
    if conn.execute("SELECT 1 FROM server_jobs WHERE state IN ('running','waiting')").fetchone():
        raise MigrationError('Сначала заверши или восстанови прерванные операции управления серверами')


def freeze_source(target_receipt):
    with locked(), sqlite3.connect(os.environ['DB_PATH']) as conn:
        target = _signed_receipt(target_receipt)
        if target.get('version') != 1 or target.get('kind') != 'prepared_target':
            raise MigrationError('Нужно подтверждение конкретного подготовленного нового узла')
        uuid.UUID(target['target_id'])
        uuid.UUID(target['challenge'])
        previous = marker() if marker_path().exists() else None
        _idle(conn)
        if previous and previous.get('phase') == 'frozen':
            if any(previous['freeze'].get(key) != target[key] for key in ('target_id', 'challenge')):
                raise MigrationError('Источник уже связан с другим целевым узлом')
            return {'freeze_id': previous['freeze']['id'], 'frozen': True}
        if previous and (previous.get('phase') != 'active' or previous.get('finalizing')):
            raise MigrationError('Сначала заверши подготовку или восстановление текущего хоста')
        services = service_inventory()
        proof = _proof(conn)
        from . import detect
        detect.refresh()
        protocols = [name for name in ('awg', 'xray', 'hy2') if detect.installed(name)]
        if not protocols or any(not detect.running(name) for name in protocols):
            raise MigrationError('Сначала восстанови работоспособность клиентских протоколов')
        identifier = str(uuid.uuid4())
        from .sub_server import tls_paths
        renewal = not tls_paths() or (data_dir() / 'certs/renewal' / (os.getenv('SUB_HOST', '') + '.conf')).is_file()
        value = {'version': 1, 'phase': 'frozen', 'id': identifier,
                 'freeze': {'id': identifier, 'created_at': time.time(), 'services': services,
                            'target_id': target['target_id'], 'challenge': target['challenge']},
                 'network_ready': proof,
                 'protocols_ready': {'protocols': protocols, 'subscription_renewal_ready': renewal},
                 'origin': 'frozen_source', 'subscription_certificate': bool(tls_paths()),
                 'previous': previous}
        write_private(marker_path(), canonical(value))
        return {'freeze_id': identifier, 'frozen': True}


def stopped_source_receipt():
    value = marker()
    if value.get('phase') != 'frozen':
        raise MigrationError('Источник не заморожен')
    uuid.UUID(value['freeze']['id'])
    with sqlite3.connect(os.environ['DB_PATH']) as conn:
        _idle(conn)
    return {'version': 1, 'freeze_id': value['freeze']['id'], 'created_at': value['freeze']['created_at'],
            'target_id': value['freeze']['target_id'], 'challenge': value['freeze']['challenge'],
            'services': service_inventory(stopped=True)}


def freeze_proof(output):
    with locked():
        value = dict(stopped_source_receipt(), kind='source_frozen')
        write_private(Path(output), canonical(_sign(value)))
        return {'frozen': True, 'receipt': str(output), 'polling_enabled': False}


def _receipt(root, manifest):
    try:
        receipt = json.loads((root / 'handoff.json').read_text())
        uuid.UUID(receipt['freeze_id'])
        uuid.UUID(receipt['target_id'])
        uuid.UUID(receipt['challenge'])
        services = receipt['services']
        if (receipt['version'] != 1 or len(services) != 3
                or {item['service'] for item in services} != {'bot', 'worker', 'node-controller'}
                or any(item['running'] is not False for item in services)
                or not isinstance(receipt['created_at'], (int, float))
                or not 0 < receipt['created_at'] <= manifest['created_at']):
            raise ValueError()
        return receipt
    except Exception:
        raise MigrationError('Нет корректного подтверждения остановки источника') from None


def _target_matches(state, receipt):
    acceptance = state.get('acceptance', {})
    if receipt['target_id'] != state['id'] or acceptance.get('challenge') != receipt['challenge']:
        raise MigrationError('Финальный пакет предназначен другому подготовленному узлу')


def _optional_rows(conn, table):
    # Packages made before address modes existed have no such table: three addresses.
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
        return []
    return _rows(conn, table)


def _compatible(source, target, root):
    for table in CONFIGURATION:
        if _rows(source, table) != _rows(target, table):
            raise MigrationError('Служебные настройки или маршрутизация изменились. Подготовь новый черновик.')
    if _optional_rows(source, 'node_address_modes') != _optional_rows(target, 'node_address_modes'):
        raise MigrationError('Служебные настройки или маршрутизация изменились. Подготовь новый черновик.')
    for table, fields in (('vless_gateways', 'node_id,identity_ref,state'), ('gateway_state', 'node_id,identity_ref,parameters')):
        if source.execute(f'SELECT {fields} FROM {table}').fetchall() != target.execute(f'SELECT {fields} FROM {table}').fetchall():
            raise MigrationError('Идентичность межсерверной связи изменилась')
    if _read_private(os.environ['SERVER_VAULT_KEY_FILE'], 1024) != (root / 'secrets/master.key').read_bytes():
        raise MigrationError('Ключ хранилища изменился')
    if _read_private(Path(os.environ['SERVER_TLS_DIR']) / 'ca.crt', 65536) != (root / 'tls/ca.crt').read_bytes():
        raise MigrationError('Управляющий CA изменился')
    values = dotenv_values(stream=io.StringIO((root / 'controller.env').read_text()), interpolate=False)
    from .backup import ENV_KEYS
    # Preserve all client-visible settings and source limits, but never restore
    # old host paths or addresses supplied as management configuration.
    for key in ENV_KEYS:
        if key in ('HOST_DATA_DIR', 'BOT_TOKEN', 'SUB_LISTEN'):
            continue
        if values.get(key) is not None and values[key] != os.getenv(key, values[key]):
            raise MigrationError('Параметры окружения изменились: повтори подготовку нового хоста')
    if values.get('NODE_CONTROL_URL', '') != os.getenv('NODE_CONTROL_URL', ''):
        raise MigrationError('Служебный домен изменился; сначала согласуй адрес германского агента')


def _protocol_plan(root, full, expected):
    from . import backup, detect
    from .restore_validation import validated_awg
    detect.refresh()
    protocols = backup.protocols_in(full)
    if sorted(protocols) != sorted(expected):
        raise MigrationError('Набор протоколов изменился')
    awg_update = None
    for protocol in protocols:
        if not detect.running(protocol):
            raise MigrationError('Клиентский протокол не запущен')
        prefix = protocol + '/'
        files = {name[len(prefix):]: (root / 'full' / name).read_bytes() for name in full['files'] if name.startswith(prefix)}
        links = {name[len(prefix):]: target for name, target in full.get('links', {}).items() if name.startswith(prefix)}
        live, metadata = backup.COLLECTORS[protocol]()
        if protocol == 'awg':
            def interface(selected):
                return validated_awg(selected)[0].split('[Peer]', 1)[0].strip()
            if interface(files) != interface(live):
                raise MigrationError('Ключи или параметры AWG изменились; требуется новая подготовка')
            normalized = validated_awg(files)[0]
            base = live.get('awg0.conf', live.get('wg0.conf')).decode().split('[Peer]', 1)[0].rstrip()
            _, delimiter, peers = normalized.partition('[Peer]')
            live_name = 'awg0.conf' if 'awg0.conf' in live else 'wg0.conf'
            awg_update = {live_name: base + '\n\n' + delimiter + peers,
                          'clientsTable': files.get('clientsTable', b'[]').decode()}
        elif _identity(protocol, files, links) != _identity(protocol, live, metadata.get('links', {})):
            raise MigrationError('Идентичность клиентского протокола изменилась; требуется новая подготовка')
    return protocols, awg_update


def _apply_awg(files):
    if files is None:
        return
    from .protocols import awg
    old = {name: awg.read_file(awg.CONF_DIR + '/' + name, '') for name in files}
    try:
        for name, value in files.items():
            awg.write_file(awg.CONF_DIR + '/' + name, value)
        awg.sync_wg()
    except Exception:
        for name, value in old.items():
            awg.write_file(awg.CONF_DIR + '/' + name, value)
        awg.sync_wg()
        raise MigrationError('Обновление пиров AWG не завершено. Активация запрещена.') from None


def _sync_proxy_users(protocols, revoked):
    if 'xray' in protocols:
        from .protocols.xray import XRAY, wait_started
        if not XRAY.sync():
            raise MigrationError('Не удалось обновить клиентов Xray')
        # A local restart also removes stale API-only clients on a reused host.
        XRAY.restart()
        wait_started()
    if 'hy2' in protocols and revoked:
        from .protocols.hysteria import stats_api
        stats_api('/kick', 'POST', ['u' + str(uid) for uid in revoked])


def _counter_baseline(protocols):
    """Existing target interfaces keep counters across syncconf and rollback."""
    baseline = {}
    if 'awg' in protocols:
        from .protocols import awg
        try:
            lines = awg.dexec(f'{awg.WG_BIN} show {awg.IFACE} dump').splitlines()
            if not lines:
                raise ValueError()
            for line in lines[1:]:
                fields = line.split('\t')
                if len(fields) < 8:
                    raise ValueError()
                rx, tx = int(fields[5]), int(fields[6])
                if min(rx, tx) < 0:
                    raise ValueError()
                baseline[fields[0]] = (rx, tx)
        except Exception:
            raise MigrationError('Не удалось снять исходные счётчики AWG; активация запрещена') from None
    if 'hy2' in protocols:
        from .protocols.hysteria import stats_api
        if not isinstance(stats_api('/traffic?clear=1'), dict):
            raise MigrationError('Не удалось сбросить прежние счётчики Hysteria; активация запрещена')
    return baseline


def apply_final(path, password, confirmation, *, rollback=False):
    with locked():
        state = marker()
        allowed = ('frozen', 'standby') if rollback and state.get('freeze') else ('standby',) if not rollback else ()
        if state.get('phase') not in allowed or not state.get('network_ready') or not state.get('protocols_ready'):
            raise MigrationError('Нужен подготовленный standby или замороженный хост для отката')
        service_inventory(stopped=True)
        with prepared_package(path, password) as (manifest, root, full):
            if manifest['phase'] != 'final' or manifest['_encrypted_sha256'][:16] != confirmation:
                raise MigrationError('Нужен подтверждённый финальный пакет')
            receipt = _receipt(root, manifest)
            _target_matches(state, receipt)
            minimum = state['freeze']['created_at'] if rollback else state.get('source_created_at', 0)
            if manifest['created_at'] < minimum:
                raise MigrationError('Пакет старше текущего переноса. Проверь время серверов и создай свежий снимок.')
            if rollback and receipt['freeze_id'] == state['freeze']['id']:
                raise MigrationError('Для отката нужны свежие данные с нового хоста, а не его старый исходный снимок')
            conn = sqlite3.connect(os.environ['DB_PATH'])
            source = sqlite3.connect(root / 'managed.db')
            try:
                _compatible(source, conn, root)
                if _proof(conn)['host_revision'] != state['network_ready']['host_revision'] or _proof(conn)['policy_digest'] != state['network_ready']['policy_digest']:
                    raise MigrationError('Локальные SSH или маршруты изменились после проверки')
                protocols, awg_update = _protocol_plan(root, full, state['protocols_ready']['protocols'])
                sha = manifest['_encrypted_sha256']
                if state.get('final_data', {}).get('sha256') == sha:
                    return {'synced': True, 'counts': state['final_data']['counts'], 'polling_enabled': False}
                if state.get('finalizing') and state['finalizing']['sha256'] != sha:
                    raise MigrationError('Сначала заверши предыдущий финальный пакет')
                old_users = dict(conn.execute('SELECT chat_id,hy2_pass FROM users WHERE status=\'approved\''))
                new_users = dict(source.execute('SELECT chat_id,hy2_pass FROM users WHERE status=\'approved\''))
                revoked = [uid for uid, value in old_users.items() if new_users.get(uid) != value]
                if not state.get('finalizing'):
                    backup_dir = data_dir() / 'controller-transfer' / ('before-final-' + str(uuid.uuid4()))
                    backup_dir.mkdir(mode=0o700)
                    with sqlite3.connect(backup_dir / 'bot.db') as snapshot:
                        conn.backup(snapshot)
                    os.chmod(backup_dir / 'bot.db', 0o600)
                    state['finalizing'] = {'sha256': sha, 'backup': backup_dir.name, 'revoked': revoked}
                    # Preserve a retry journal before any file/runtime/DB mutation.
                    write_private(marker_path(), canonical(state))
                records = {table: (_optional_rows if table in OPTIONAL_BUSINESS else _rows)(source, table)
                           for table in BUSINESS}
                _apply_awg(awg_update)
                baseline = _counter_baseline(protocols)
                with conn:
                    conn.execute('BEGIN IMMEDIATE')
                    for table in BUSINESS:
                        columns = [row[1] for row in conn.execute(f'PRAGMA table_info("{table}")')]
                        conn.execute(f'DELETE FROM "{table}"')
                        conn.executemany(f'INSERT INTO "{table}" VALUES (' + ','.join('?' for _ in columns) + ')', records[table])
                        sequence = source.execute('SELECT seq FROM sqlite_sequence WHERE name=?', (table,)).fetchone()
                        if sequence:
                            conn.execute('INSERT INTO sqlite_sequence(name,seq) SELECT ?,? '
                                         'WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name=?)',
                                         (table, sequence[0], table))
                            conn.execute('UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?', (sequence[0], table))
                    conn.execute("UPDATE broadcasts SET status='draft',scheduled_at=NULL,progress_chat=NULL,progress_msg=NULL WHERE status IN ('sending','scheduled')")
                    conn.execute('UPDATE devices SET rx_last=0,tx_last=0')
                    for public, (rx, tx) in baseline.items():
                        conn.execute('UPDATE devices SET rx_last=?,tx_last=? WHERE pub=?', (rx, tx, public))
                    conn.execute('UPDATE traffic SET rx_last=0,tx_last=0')
                    # Preserve notifications produced after the draft without
                    # rewinding the target's current report sequence/state.
                    for table in ('node_report_events', 'node_event_deliveries'):
                        columns = list(conn.execute(f'PRAGMA table_info("{table}")'))
                        conn.executemany(f'INSERT OR IGNORE INTO "{table}" VALUES (' +
                                         ','.join('?' for _ in columns) + ')', _rows(source, table))
                    conn.execute('UPDATE site_request_outbox SET lease=NULL,lease_until=0 WHERE delivered_at IS NULL')
                    if conn.execute('PRAGMA foreign_key_check').fetchone():
                        raise MigrationError('Нарушена целостность ссылок после копирования')
                _sync_proxy_users(protocols, state['finalizing']['revoked'])
                from .migration_jobs import _restore_subscription
                for name in ('cert.pem', 'key.pem'):
                    if (root / 'subscription' / name).exists():
                        write_private(data_dir() / 'controller-transfer/subscription' / name,
                                      (root / 'subscription' / name).read_bytes())
                renewal = _restore_subscription(root / 'full', full)
                state['protocols_ready']['subscription_renewal_ready'] = renewal
                # The CA must match, but its domain server leaf may have renewed.
                for name in ('server.crt', 'server.key'):
                    write_private(Path(os.environ['SERVER_TLS_DIR']) / name, (root / 'tls' / name).read_bytes())
                write_private(Path(os.environ['SERVER_TLS_PASSWORD_FILE']), (root / 'secrets/tls-password').read_bytes())
                if conn.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise MigrationError('Нарушена целостность базы')
                # Keep the new trusted SSH identity, fences and agent sequence.
                state['final_data'] = {'sha256': sha, 'package_id': manifest['id'], 'freeze_id': receipt['freeze_id'],
                    'counts': {table: len(records[table]) for table in ('users', 'devices', 'sub_devices', 'site_requests')},
                    'synced_at': time.time(), 'rollback': rollback}
                state['phase'], state['package_phase'] = 'standby', 'final'
                state.pop('finalizing', None)
                write_private(data_dir() / 'controller-transfer/full.tar.gz', (root / 'full.tar.gz').read_bytes())
                write_private(marker_path(), canonical(state))
                return {'synced': True, 'counts': state['final_data']['counts'], 'polling_enabled': False}
            finally:
                source.close()
                conn.close()


async def verify_paths(conn):
    from .node_setup import remote_call
    from .remote_node import VERSION, SERVICE_USER
    from .server_inventory import configured_vault
    from .ssh import HostTrust, Target, connect
    host = HostTrust(conn).get('local')
    row = conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    if not host or not host['trusted_key'] or not row:
        raise MigrationError('Локальный исполнитель не готов')
    credentials = configured_vault().get(row[0], node_id='local', purpose='ssh_service')
    desired = _desired_network(conn)
    async with connect(Target(host['address'], host['port'], SERVICE_USER), host['trusted_key'], credentials) as connection:
        from .link_setup import desired_links
        for operation, payload in [('probe_vless_link', {'role': role}) for role in desired_links(desired)] + [('probe_bot_egress', {})]:
            result = await remote_call(connection, {'version': VERSION, 'node_id': 'local', 'operation_id': str(uuid.uuid4()),
                                                  'fence': 1, 'operation': operation, 'payload': payload})
            if (operation == 'probe_vless_link' and not result.get('healthy')) or (operation == 'probe_bot_egress' and result.get('address') != desired['endpoints']['exit']['address']):
                raise MigrationError('Проверка канала или защищённого EXIT не прошла')
    return _proof(conn)


def verify_dns(address):
    if not ipaddress.IPv4Address(address).is_global:
        raise MigrationError('Нужен публичный IPv4 российского узла')
    control = urlsplit(os.getenv('NODE_CONTROL_URL', ''))
    if control.scheme != 'https' or not control.hostname:
        raise MigrationError('Нужен HTTPS-домен служебного контроллера')
    hosts = {os.environ['VPN_HOST'], os.environ.get('SUB_HOST') or os.environ['VPN_HOST'], control.hostname}
    for host in hosts:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise MigrationError('Для этого мастера нужны постоянные домены VPN, подписок и контроллера')
        values = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        if values != {address}:
            raise MigrationError('Дождись A-записей на новый VPS и убери несовместимую AAAA/CDN proxy')


def _write_environment(path, updates):
    import re
    text = _read_private(path, 1024*1024).decode()
    for key in OBSOLETE_ENVIRONMENT:
        text = re.sub(r'^' + re.escape(key) + r'=.*\n?', '', text, flags=re.M)
    for key, value in updates.items():
        expression = re.compile(r'^' + re.escape(key) + r'=.*$', re.M)
        if len(expression.findall(text)) > 1:
            raise MigrationError('В окружении повторяется управляющий параметр')
        line = key + '=' + json.dumps(value)
        text = expression.sub(lambda _: line, text) if expression.search(text) else text.rstrip('\n') + '\n' + line + '\n'
    write_private(path, text.encode())


def _data_directory(values):
    # Carry a transfer-staged data path over to the single Compose file.
    directory = values.get('DATA_DIR') or values.get('MIGRATION_DATA_DIR')
    return {'DATA_DIR': directory} if directory else {}


def _environment(environment):
    from . import docker_util
    raw = _read_private(environment, 1024*1024)
    values = dotenv_values(stream=io.StringIO(raw.decode()), interpolate=False)
    current = docker_util.host_data_dir(str(data_dir()))
    if any(values.get(key) not in (None, current) for key in ('DATA_DIR', 'MIGRATION_DATA_DIR')):
        raise MigrationError('Окружение относится к другому каталогу данных')
    if values.get('DB_PATH', '/data/bot.db') != '/data/bot.db':
        raise MigrationError('Неподдерживаемый путь БД')
    return values, hashlib.sha256(raw).hexdigest()


async def activate(environment, *, clients_tested=False):
    with locked():
        state = marker()
        values, environment_hash = _environment(environment)
        if (state.get('phase') == 'active' and state.get('final_data') and state.get('activated_at')
                and state.get('activation_environment') == environment_hash):
            return {'activated': True, 'next': 'restart_target_services', 'counts': state['final_data']['counts']}
        if not clients_tested or state.get('phase') != 'standby' or state.get('package_phase') != 'final' or not state.get('final_data') or state.get('finalizing'):
            raise MigrationError('Нужны финальный снимок и подтверждённые проверки старых клиентских конфигов')
        if not state.get('protocols_ready', {}).get('subscription_renewal_ready'):
            raise MigrationError('Сначала восстанови продление сертификата подписок')
        # Keep the source barrier, and verify this environment belongs to this
        # actual data bind before enabling anything persistently.
        with sqlite3.connect(os.environ['DB_PATH']) as conn:
            proof = await verify_paths(conn)
            if proof['host_revision'] != state['network_ready']['host_revision'] or proof['policy_digest'] != state['network_ready']['policy_digest']:
                raise MigrationError('Сетевая подготовка устарела')
            verify_dns(proof['address'])
            node = _desired_network(conn)['node_id']
            report = conn.execute('SELECT seen_at,condition FROM node_reports WHERE node_id=?', (node,)).fetchone()
            if (not report or report[0] < state['final_data']['synced_at'] or time.time()-report[0] > 90
                    or json.loads(report[1]) != {'missing': [], 'new': []}):
                raise MigrationError('Дождись свежего отчёта германского агента после обновления DNS')
        if os.getenv('BOT_EGRESS_MARK') != '44050':
            raise MigrationError('Для проверки нужен overlay служебного выхода Telegram')
        from aiogram import Bot
        from .bot_transport import create_session
        bot = Bot(values.get('BOT_TOKEN') or os.environ['BOT_TOKEN'], session=create_session())
        try:
            await bot.get_me()  # Send-only check; never start another poller.
        finally:
            await bot.session.close()
        from .sub_server import tls_paths
        pair = tls_paths()
        if state.get('subscription_certificate') and not pair:
            raise MigrationError('Сертификат подписок утрачен')
        if pair:
            import http.client
            endpoint = os.environ.get('SUB_HOST') or os.environ['VPN_HOST']
            connection = http.client.HTTPSConnection(endpoint, int(os.getenv('SUB_PORT', '2096')), timeout=10, context=ssl.create_default_context())
            connection._create_connection = lambda *a, **k: socket.create_connection(('127.0.0.1', int(os.getenv('SUB_PORT', '2096'))), timeout=10)
            try:
                connection.request('GET', '/')
                connection.getresponse().read(4096)
            finally:
                connection.close()
        # Do not publish subscriptions or polling until all checks pass. The
        # source's frozen marker survives service restarts and host reboot.
        _write_environment(environment, dict(ACTIVE_ENVIRONMENT, **_data_directory(values)))
        state['phase'], state['activated_at'] = 'active', time.time()
        state['activation_environment'] = hashlib.sha256(_read_private(environment, 1024*1024)).hexdigest()
        write_private(marker_path(), canonical(state))
        return {'activated': True, 'next': 'restart_target_services', 'counts': state['final_data']['counts']}


@contextmanager
def _abort_proof(package, password, source_receipt):
    if source_receipt:
        receipt = _signed_receipt(package)
        if receipt.get('kind') != 'source_frozen':
            raise MigrationError('Нужно подписанное подтверждение остановки источника')
        uuid.UUID(receipt['freeze_id'])
        uuid.UUID(receipt['target_id'])
        uuid.UUID(receipt['challenge'])
        if (receipt.get('version') != 1 or len(receipt.get('services', [])) != 3
                or {item['service'] for item in receipt['services']} != {'bot', 'worker', 'node-controller'}
                or any(item['running'] is not False for item in receipt['services'])):
            raise MigrationError('Источник не подтвердил остановку всех управляющих служб')
        yield receipt
    else:
        with prepared_package(package, password) as (manifest, root, _):
            if manifest['phase'] != 'final':
                raise MigrationError('Нужен финальный пакет остановленного источника')
            receipt = _receipt(root, manifest)
            if _read_private(os.environ['SERVER_VAULT_KEY_FILE'], 1024) != (root / 'secrets/master.key').read_bytes():
                raise MigrationError('Пакет другого контроллера')
            yield receipt


def abort_target(package, password, output, *, source_receipt=False):
    """Prove an initial standby never activated, then permanently disarm it."""
    with locked():
        state = marker()
        if state.get('origin') != 'staged' or state.get('phase') not in ('standby', 'aborted') or state.get('activated_at') or state.get('previous') or state.get('finalizing'):
            raise MigrationError('После активации нужен обратный перенос свежего финального пакета')
        services = service_inventory(stopped=True)
        with _abort_proof(package, password, source_receipt) as receipt:
            _target_matches(state, receipt)
            key = _read_private(os.environ['SERVER_VAULT_KEY_FILE'], 1024)
            value = {'version': 1, 'kind': 'unused_target_aborted', 'target_id': state['id'],
                     'challenge': receipt['challenge'],
                     'freeze_id': receipt['freeze_id'], 'created_at': time.time(), 'services': services}
            signed = dict(value, signature=hmac.new(key, canonical(value), hashlib.sha256).hexdigest())
            if state.get('abort_receipt'):
                signed = state['abort_receipt']
                if signed['freeze_id'] != receipt['freeze_id']:
                    raise MigrationError('Этот экземпляр уже отменён для другого перехода')
            # Record the barrier before exposing a receipt that can unfreeze the
            # source; no normal operation can activate an aborted target.
            state['phase'], state['abort_receipt'] = 'aborted', signed
            write_private(marker_path(), canonical(state))
            write_private(Path(output), canonical(signed))
            return {'aborted': True, 'receipt': str(output), 'polling_enabled': False}


async def resume_source(receipt_path, environment):
    with locked():
        state = marker()
        values, environment_hash = _environment(environment)
        receipt_hash = hashlib.sha256(_read_private(receipt_path, 65536)).hexdigest()
        if (state.get('phase') == 'active' and state.get('resumed_receipt') == receipt_hash
                and state.get('resume_environment') == environment_hash):
            return {'resumed': True, 'next': 'restart_source_services'}
        if state.get('phase') != 'frozen':
            raise MigrationError('Этот источник не заморожен')
        service_inventory(stopped=True)
        value = json.loads(_read_private(receipt_path, 65536))
        signature = value.pop('signature')
        key = _read_private(os.environ['SERVER_VAULT_KEY_FILE'], 1024)
        expected = hmac.new(key, canonical(value), hashlib.sha256).hexdigest()
        if (not hmac.compare_digest(signature, expected) or value.get('kind') != 'unused_target_aborted'
                or value.get('version') != 1 or value.get('freeze_id') != state['freeze']['id']
                or value.get('target_id') != state['freeze'].get('target_id')
                or value.get('challenge') != state['freeze'].get('challenge')
                or value.get('created_at', 0) < state['freeze']['created_at']
                or any(item.get('running') is not False for item in value.get('services', []))
                or {item.get('service') for item in value.get('services', [])} != {'bot', 'worker', 'node-controller'}):
            raise MigrationError('Нет подлинного подтверждения отмены неактивированного нового хоста')
        with sqlite3.connect(os.environ['DB_PATH']) as conn:
            proof = await verify_paths(conn)
            verify_dns(proof['address'])
        previous = state.get('previous') or {'version': 1, 'id': state['id']}
        _write_environment(environment, dict(ACTIVE_ENVIRONMENT, **_data_directory(values)))
        previous.update(phase='active', resumed_at=time.time())
        previous['resumed_receipt'] = receipt_hash
        previous['resume_environment'] = hashlib.sha256(_read_private(environment, 1024*1024)).hexdigest()
        write_private(marker_path(), canonical(previous))
        return {'resumed': True, 'next': 'restart_source_services'}

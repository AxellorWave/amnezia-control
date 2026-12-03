"""Fresh cascade ownership, persistent setup barriers and narrowly scoped jobs.

No Telegram connection is made here. Readiness is an intermediate state only;
activation must independently recheck the actual network and bot environment.
"""
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import sqlite3
import time
import uuid

from .inventory import _transaction
from .remote_node import canonical, write_private
from .vault import SecretVault, _private_directory, _read_private, create_key

VERSION = 1
PURPOSE = 'cascade-bootstrap'
PHASES = {'initializing', 'configuring', 'ready', 'active'}
STAGES = {
    'inventory_foreign': ('foreign', {'inventory'}),
    'setup_foreign': ('foreign', {'bootstrap', 'adopt'}),
    'setup_local': ('local', {'bootstrap', 'adopt'}),
    'vless': ('foreign', {'configure_links'}),
    'policy': ('local', {'apply_routes'}),
    'agent': ('foreign', {'bootstrap'}),
    'restore': ('local', {'adopt'}),
}
REQUIRED = {'inventory_foreign', 'setup_foreign', 'setup_local', 'vless', 'policy', 'agent'}


class BootstrapError(ValueError):
    pass


def _database(conn):
    name = next(row[2] for row in conn.execute('PRAGMA database_list') if row[1] == 'main')
    if not name:
        raise BootstrapError('Для установки нужна постоянная база данных')
    return Path(name).absolute()


def marker_path(conn):
    return _database(conn).parent / 'cascade-bootstrap.json'


def migrate(conn):
    with _transaction(conn):
        conn.execute('''CREATE TABLE IF NOT EXISTS cascade_run (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL UNIQUE,
            version INTEGER NOT NULL CHECK(version=1),
            phase TEXT NOT NULL CHECK(phase IN ('initializing','configuring','ready','active')),
            foreign_node TEXT REFERENCES nodes(id), config_digest TEXT NOT NULL,
            controller_hostname TEXT NOT NULL, private_root TEXT NOT NULL,
            created_at REAL NOT NULL, updated_at REAL NOT NULL)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS cascade_jobs (
            run_id TEXT NOT NULL REFERENCES cascade_run(id), stage TEXT NOT NULL,
            job_id TEXT NOT NULL UNIQUE REFERENCES server_jobs(id),
            attempt INTEGER NOT NULL CHECK(attempt>0), job_digest TEXT NOT NULL,
            PRIMARY KEY(run_id,stage,attempt))''')


def _read_marker(path):
    try:
        value = json.loads(_read_private(path, 16384))
        uuid.UUID(value['id'])
        if (value.get('purpose') != PURPOSE or type(value.get('version')) is not int or value['version'] != VERSION
                or value.get('phase') not in PHASES or not re.fullmatch(r'[a-f0-9]{64}', value['config_digest'])
                or not isinstance(value['controller_hostname'], str)):
            raise ValueError()
        return value
    except Exception:
        raise BootstrapError('Нет корректного состояния первоначальной установки') from None


def _publish(conn):
    row = conn.execute('SELECT * FROM cascade_run WHERE singleton=1').fetchone()
    names = [entry[1] for entry in conn.execute('PRAGMA table_info(cascade_run)')]
    value = dict(zip(names, row))
    value.pop('singleton')
    write_private(marker_path(conn), canonical(dict(value, purpose=PURPOSE)))
    return value


def load(conn):
    marker = _read_marker(marker_path(conn))
    try:
        cursor = conn.execute('SELECT * FROM cascade_run WHERE singleton=1')
        row = cursor.fetchone()
        value = dict(zip((entry[0] for entry in cursor.description), row))
        if (value['id'] != marker['id'] or value['version'] != VERSION
                or value['config_digest'] != marker['config_digest']
                or value['controller_hostname'] != marker['controller_hostname']
                or value['phase'] not in PHASES):
            raise ValueError()
        value.pop('singleton')
        return value
    except Exception:
        raise BootstrapError('Состояние установки не совпадает с базой') from None


def blocked(path=None):
    """Unknown/broken bootstrap state always blocks polling, including after boot."""
    database = Path(os.getenv('DB_PATH', 'bot.db')).absolute()
    marker = Path(path) if path is not None else database.parent / 'cascade-bootstrap.json'
    if path is not None:
        database = marker.parent / database.name
    if marker.exists() or marker.is_symlink():
        try:
            value = _read_marker(marker)
            if value['phase'] != 'active' or not database.is_file():
                return True
            with sqlite3.connect(database.as_uri() + '?mode=ro', uri=True) as conn:
                return load(conn)['phase'] != 'active'
        except Exception:
            return True
    if not database.is_file():
        return False
    try:
        with sqlite3.connect(database.as_uri() + '?mode=ro', uri=True) as conn:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='cascade_run'").fetchone():
                return False
            # A missing marker cannot turn an initialized cascade into legacy mode.
            return conn.execute('SELECT 1 FROM cascade_run').fetchone() is not None
    except Exception:
        return True


@contextmanager
def _initializing(data):
    import fcntl
    fd = os.open(data / 'cascade-bootstrap.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BootstrapError('Другая первоначальная установка ещё выполняется') from None
        yield
    finally:
        os.close(fd)


def _verify_material(conn, vault, paths, hostname):
    """Check existing identities without repairing, renewing or deleting secrets."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from datetime import datetime, timezone
    from .node_pki import server_context
    try:
        identity = conn.execute('SELECT hostname,authority_ref FROM controller_identity WHERE singleton=1').fetchone()
        if not identity or identity[0] != hostname:
            raise ValueError()
        authority = vault.get(identity[1], node_id='controller', purpose='tls_authority')
        ca_raw = _read_private(paths['tls'] / 'ca.crt', 65536)
        if ca_raw != authority['certificate'].encode():
            raise ValueError()
        ca = x509.load_pem_x509_certificate(ca_raw)
        ca_key = serialization.load_pem_private_key(authority['private_key'].encode(), password=None)
        encoding = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if ca_key.public_key().public_bytes(*encoding) != ca.public_key().public_bytes(*encoding):
            raise ValueError()
        leaf = x509.load_pem_x509_certificate(_read_private(paths['tls'] / 'server.crt', 65536))
        _read_private(paths['tls'] / 'server.key', 65536)
        leaf.verify_directly_issued_by(ca)
        ca.verify_directly_issued_by(ca)
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        try:
            expected = ipaddress.IPv4Address(hostname)
        except ValueError:
            expected = hostname
            names = names.get_values_for_type(x509.DNSName)
        else:
            names = names.get_values_for_type(x509.IPAddress)
        if expected not in names:
            raise ValueError()
        now = datetime.now(timezone.utc)
        if any(not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc for certificate in (ca, leaf)):
            raise ValueError()
        server_context(paths['tls'], paths['password'])
        for path in vault.directory.glob('*.enc'):
            vault._record(path.stem)
        references = (
            ('node_services', 'credential_ref', 'ssh_service'),
            ('vless_gateways', 'identity_ref', 'vless_links'),
            ('node_agent_deployments', 'identity_ref', 'agent_identity'),
            ('gateway_state', 'identity_ref', 'awg_links'),
        )
        for table, field, purpose in references:
            for node, reference in conn.execute(f'SELECT node_id,{field} FROM {table}'):
                record = vault._record(reference)
                if record['node_id'] != node or record['purpose'] != purpose or record['expires_at'] is not None:
                    raise ValueError()
    except Exception:
        raise BootstrapError('Существующие служебные ключи или TLS не прошли проверку; автоматическая замена запрещена') from None


def initialize_fresh(database, private_root, controller_hostname):
    """Initialize an owned empty install, or resume its interrupted initialization."""
    database, root = Path(database).absolute(), Path(private_root).absolute()
    repository = Path(__file__).resolve().parent.parent
    if (database.resolve() != database or root.resolve() != root
            or root.is_relative_to(database.parent) or root.is_relative_to(repository)
            or database.parent.is_relative_to(root)):
        raise BootstrapError('База и служебные секреты должны храниться раздельно, без symlink')
    if (not isinstance(controller_hostname, str) or not controller_hostname
            or any(c in controller_hostname for c in '/:@\x00\n')):
        raise BootstrapError('Нужен корректный служебный hostname')
    hostname = controller_hostname.encode('idna').decode().lower()
    try:
        ipaddress.IPv4Address(hostname)
    except ValueError:
        if len(hostname) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in hostname.split('.')):
            raise BootstrapError('Нужен корректный служебный hostname') from None
    paths = {
        'vault': Path(os.getenv('SERVER_VAULT_DIR', str(root / 'credentials'))).absolute(),
        'key': Path(os.getenv('SERVER_VAULT_KEY_FILE', str(root / 'key/master.key'))).absolute(),
        'tls': Path(os.getenv('SERVER_TLS_DIR', str(root / 'tls'))).absolute(),
        'password': Path(os.getenv('SERVER_TLS_PASSWORD_FILE', str(root / 'tls-password/key-password'))).absolute(),
    }
    if any(path.resolve() != path or not path.is_relative_to(root) for path in paths.values()):
        raise BootstrapError('Служебные пути должны принадлежать закрытому каталогу установки')
    configuration = hashlib.sha256(canonical({'version': VERSION, 'hostname': hostname,
        'private_root': str(root), 'paths': {key: str(path) for key, path in paths.items()}})).hexdigest()
    _private_directory(database.parent)
    marker = database.parent / 'cascade-bootstrap.json'
    migration_marker = database.parent / 'controller-migration.json'
    if migration_marker.exists() or migration_marker.is_symlink():
        raise BootstrapError('Здесь выполняется перенос существующего контроллера')
    with _initializing(database.parent):
        if marker.exists() or marker.is_symlink():
            state = _read_marker(marker)
            if (state['config_digest'] != configuration or state['controller_hostname'] != hostname
                    or state.get('private_root') != str(root)):
                raise BootstrapError('Параметры первоначальной установки изменились')
            if state['phase'] == 'active':
                raise BootstrapError('Рабочую установку нельзя инициализировать заново')
        else:
            if database.exists() or root.exists():
                raise BootstrapError('Найдены существующие данные; установка поверх запрещена')
            now = time.time()
            state = {'purpose': PURPOSE, 'version': VERSION, 'id': str(uuid.uuid4()),
                     'phase': 'initializing', 'foreign_node': None, 'config_digest': configuration,
                     'controller_hostname': hostname, 'private_root': str(root), 'created_at': now, 'updated_at': now}
            write_private(marker, canonical(state))
        owner = root / 'cascade-owner.json'
        if root.exists():
            if not owner.exists() and state['phase'] == 'initializing' and not any(root.iterdir()):
                # mkdir may have completed immediately before a power failure.
                _private_directory(root)
                write_private(owner, canonical(state))
            elif _read_marker(owner)['id'] != state['id']:
                raise BootstrapError('Каталог секретов принадлежит другой установке')
        else:
            if state['phase'] != 'initializing':
                raise BootstrapError('Потерян закрытый каталог установки; автоматическая замена запрещена')
            _private_directory(root)
            write_private(owner, canonical(state))
        from .db import init_db
        from .vless_links import migrate as migrate_vless
        from .node_pki import initialize_controller
        with sqlite3.connect(database) as conn:
            os.chmod(database, 0o600)
            init_db(conn)
            migrate_vless(conn)
            migrate(conn)
            existing = conn.execute('SELECT id FROM cascade_run WHERE singleton=1').fetchone()
            if not existing:
                conn.execute('INSERT INTO cascade_run VALUES (1,?,?,?,?,?,?,?,?,?)',
                             tuple(state[key] for key in ('id', 'version', 'phase', 'foreign_node',
                                   'config_digest', 'controller_hostname', 'private_root', 'created_at', 'updated_at')))
                conn.commit()
            current = load(conn)
            initializing = current['phase'] == 'initializing'
            if not paths['key'].exists():
                if (not initializing or conn.execute('SELECT 1 FROM controller_identity').fetchone()
                        or paths['vault'].exists() and any(paths['vault'].iterdir())):
                    raise BootstrapError('Хранилище существует без ключа; автоматическая замена запрещена')
                create_key(paths['key'])
            if not initializing and not paths['vault'].is_dir():
                raise BootstrapError('Потерян каталог хранилища; автоматическая замена запрещена')
            vault = SecretVault(paths['vault'], paths['key'], forbidden_roots=[database.parent])
            bundle_files = [paths['tls'] / name for name in ('ca.crt', 'server.crt', 'server.key')]
            present = [path.exists() for path in bundle_files]
            if not initializing or any(present):
                if not all(present) or not paths['password'].is_file():
                    raise BootstrapError('Неполный TLS-набор: сохрани существующие ключи и проверь состояние')
            else:
                initialize_controller(conn, vault, hostname, paths['tls'], paths['password'])
            _verify_material(conn, vault, paths, hostname)
            if not initializing:
                return current
            conn.execute("UPDATE cascade_run SET phase='configuring',updated_at=? WHERE singleton=1", (time.time(),))
            conn.commit()
            return _publish(conn)


def set_foreign_node(conn, node_id):
    node_id = str(uuid.UUID(node_id))
    with _transaction(conn):
        state = load(conn)
        if state['phase'] != 'configuring' or state['foreign_node'] not in (None, node_id):
            raise BootstrapError('Зарубежный узел установки уже выбран')
        row = conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign'", (node_id,)).fetchone()
        if not row:
            raise BootstrapError('Нужен зарегистрированный зарубежный узел')
        conn.execute('UPDATE cascade_run SET foreign_node=?,updated_at=? WHERE singleton=1', (node_id, time.time()))
    return _publish(conn)


def _job_digest(job):
    return hashlib.sha256(canonical({key: job[key] for key in ('id', 'request_id', 'node_id', 'operation', 'parameters')})).hexdigest()


def _validate_job(state, stage, job):
    side, operations = STAGES[stage]
    node = 'local' if side == 'local' else state['foreign_node']
    if not node or not job or job['node_id'] != node or job['operation'] not in operations:
        raise BootstrapError('Задача не относится к выбранному этапу и узлу')


def enqueue_stage(store, stage, producer, *, refresh=False):
    """Create and authorize one trusted job atomically; reuse durable successes."""
    if stage not in STAGES or not callable(producer):
        raise BootstrapError('Неизвестный этап установки')
    if refresh and stage != 'inventory_foreign':
        raise BootstrapError('Обновлять можно только предварительную инвентаризацию')
    with store._write():
        state = load(store.conn)
        if state['phase'] != 'configuring':
            raise BootstrapError('Подготовка уже завершена или ещё не инициализирована')
        old = store.conn.execute('SELECT job_id,attempt,job_digest FROM cascade_jobs WHERE run_id=? AND stage=? ORDER BY attempt DESC LIMIT 1',
                                 (state['id'], stage)).fetchone()
        if old:
            job = store.get(old[0])
            _validate_job(state, stage, job)
            if _job_digest(job) != old[2]:
                raise BootstrapError('Сохранённая задача изменилась')
            replace_inventory = bool(refresh and job['state'] == 'succeeded')
            if replace_inventory and store.conn.execute('SELECT 1 FROM node_endpoints WHERE node_id=?', (state['foreign_node'],)).fetchone():
                raise BootstrapError('Роли адресов уже назначены; повторная инвентаризация требует отдельного плана')
            if not replace_inventory and job['state'] not in ('failed', 'cancelled'):
                return job['id']
        identifier = producer()
        job = store.get(str(uuid.UUID(identifier)))
        _validate_job(state, stage, job)
        if job['state'] != 'queued':
            raise BootstrapError('Нужна новая задача в очереди')
        store.conn.execute('INSERT INTO cascade_jobs VALUES (?,?,?,?,?)',
                           (state['id'], stage, identifier, old[1] + 1 if old else 1, _job_digest(job)))
        return identifier


def worker_job_ids(conn):
    try:
        path = marker_path(conn)
        if not path.exists() and not path.is_symlink():
            present = conn.execute("SELECT 1 FROM sqlite_master WHERE name='cascade_run'").fetchone()
            return () if present and conn.execute('SELECT 1 FROM cascade_run').fetchone() else None
        state = load(conn)
        if state['phase'] == 'active':
            return None
        if state['phase'] != 'configuring':
            return ()
        cursor = conn.execute('''SELECT j.*, c.stage AS bootstrap_stage, c.job_digest AS bootstrap_digest
            FROM cascade_jobs c JOIN server_jobs j ON j.id=c.job_id WHERE c.run_id=?
            AND j.state IN ('queued','running','waiting') ORDER BY j.created_at,j.rowid''', (state['id'],))
        jobs = [dict(zip((entry[0] for entry in cursor.description), row)) for row in cursor.fetchall()]
        for job in jobs:
            _validate_job(state, job['bootstrap_stage'], job)
            if _job_digest(job) != job['bootstrap_digest']:
                raise BootstrapError('Сохранённая задача изменилась')
        return tuple(job['id'] for job in jobs)
    except Exception:
        return ()


def status(conn):
    state = load(conn)
    cursor = conn.execute('''SELECT c.stage,c.attempt,j.id,j.state,j.step,j.progress,j.error_code
        FROM cascade_jobs c JOIN server_jobs j ON j.id=c.job_id WHERE c.run_id=?
        ORDER BY j.created_at,j.rowid''', (state['id'],))
    state['jobs'] = [dict(zip((entry[0] for entry in cursor.description), row)) for row in cursor.fetchall()]
    return state


def mark_ready(conn, proof):
    """Require durable successful work; a supplied proof alone grants nothing."""
    if not isinstance(proof, dict) or proof:
        raise BootstrapError('Готовность определяется сохранёнными заданиями, а не внешним подтверждением')
    with _transaction(conn):
        state = load(conn)
        if state['phase'] not in ('configuring', 'ready'):
            raise BootstrapError('Установка ещё не подготовлена')
        jobs = {}
        for job in status(conn)['jobs']:
            jobs[job['stage']] = job
        if not REQUIRED <= jobs.keys() or any(job['state'] != 'succeeded' for job in jobs.values()):
            raise BootstrapError('Не все этапы установки успешно завершены')
        for stage, summary in jobs.items():
            cursor = conn.execute('SELECT * FROM server_jobs WHERE id=?', (summary['id'],))
            job = dict(zip((entry[0] for entry in cursor.description), cursor.fetchone()))
            _validate_job(state, stage, job)
            expected = conn.execute('SELECT job_digest FROM cascade_jobs WHERE job_id=?', (summary['id'],)).fetchone()[0]
            if _job_digest(job) != expected:
                raise BootstrapError('Завершённая задача изменилась')
        if not conn.execute("SELECT 1 FROM vless_gateways WHERE node_id=? AND state='active'", (state['foreign_node'],)).fetchone():
            raise BootstrapError('VLESS-каналы ещё не подключены')
        if not conn.execute("""SELECT 1 FROM server_route_settings s JOIN server_route_versions v
            ON v.id=s.current_version WHERE s.singleton=1 AND v.state='applied'""").fetchone():
            raise BootstrapError('Серверная политика ещё не применена')
        if not conn.execute('SELECT 1 FROM node_agent_deployments WHERE node_id=? AND verified_at IS NOT NULL', (state['foreign_node'],)).fetchone():
            raise BootstrapError('Германский агент ещё не подтверждён')
        conn.execute("UPDATE cascade_run SET phase='ready',updated_at=? WHERE singleton=1", (time.time(),))
    return _publish(conn)

"""Encrypted controller transfer packages, separate from ordinary full backups.

Inspection and standby staging never install protocols, change DNS or contact a
foreign node. Archived SQL, hooks, host paths and service commands are not run.
"""
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .remote_node import canonical, write_private
from .vault import _read_private, SecretVault

MAGIC = b'AMNEZIA-CONTROLLER-1\n'
MAX_BYTES = 64 * 1024 * 1024
MAX_ENCRYPTED = 120 * 1024 * 1024
FIXED_FILES = {'full.tar.gz', 'secrets/master.key', 'secrets/tls-password',
               'tls/ca.crt', 'tls/server.crt', 'tls/server.key', 'controller.env'}
OPTIONAL_FILES = {'subscription/cert.pem', 'subscription/key.pem'}
EXTRA_FILES = {'handoff.json'}


class MigrationError(ValueError):
    pass


def _cipher(password, salt):
    if not isinstance(password, str) or not 16 <= len(password) <= 1024:
        raise MigrationError('Пароль пакета должен содержать от 16 до 1024 символов')
    key = Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(password.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def _allowed(name):
    return name in FIXED_FILES | OPTIONAL_FILES | EXTRA_FILES or bool(re.fullmatch(r'vault/[a-f0-9-]{36}\.enc', name))


def seal(path, files, password, *, final=False):
    if (not FIXED_FILES <= set(files) or len(files) > 1024
            or any(not _allowed(name) or not isinstance(value, bytes) for name, value in files.items())
            or sum(map(len, files.values())) > MAX_BYTES):
        raise MigrationError('Неподдерживаемый состав или размер пакета')
    manifest = {'version': 1, 'id': str(uuid.uuid4()), 'created_at': time.time(),
                'phase': 'final' if final else 'draft',
                'files': {name: hashlib.sha256(value).hexdigest() for name, value in files.items()}}
    payload = {'manifest': manifest, 'files': {name: base64.b64encode(value).decode() for name, value in files.items()}}
    salt = os.urandom(16)
    encrypted = MAGIC + salt + _cipher(password, salt).encrypt(canonical(payload))
    target = Path(path).absolute()
    if target.exists() or target.is_symlink():
        raise MigrationError('Пакет уже существует; выбери новое имя')
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(encrypted)
        stream.flush()
        os.fsync(stream.fileno())
    return manifest


def unseal(path, password):
    try:
        raw = _read_private(path, MAX_ENCRYPTED)
        if not raw.startswith(MAGIC) or len(raw) <= len(MAGIC) + 16:
            raise ValueError()
        offset = len(MAGIC)
        decrypted = _cipher(password, raw[offset:offset+16]).decrypt(raw[offset+16:])
        payload = json.loads(decrypted)
        if set(payload) != {'manifest', 'files'}:
            raise ValueError()
        manifest, encoded = payload['manifest'], payload['files']
        if (set(manifest) != {'version', 'id', 'created_at', 'phase', 'files'}
                or type(manifest['version']) is not int or manifest['version'] != 1
                or manifest['phase'] not in ('draft', 'final') or len(encoded) > 1024
                or not FIXED_FILES <= encoded.keys() or encoded.keys() != manifest['files'].keys()):
            raise ValueError()
        uuid.UUID(manifest['id'])
        files = {}
        size = 0
        for name, value in encoded.items():
            if not _allowed(name):
                raise ValueError()
            content = base64.b64decode(value, validate=True)
            size += len(content)
            if size > MAX_BYTES or hashlib.sha256(content).hexdigest() != manifest['files'][name]:
                raise ValueError()
            files[name] = content
        return dict(manifest, _encrypted_sha256=hashlib.sha256(raw).hexdigest()), files
    except Exception:
        raise MigrationError('Пакет повреждён, несовместим или пароль неверен; данные не изменены') from None


def _schema():
    from .db import init_db
    from .vless_links import migrate as migrate_vless
    from .node_resources import migrate as migrate_resources
    template = sqlite3.connect(':memory:')
    init_db(template)
    migrate_vless(template)
    migrate_resources(template)
    return template


def copy_managed_database(source_path, destination_path):
    """Copy values into code-owned tables and triggers, never archived SQL."""
    template = _schema()
    source = sqlite3.connect(Path(source_path).absolute().as_uri() + '?mode=ro&immutable=1', uri=True)
    destination = sqlite3.connect(destination_path)
    try:
        source.execute('PRAGMA trusted_schema=OFF')
        source.execute('PRAGMA query_only=ON')
        steps = [0]
        def budget():
            steps[0] += 1
            return int(steps[0] > 10000)
        source.set_progress_handler(budget, 1000)
        if source.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise MigrationError('Нарушена целостность базы')
        schema = template.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        known = {(row[0], row[1]) for row in schema}
        archived = source.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        if any((row[0], row[1]) not in known for row in archived):
            raise MigrationError('База содержит неизвестную схему; требуется отдельный план')
        if any(row[0] == 'table' and not row[2].lstrip().upper().startswith('CREATE TABLE') for row in archived):
            raise MigrationError('Виртуальные таблицы в копии не поддерживаются')
        tables = {row[1] for row in archived if row[0] == 'table'}
        if not {'users', 'devices', 'nodes', 'node_endpoints', 'controller_identity'} <= tables:
            raise MigrationError('Это не копия управляемого контроллера')
        # All SQL below comes from this installed application, not the package.
        for kind, name, sql in schema:
            if kind == 'table':
                destination.execute(sql)
        for name in sorted(tables):
            target_columns = {row[1] for row in template.execute(f'PRAGMA table_info("{name}")')}
            columns = [row[1] for row in source.execute(f'PRAGMA table_info("{name}")')]
            if not set(columns) <= target_columns:
                raise MigrationError('База новее приложения или содержит неизвестные поля')
            if name.endswith('_migrations'):
                current = template.execute(f'SELECT MAX(version) FROM "{name}"').fetchone()[0]
                archived_version = source.execute(f'SELECT MAX(version) FROM "{name}"').fetchone()[0]
                if archived_version is not None and (current is None or archived_version > current):
                    raise MigrationError('Обнови приложение до версии источника')
                rows = template.execute(f'SELECT * FROM "{name}"')
                names = [row[1] for row in template.execute(f'PRAGMA table_info("{name}")')]
            else:
                names = columns
                rows = source.execute('SELECT ' + ','.join('"' + value + '"' for value in names) + f' FROM "{name}"')
            identifiers = ','.join('"' + value + '"' for value in names)
            destination.executemany(f'INSERT INTO "{name}" ({identifiers}) VALUES (' + ','.join('?' for _ in names) + ')', rows)
        for kind, name, sql in schema:
            if kind != 'table':
                destination.execute(sql)
        # Preserve high-water marks even when the last devices were deleted.
        if source.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone():
            for name, sequence in source.execute('SELECT name,seq FROM sqlite_sequence'):
                if name in tables:
                    destination.execute('INSERT INTO sqlite_sequence(name,seq) SELECT ?,? '
                                        'WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name=?)',
                                        (name, sequence, name))
                    destination.execute('UPDATE sqlite_sequence SET seq=MAX(seq,?) WHERE name=?', (sequence, name))
        if destination.execute('PRAGMA foreign_key_check').fetchone():
            raise MigrationError('Связи записей базы повреждены')
        destination.commit()
    except sqlite3.Error:
        raise MigrationError('Схема или содержимое базы несовместимы') from None
    finally:
        source.close()
        template.close()
        destination.close()


@contextmanager
def prepared_package(path, password):
    from . import backup
    manifest, files = unseal(path, password)
    with tempfile.TemporaryDirectory(prefix='amnezia-migration-') as temporary:
        root = Path(temporary)
        for name, content in files.items():
            write_private(root / name, content)
        full = root / 'full'
        full_manifest = backup.safe_extract(str(root / 'full.tar.gz'), str(full))
        if full_manifest['type'] != 'full':
            raise MigrationError('Нужна полная копия протоколов')
        copy_managed_database(full / 'bot.db', root / 'managed.db')
        vault = SecretVault(root / 'vault', root / 'secrets/master.key')
        with sqlite3.connect(root / 'managed.db') as conn:
            required = [('controller', 'tls_authority', row[0]) for row in conn.execute('SELECT authority_ref FROM controller_identity')]
            required += [(row[0], 'ssh_service', row[1]) for row in conn.execute('SELECT node_id,credential_ref FROM node_services')]
            required += [(row[0], 'awg_links', row[1]) for row in conn.execute('SELECT node_id,identity_ref FROM gateway_state')]
            required += [(row[0], 'vless_links', row[1]) for row in conn.execute('SELECT node_id,identity_ref FROM vless_gateways')]
            for node, purpose, reference in required:
                credentials = vault.get(reference, node_id=node, purpose=purpose)
                if purpose == 'tls_authority' and credentials['certificate'].encode() != files['tls/ca.crt']:
                    raise MigrationError('Служебный CA не соответствует базе и vault')
        from .node_pki import server_context
        server_context(root / 'tls', root / 'secrets/tls-password')
        present = OPTIONAL_FILES & files.keys()
        if present:
            if present != OPTIONAL_FILES:
                raise MigrationError('Неполная сертификатная пара подписок')
            import ssl
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / 'subscription/cert.pem', root / 'subscription/key.pem')
        # Validate each protocol independently: managed DB is handled above.
        from .restore_validation import inspect_restore
        for protocol in backup.protocols_in(full_manifest):
            selected = {name[len(protocol)+1:]: (full / name).read_bytes() for name in full_manifest['files'] if name.startswith(protocol + '/')}
            links = {name[len(protocol)+1:]: value for name, value in full_manifest.get('links', {}).items() if name.startswith(protocol + '/')}
            archive = root / (protocol + '.tar.gz')
            backup.build_archive(str(archive), protocol, selected, {'links': links})
            extracted = root / (protocol + '-checked')
            backup.safe_extract(str(archive), str(extracted))
            inspect_restore(extracted, kind=protocol)
        if 'awg' in backup.protocols_in(full_manifest):
            from .restore_validation import validated_awg, _public, _key
            selected = {name[4:]: (full / name).read_bytes() for name in full_manifest['files'] if name.startswith('awg/')}
            _, peers, _ = validated_awg(selected)
            with sqlite3.connect(root / 'managed.db') as conn:
                for private, public, psk, address in conn.execute('SELECT priv,pub,psk,ip FROM devices'):
                    import ipaddress
                    peer = peers.get(public)
                    if (not peer or _public(_key(private)) != _key(public) or peer.get('PresharedKey') != psk
                            or not any(ipaddress.ip_address(address) in ipaddress.ip_network(net.strip()) for net in peer['AllowedIPs'].split(','))):
                        raise MigrationError('AWG-устройства не совпадают со снимком протокола')
        yield manifest, root, full_manifest


def inspect_package(path, password):
    from . import backup
    with prepared_package(path, password) as (manifest, root, full):
        with sqlite3.connect(root / 'managed.db') as conn:
            counts = {name: conn.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0] for name in ('users', 'devices', 'sub_devices')}
            nodes = conn.execute("SELECT count(*) FROM nodes WHERE kind='foreign'").fetchone()[0]
        return {'id': manifest['id'], 'phase': manifest['phase'], 'created_at': manifest['created_at'],
                'confirmation': manifest['_encrypted_sha256'][:16], 'counts': counts,
                'foreign_nodes': nodes, 'protocols': backup.protocols_in(full), 'token_included': full.get('token_included', False),
                'subscription_certificate': (root / 'subscription/cert.pem').exists(),
                'next': ['stage_standby', 'verify_new_host_key', 'prepare_local_links', 'test_existing_clients',
                         'final_stopped_source_snapshot', 'dns_cutover', 'single_polling_activation'],
                'warning': 'Проверка пакета не подтверждает восстановление протоколов или готовность DNS-перехода'}


def export_package(path, password, vault, *, include_token=False, final=False):
    """Prepare a draft without stopping or changing the running installation."""
    from . import backup
    from . import detect
    detect.refresh()
    if not detect.STATE.get('docker'):
        raise MigrationError('Для полного переноса нужен доступ к Docker исходного сервера')
    receipt = None
    if final:
        from .controller_handoff import stopped_source_receipt
        receipt = stopped_source_receipt()
    archive = backup.create_backup('full', include_token=include_token)
    files = {'full.tar.gz': Path(archive).read_bytes(),
             'secrets/master.key': _read_private(vault.key_file, 1024),
             'secrets/tls-password': _read_private(os.environ['SERVER_TLS_PASSWORD_FILE'], 512)}
    for name in ('ca.crt', 'server.crt', 'server.key'):
        files['tls/' + name] = _read_private(Path(os.environ['SERVER_TLS_DIR']) / name, 65536)
    for record_path in vault.directory.glob('*.enc'):
        record = vault._record(record_path.stem)
        if record['expires_at'] is None and record['purpose'] != 'ssh_bootstrap':
            files['vault/' + record_path.name] = _read_private(record_path, 256 * 1024)
    from .sub_server import tls_paths
    subscription = tls_paths()
    if subscription:
        # Source certbot live paths are legitimate local symlinks. The transfer
        # contains their values, never host symlinks or renewal shell hooks.
        for name, source in zip(('cert.pem', 'key.pem'), subscription):
            content = Path(source).read_bytes()
            if len(content) > 65536:
                raise MigrationError('Слишком большой сертификат подписок')
            files['subscription/' + name] = content
    env = backup.env_text(include_token)
    env += '\nNODE_CONTROL_URL=' + json.dumps(os.getenv('NODE_CONTROL_URL', '')) + '\n'
    files['controller.env'] = env.encode()
    if receipt is not None:
        files['handoff.json'] = canonical(receipt)
        # Freeze must still hold after collecting protocols and SQLite.
        from .controller_handoff import stopped_source_receipt
        if stopped_source_receipt() != receipt:
            raise MigrationError('Состояние источника изменилось во время копирования')
    seal(path, files, password, final=final)
    return inspect_package(path, password)


def stage_package(path, password, destination, confirmation):
    """Materialize an offline standby, never overwrite a configured installation."""
    from . import backup
    target = Path(destination).absolute()
    if target.exists() or target.resolve() != target:
        raise MigrationError('Нужен новый отдельный каталог без symlink')
    plan = inspect_package(path, password)
    if plan['confirmation'] != confirmation:
        raise MigrationError('Пакет изменился после предпросмотра')
    with prepared_package(path, password) as (manifest, root, full):
        # Recheck the exact encrypted input after all validation.
        if manifest['_encrypted_sha256'][:16] != confirmation:
            raise MigrationError('Пакет изменился после проверки')
        target.mkdir(mode=0o700, parents=True)
        try:
            write_private(target / 'data/controller-migration.json', canonical({'version': 1, 'phase': 'standby', 'incomplete': True}))
            write_private(target / 'data/bot.db', (root / 'managed.db').read_bytes())
            with sqlite3.connect(target / 'data/bot.db') as conn:
                # Bootstrap run ownership is machine-local. The replacement is
                # governed by its migration marker and fresh local setup jobs.
                conn.execute('DELETE FROM cascade_jobs')
                conn.execute('DELETE FROM cascade_run')
                conn.execute("UPDATE server_jobs SET state='cancelled',lease_token=NULL,lease_until=NULL WHERE state IN ('queued','running','waiting')")
                conn.execute("UPDATE node_services SET state='pending',helper_hash=NULL WHERE node_id='local'")
                conn.execute("UPDATE ssh_hosts SET trusted_key=NULL,candidate_key=NULL,candidate_until=NULL,revision=revision+1 WHERE node_id='local'")
                conn.execute("UPDATE node_resources SET error='standby'")
                conn.execute("UPDATE broadcasts SET status='draft',scheduled_at=NULL,progress_chat=NULL,progress_msg=NULL WHERE status IN ('sending','scheduled')")
            for name in manifest['files']:
                if name.startswith('vault/'):
                    write_private(target / 'private/credentials' / name[6:], (root / name).read_bytes())
                elif name.startswith('tls/'):
                    write_private(target / 'private' / name, (root / name).read_bytes())
            write_private(target / 'private/key/master.key', (root / 'secrets/master.key').read_bytes())
            write_private(target / 'private/tls-password/key-password', (root / 'secrets/tls-password').read_bytes())
            write_private(target / 'import/full.tar.gz', (root / 'full.tar.gz').read_bytes())
            write_private(target / 'data/controller-transfer/full.tar.gz', (root / 'full.tar.gz').read_bytes())
            for name in OPTIONAL_FILES:
                if (root / name).exists():
                    write_private(target / 'import' / name, (root / name).read_bytes())
                    write_private(target / 'data/controller-transfer' / name, (root / name).read_bytes())
            from dotenv import dotenv_values
            import io
            values = dotenv_values(stream=io.StringIO((root / 'controller.env').read_text()), interpolate=False)
            allowed = set(backup.ENV_KEYS) | {'NODE_CONTROL_URL'}
            values = {key: value for key, value in values.items() if key in allowed and key != 'HOST_DATA_DIR' and value is not None}
            values.update(CONTROLLER_STANDBY='1', DB_PATH='/data/bot.db', SUB_LISTEN='127.0.0.1')
            values['COMPOSE_FILE'] = ':'.join(('docker-compose.yml', 'docker-compose.management.yml',
                'docker-compose.node-control.yml', 'docker-compose.server-routes.yml', 'docker-compose.transfer.yml'))
            values.update(MIGRATION_DATA_DIR=str(target / 'data'),
                          SERVER_VAULT_HOST_DIR=str(target / 'private/credentials'),
                          SERVER_VAULT_HOST_KEY_DIR=str(target / 'private/key'),
                          NODE_TLS_BUNDLE_DIR=str(target / 'private/tls'),
                          NODE_TLS_PASSWORD_DIR=str(target / 'private/tls-password'))
            if not values.get('BOT_TOKEN'):
                values['BOT_TOKEN'] = '1:standby'
            write_private(target / 'controller.env.standby', ''.join(key + '=' + json.dumps(value, ensure_ascii=False) + '\n' for key, value in values.items()).encode())
            state = {'version': 1, 'id': str(uuid.uuid4()), 'phase': 'standby', 'package_phase': manifest['phase'],
                     'confirmation': confirmation, 'completed': ['package_validated', 'data_staged'],
                     'required': plan['next'][1:]}
            state['subscription_certificate'] = plan['subscription_certificate']
            state['origin'] = 'staged'
            state['source_created_at'] = manifest['created_at']
            write_private(target / 'data/controller-migration.json', canonical(state))
            write_private(target / 'migration-plan.json', canonical(plan))
        except Exception:
            # An incomplete directory stays explicitly in standby for diagnosis.
            write_private(target / 'data/controller-migration.json', canonical({'version': 1, 'phase': 'standby', 'incomplete': True}))
            raise
    return dict(plan, staged=True, polling_enabled=False, protocols_installed=False)


def standby(path=None):
    data = Path(os.getenv('DB_PATH', 'bot.db')).absolute().parent
    from .cascade_bootstrap import blocked
    if path is None and blocked():
        return True
    marker = Path(path) if path is not None else data / 'controller-migration.json'
    if os.getenv('CONTROLLER_STANDBY', '0') == '1':
        return True
    if not marker.exists():
        return False
    try:
        value = json.loads(marker.read_text())
        return value.get('version') != 1 or bool(value.get('incomplete')) or value.get('phase') != 'active'
    except Exception:
        return True  # A broken handoff marker must never enable a second poller.


def local_setup_allowed(path=None):
    marker = Path(path) if path is not None else Path(os.getenv('DB_PATH', 'bot.db')).absolute().parent / 'controller-migration.json'
    try:
        value = json.loads(marker.read_text())
        return value.get('version') == 1 and value.get('phase') == 'standby' and not value.get('incomplete') and not value.get('final_data') and not value.get('finalizing')
    except Exception:
        return False

import json
from pathlib import Path
import sqlite3
import uuid

import pytest

from app import backup, controller_migration as migration
from app.db import init_db
from app.inventory import Inventory
from app.node_pki import initialize_controller
from app.vault import SecretVault, create_key
from app.vless_links import create_identity, migrate as migrate_vless

PASSWORD = 'a private transfer passphrase for tests'


def test_export_rejects_unavailable_source_docker(monkeypatch, tmp_path):
    from app import detect
    monkeypatch.setattr(detect, 'refresh', lambda: None)
    monkeypatch.setitem(detect.STATE, 'docker', False)
    monkeypatch.setattr(backup, 'create_backup', lambda *args, **kwargs: pytest.fail('must not export an incomplete snapshot'))
    with pytest.raises(migration.MigrationError, match='Docker'):
        migration.export_package(tmp_path / 'incomplete.acm', PASSWORD, None)
    assert not (tmp_path / 'incomplete.acm').exists()


@pytest.fixture
def package(tmp_path):
    state = tmp_path / 'state'
    state.mkdir()
    source = state / 'source.db'
    conn = sqlite3.connect(source)
    init_db(conn)
    migrate_vless(conn)
    from app.node_resources import migrate as migrate_resources
    migrate_resources(conn)
    node = Inventory(conn).add_foreign_node('Foreign')
    for role, address in (('exit', '8.8.8.8'), ('link_a', '8.8.4.4'), ('link_b', '1.1.1.1')):
        Inventory(conn).assign_endpoint(node, role, address, reason='test')
    conn.execute("INSERT INTO users (chat_id,status,uuid,hy2_pass,sub_token) VALUES (123,'approved',?,?,?)",
                 (str(uuid.uuid4()), 'secret-hy2-password', 'secret-subscription-token'))
    conn.commit()
    private = tmp_path / 'private'
    key = private / 'key/master.key'
    create_key(key)
    vault = SecretVault(private / 'credentials', key)
    initialize_controller(conn, vault, 'controller.example.com', private / 'tls', private / 'tls-password/key-password')
    identity = vault.put(node, 'vless_links', create_identity(node), ttl=None)
    conn.execute("INSERT INTO vless_gateways VALUES (?,?,?,'active',0,0)", (node, identity, '{}'))
    conn.commit()
    conn.close()
    full = state / 'full.tar.gz'
    backup.build_archive(str(full), 'full', {'bot.db': source.read_bytes(), '.env': b'BOT_TOKEN=123:secret\n'},
                         {'protocols': {}, 'token_included': True})
    files = {'full.tar.gz': full.read_bytes(), 'secrets/master.key': key.read_bytes(),
             'secrets/tls-password': (private / 'tls-password/key-password').read_bytes(),
             'controller.env': b'BOT_TOKEN=123:secret\nADMIN_IDS=123\nVPN_HOST=vpn.example.com\nHOST_DATA_DIR=/old/host/path\n'}
    for name in ('ca.crt', 'server.key', 'server.crt'):
        files['tls/' + name] = (private / 'tls' / name).read_bytes()
    for entry in vault.directory.glob('*.enc'):
        files['vault/' + entry.name] = entry.read_bytes()
    path = state / 'transfer.acm'
    migration.seal(path, files, PASSWORD)
    return path, files, node, source


def test_encrypted_package_round_trip_and_offline_standby(package, tmp_path):
    path, files, node, source = package
    raw = path.read_bytes()
    assert b'secret-hy2-password' not in raw and b'123:secret' not in raw
    assert path.stat().st_mode & 0o777 == 0o600
    plan = migration.inspect_package(path, PASSWORD)
    assert plan['counts'] == {'users': 1, 'devices': 0, 'sub_devices': 0}
    assert plan['foreign_nodes'] == 1 and plan['phase'] == 'draft'
    assert 'password' not in json.dumps(plan).lower()
    destination = tmp_path / 'standby'
    result = migration.stage_package(path, PASSWORD, destination, plan['confirmation'])
    assert result['polling_enabled'] is False and result['protocols_installed'] is False
    with sqlite3.connect(destination / 'data/bot.db') as conn, sqlite3.connect(source) as old:
        for table in ('users', 'devices', 'node_endpoints', 'endpoint_events', 'vless_gateways', 'controller_identity'):
            assert conn.execute(f'SELECT * FROM {table}').fetchall() == old.execute(f'SELECT * FROM {table}').fetchall()
        with pytest.raises(sqlite3.IntegrityError, match='protected'):
            conn.execute("UPDATE node_endpoints SET address='4.4.4.4' WHERE role='exit'")
    assert migration.standby(destination / 'data/controller-migration.json')
    assert (destination / 'private/key/master.key').read_bytes() == files['secrets/master.key']
    env = (destination / 'controller.env.standby').read_text()
    assert 'CONTROLLER_STANDBY="1"' in env and '/old/host/path' not in env
    assert 'SUB_LISTEN="127.0.0.1"' in env
    with pytest.raises(migration.MigrationError):
        migration.stage_package(path, PASSWORD, destination, plan['confirmation'])


def test_wrong_password_tampering_and_changed_preview_never_create_target(package, tmp_path):
    path, files, _, _ = package
    with pytest.raises(migration.MigrationError):
        migration.inspect_package(path, PASSWORD + 'wrong')
    with pytest.raises(migration.MigrationError):
        migration.stage_package(path, PASSWORD, tmp_path / 'wrong', 'stale')
    assert not (tmp_path / 'wrong').exists()
    path.write_bytes(path.read_bytes()[:-2] + b'xx')
    with pytest.raises(migration.MigrationError):
        migration.inspect_package(path, PASSWORD)
    with pytest.raises(migration.MigrationError):
        migration.seal(tmp_path / 'evil.acm', dict(files, **{'../escape': b'bad'}), PASSWORD)


def test_missing_external_record_is_a_blocker(package, tmp_path):
    _, files, node, _ = package
    files = {name: content for name, content in files.items() if not name.startswith('vault/')}
    path = tmp_path / 'incomplete.acm'
    migration.seal(path, files, PASSWORD)
    with pytest.raises(Exception):
        migration.inspect_package(path, PASSWORD)


def test_archived_sql_is_not_executed(package, tmp_path):
    _, _, _, source = package
    with sqlite3.connect(source) as conn:
        conn.execute("DROP TRIGGER legacy_protocol_insert")
        conn.execute("CREATE TRIGGER legacy_protocol_insert AFTER INSERT ON protocols BEGIN DELETE FROM users; END")
    destination = tmp_path / 'trusted.db'
    migration.copy_managed_database(source, destination)
    with sqlite3.connect(destination) as conn:
        conn.execute("INSERT INTO protocols VALUES ('test','bot','test','{}','now')")
        assert conn.execute('SELECT count(*) FROM users').fetchone()[0] == 1
    with sqlite3.connect(source) as conn:
        conn.execute('CREATE TABLE unknown_plugin (value TEXT)')
    with pytest.raises(migration.MigrationError):
        migration.copy_managed_database(source, tmp_path / 'rejected.db')


def test_broken_standby_marker_never_enables_polling(tmp_path):
    marker = tmp_path / 'controller-migration.json'
    marker.write_text('broken')
    assert migration.standby(marker)
    marker.write_text('{"version":1,"phase":"active"}')
    assert not migration.standby(marker)
    for value in ({'phase': 'active'}, {'version': 99, 'phase': 'active'},
                  {'version': 1, 'phase': 'active', 'incomplete': True}):
        marker.write_text(json.dumps(value))
        assert migration.standby(marker)
        assert not migration.local_setup_allowed(marker)


def test_staging_a_cascade_preserves_data_and_resets_host_bootstrap_ownership(package, tmp_path):
    _, files, _, source = package
    with sqlite3.connect(source) as conn:
        conn.execute("INSERT INTO cascade_run VALUES (1,?,1,'active',NULL,?,?,?,0,0)",
                     (str(uuid.uuid4()), 'a'*64, 'controller.example.com', '/private/source'))
    full = tmp_path / 'cascade-full.tar.gz'
    backup.build_archive(str(full), 'full', {'bot.db': source.read_bytes(), '.env': b'BOT_TOKEN=123:secret\n'},
                         {'protocols': {}, 'token_included': True})
    files = dict(files, **{'full.tar.gz': full.read_bytes()})
    path = tmp_path / 'cascade.acm'
    migration.seal(path, files, PASSWORD)
    plan = migration.inspect_package(path, PASSWORD)
    destination = tmp_path / 'replacement'
    migration.stage_package(path, PASSWORD, destination, plan['confirmation'])
    from app.cascade_bootstrap import worker_job_ids
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        assert not conn.execute('SELECT 1 FROM cascade_run').fetchone()
        assert not conn.execute('SELECT 1 FROM cascade_jobs').fetchone()
        assert conn.execute('SELECT count(*) FROM users').fetchone()[0] == 1
        assert worker_job_ids(conn) is None
    assert migration.local_setup_allowed(destination / 'data/controller-migration.json')


def test_standby_main_never_creates_a_telegram_client_or_detects_protocols(monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock
    from app import main
    monkeypatch.setattr(migration, 'standby', lambda: True)
    def forbidden(*args, **kwargs):
        pytest.fail('standby must not contact Telegram or manage protocols')
    monkeypatch.setattr(main, 'Bot', forbidden)
    monkeypatch.setattr(main.detect, 'refresh', forbidden)
    start = AsyncMock()
    monkeypatch.setattr(main.sub_server, 'start', start)
    class Halt:
        async def wait(self):
            raise InterruptedError()
    monkeypatch.setattr(main.asyncio, 'Event', Halt)
    with pytest.raises(InterruptedError):
        asyncio.run(main.main())
    start.assert_awaited_once()

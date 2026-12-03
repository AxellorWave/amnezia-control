import json
from pathlib import Path
import sqlite3
import uuid

import pytest

from app import cascade_bootstrap as cascade
from app.inventory import Inventory
from app.jobs import JobStore


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    database = tmp_path / 'data/bot.db'
    private = tmp_path / 'private'
    for key in ('SERVER_VAULT_DIR', 'SERVER_VAULT_KEY_FILE', 'SERVER_TLS_DIR', 'SERVER_TLS_PASSWORD_FILE'):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('DB_PATH', str(database))
    return database, private


def initialize(fresh):
    database, private = fresh
    return cascade.initialize_fresh(database, private, 'controller.example.com')


def test_fresh_initialization_preserves_keys_on_reentry_and_never_activates(fresh):
    database, private = fresh
    result = initialize(fresh)
    assert result['phase'] == 'configuring'
    assert cascade.blocked()
    assert private.stat().st_mode & 0o777 == 0o700
    keys = {path: path.read_bytes() for path in private.rglob('*') if path.is_file()}
    assert initialize(fresh) == result
    assert all(path.read_bytes() == value for path, value in keys.items())
    with sqlite3.connect(database) as conn:
        assert cascade.worker_job_ids(conn) == ()
        assert cascade.status(conn)['jobs'] == []
        assert conn.execute('SELECT count(*) FROM users').fetchone()[0] == 0
    assert database.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('existing', ['database', 'private', 'migration'])
def test_existing_installations_are_rejected_without_overwriting(fresh, existing):
    database, private = fresh
    database.parent.mkdir(mode=0o700)
    target = {'database': database, 'private': private,
              'migration': database.parent / 'controller-migration.json'}[existing]
    if existing == 'private':
        private.mkdir(mode=0o700)
        target = private / 'keep'
    target.write_bytes(b'preserve existing installation')
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert target.read_bytes() == b'preserve existing installation'
    assert not (database.parent / 'cascade-bootstrap.json').exists()


def test_barrier_precedes_database_and_keys_and_resume_reuses_key(fresh, monkeypatch):
    from app import node_pki
    database, private = fresh
    original = node_pki.initialize_controller
    def interrupt(*args, **kwargs):
        assert cascade.blocked()
        assert (database.parent / 'cascade-bootstrap.json').is_file()
        assert (private / 'key/master.key').is_file()
        raise RuntimeError('interrupted')
    monkeypatch.setattr(node_pki, 'initialize_controller', interrupt)
    with pytest.raises(RuntimeError, match='interrupted'):
        initialize(fresh)
    key = (private / 'key/master.key').read_bytes()
    monkeypatch.setattr(node_pki, 'initialize_controller', original)
    assert initialize(fresh)['phase'] == 'configuring'
    assert (private / 'key/master.key').read_bytes() == key


def test_completed_tls_is_not_rotated_after_interrupted_initialization(fresh, monkeypatch):
    from app import node_pki
    database, private = fresh
    original = node_pki.initialize_controller
    def interrupt_after_tls(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError('power failure')
    monkeypatch.setattr(node_pki, 'initialize_controller', interrupt_after_tls)
    with pytest.raises(RuntimeError):
        initialize(fresh)
    bundle = {path: path.read_bytes() for path in (private / 'tls').iterdir()}
    monkeypatch.setattr(node_pki, 'initialize_controller', lambda *args, **kwargs: pytest.fail('must retain TLS'))
    assert initialize(fresh)['phase'] == 'configuring'
    assert all(path.read_bytes() == value for path, value in bundle.items())


def test_failed_init_does_not_accept_another_private_root_or_hostname(fresh, monkeypatch):
    from app import node_pki
    database, private = fresh
    monkeypatch.setattr(node_pki, 'initialize_controller', lambda *a, **k: (_ for _ in ()).throw(RuntimeError()))
    with pytest.raises(RuntimeError):
        initialize(fresh)
    with pytest.raises(cascade.BootstrapError):
        cascade.initialize_fresh(database, private.parent / 'other-private', 'controller.example.com')
    with pytest.raises(cascade.BootstrapError):
        cascade.initialize_fresh(database, private, 'another.example.com')
    assert not (private.parent / 'other-private').exists()


def test_unsafe_secret_paths_are_rejected_before_marker(fresh, monkeypatch):
    database, _ = fresh
    monkeypatch.setenv('SERVER_VAULT_KEY_FILE', str(database.parent / 'master.key'))
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert not (database.parent / 'cascade-bootstrap.json').exists()


def test_worker_limits_follow_registered_jobs_and_detect_job_tampering(fresh):
    database, _ = fresh
    initialize(fresh)
    store = JobStore(database)
    try:
        node = Inventory(store.conn).add_foreign_node('Germany')
        cascade.set_foreign_node(store.conn, node)
        other = Inventory(store.conn).add_foreign_node('Other')
        unrelated = store.enqueue(other, 'inventory', request_id=str(uuid.uuid4()))
        identifier = cascade.enqueue_stage(store, 'inventory_foreign', lambda: store.enqueue(
            node, 'inventory', request_id=str(uuid.uuid4())))
        assert cascade.worker_job_ids(store.conn) == (identifier,)
        assert unrelated not in cascade.worker_job_ids(store.conn)
        assert cascade.enqueue_stage(store, 'inventory_foreign', lambda: pytest.fail('must reuse')) == identifier
        store.conn.execute('UPDATE server_jobs SET node_id=? WHERE id=?', (other, identifier))
        store.conn.commit()
        assert cascade.worker_job_ids(store.conn) == ()
    finally:
        store.close()


def test_job_authorization_is_atomic_and_refuses_other_nodes_or_operations(fresh):
    database, _ = fresh
    initialize(fresh)
    store = JobStore(database)
    try:
        node = Inventory(store.conn).add_foreign_node('Germany')
        cascade.set_foreign_node(store.conn, node)
        def wrong_node():
            return store.enqueue('local', 'inventory', request_id=str(uuid.uuid4()))
        with pytest.raises(cascade.BootstrapError):
            cascade.enqueue_stage(store, 'inventory_foreign', wrong_node)
        assert store.conn.execute('SELECT count(*) FROM server_jobs').fetchone()[0] == 0
        assert store.conn.execute('SELECT count(*) FROM cascade_jobs').fetchone()[0] == 0
        with pytest.raises(cascade.BootstrapError):
            cascade.enqueue_stage(store, 'setup_foreign', lambda: store.enqueue(
                node, 'apply_routes', request_id=str(uuid.uuid4())))
        assert store.conn.execute('SELECT count(*) FROM server_jobs').fetchone()[0] == 0
        with pytest.raises(cascade.BootstrapError):
            cascade.set_foreign_node(store.conn, Inventory(store.conn).add_foreign_node('Other'))
    finally:
        store.close()


def test_failed_stage_gets_a_new_durable_attempt(fresh):
    database, _ = fresh
    initialize(fresh)
    store = JobStore(database)
    try:
        producer = lambda: store.enqueue('local', 'bootstrap', request_id=str(uuid.uuid4()))
        first = cascade.enqueue_stage(store, 'setup_local', producer)
        owned = store.claim()
        store.finish(first, owned['lease_token'], error_code='operation_failed')
        second = cascade.enqueue_stage(store, 'setup_local', producer)
        assert first != second
        assert cascade.worker_job_ids(store.conn) == (second,)
        assert [job['attempt'] for job in cascade.status(store.conn)['jobs']] == [1, 2]
    finally:
        store.close()


def test_broken_or_removed_marker_cannot_enable_polling(fresh):
    database, _ = fresh
    initialize(fresh)
    marker = database.parent / 'cascade-bootstrap.json'
    marker.write_text('{broken')
    assert cascade.blocked()
    with sqlite3.connect(database) as conn:
        assert cascade.worker_job_ids(conn) == ()
    marker.unlink()
    assert cascade.blocked()
    with sqlite3.connect(database) as conn:
        assert cascade.worker_job_ids(conn) == ()


def test_legacy_empty_database_retains_normal_worker_mode(fresh):
    database, _ = fresh
    database.parent.mkdir(mode=0o700)
    with sqlite3.connect(database) as conn:
        assert cascade.worker_job_ids(conn) is None
        cascade.migrate(conn)
        assert cascade.worker_job_ids(conn) is None
    assert not cascade.blocked()


def test_readiness_does_not_accept_assertions_instead_of_successful_jobs(fresh):
    database, _ = fresh
    initialize(fresh)
    with sqlite3.connect(database) as conn:
        with pytest.raises(cascade.BootstrapError):
            cascade.mark_ready(conn, {'network': 'working'})
        with pytest.raises(cascade.BootstrapError):
            cascade.mark_ready(conn, {})
        assert cascade.load(conn)['phase'] == 'configuring'


def test_stale_inventory_can_refresh_only_before_roles_are_assigned(fresh):
    database, _ = fresh
    initialize(fresh)
    store = JobStore(database)
    try:
        node = Inventory(store.conn).add_foreign_node('Germany')
        cascade.set_foreign_node(store.conn, node)
        producer = lambda: store.enqueue(node, 'inventory', request_id=str(uuid.uuid4()))
        first = cascade.enqueue_stage(store, 'inventory_foreign', producer)
        owned = store.claim()
        store.finish(first, owned['lease_token'])
        second = cascade.enqueue_stage(store, 'inventory_foreign', producer, refresh=True)
        assert second != first
        owned = store.claim()
        store.finish(second, owned['lease_token'])
        Inventory(store.conn).assign_endpoint(node, 'exit', '8.8.8.8', reason='test')
        with pytest.raises(cascade.BootstrapError):
            cascade.enqueue_stage(store, 'inventory_foreign', producer, refresh=True)
    finally:
        store.close()


def test_ready_requires_all_successful_stages_and_runtime_records_and_keeps_barrier(fresh):
    from app import server_routes
    database, _ = fresh
    initialize(fresh)
    store = JobStore(database)
    try:
        node = Inventory(store.conn).add_foreign_node('Germany')
        cascade.set_foreign_node(store.conn, node)
        for stage in sorted(cascade.REQUIRED):
            side, operations = cascade.STAGES[stage]
            identifier = cascade.enqueue_stage(store, stage, lambda side=side, operations=operations: store.enqueue(
                'local' if side == 'local' else node, sorted(operations)[0], request_id=str(uuid.uuid4())))
            owned = store.claim()
            assert owned['id'] == identifier
            store.finish(identifier, owned['lease_token'])
        with pytest.raises(cascade.BootstrapError, match='VLESS'):
            cascade.mark_ready(store.conn, {})
        store.conn.execute("INSERT INTO vless_gateways VALUES (?,?,?,'active',0,0)", (node, str(uuid.uuid4()), '{}'))
        store.conn.commit()
        with pytest.raises(cascade.BootstrapError, match='политика'):
            cascade.mark_ready(store.conn, {})
        preview = server_routes.build_preview(store.conn, {}, [])
        identifier, _ = server_routes.save_draft(store.conn, preview)
        store.conn.execute("UPDATE server_route_versions SET state='applied' WHERE id=?", (identifier,))
        store.conn.execute('UPDATE server_route_settings SET current_version=?', (identifier,))
        store.conn.commit()
        with pytest.raises(cascade.BootstrapError, match='агент'):
            cascade.mark_ready(store.conn, {})
        store.conn.execute('INSERT INTO node_agent_deployments VALUES (?,?,?,1)',
                           (node, 'https://controller.example.com:18443', str(uuid.uuid4())))
        store.conn.commit()
        assert cascade.mark_ready(store.conn, {})['phase'] == 'ready'
        assert cascade.blocked()
        assert cascade.worker_job_ids(store.conn) == ()
        store.conn.execute("UPDATE cascade_run SET phase='active' WHERE singleton=1")
        store.conn.commit()
        cascade._publish(store.conn)
        assert not cascade.blocked()
        assert cascade.worker_job_ids(store.conn) is None
    finally:
        store.close()


def test_resume_rejects_different_secret_paths_without_creating_new_material(fresh, monkeypatch):
    _, private = fresh
    initialize(fresh)
    changed = private / 'different-key/master.key'
    monkeypatch.setenv('SERVER_VAULT_KEY_FILE', str(changed))
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert not changed.exists()


@pytest.mark.parametrize('phase', ['configuring', 'ready'])
@pytest.mark.parametrize('missing', ['tls/server.crt', 'tls/server.key', 'tls/ca.crt',
                                   'tls-password/key-password', 'key/master.key'])
def test_reentry_validates_complete_material_after_initialization(fresh, monkeypatch, phase, missing):
    database, private = fresh
    initialize(fresh)
    if phase == 'ready':
        with sqlite3.connect(database) as conn:
            conn.execute("UPDATE cascade_run SET phase='ready' WHERE singleton=1")
            conn.commit()
            cascade._publish(conn)
    (private / missing).unlink()
    before = {path: path.read_bytes() for path in private.rglob('*') if path.is_file()}
    monkeypatch.setattr(cascade, 'create_key', lambda *args: pytest.fail('must not replace keys'))
    monkeypatch.setattr('app.node_pki.initialize_controller', lambda *args: pytest.fail('must not regenerate TLS'))
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert not (private / missing).exists()
    assert all(path.read_bytes() == value for path, value in before.items())
    assert cascade.blocked()


def test_reentry_refuses_a_lost_vault_authority_without_creating_a_new_one(fresh, monkeypatch):
    database, private = fresh
    initialize(fresh)
    with sqlite3.connect(database) as conn:
        reference = conn.execute('SELECT authority_ref FROM controller_identity').fetchone()[0]
    (private / 'credentials' / (reference + '.enc')).unlink()
    before = {path: path.read_bytes() for path in private.rglob('*') if path.is_file()}
    monkeypatch.setattr('app.node_pki.initialize_controller', lambda *args: pytest.fail('must not replace authority'))
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert all(path.read_bytes() == value for path, value in before.items())


def test_reentry_refuses_missing_permanent_service_credentials(fresh):
    database, private = fresh
    initialize(fresh)
    with sqlite3.connect(database) as conn:
        conn.execute("INSERT INTO node_services VALUES ('local',?,'ready','helper',0)", (str(uuid.uuid4()),))
    original = (private / 'key/master.key').read_bytes()
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)
    assert (private / 'key/master.key').read_bytes() == original


def test_reentry_checks_ca_vault_key_identity_not_only_tls_pair(fresh):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.vault import SecretVault
    database, private = fresh
    initialize(fresh)
    vault = SecretVault(private / 'credentials', private / 'key/master.key')
    with sqlite3.connect(database) as conn:
        reference = conn.execute('SELECT authority_ref FROM controller_identity').fetchone()[0]
        authority = vault.get(reference, node_id='controller', purpose='tls_authority')
        authority['private_key'] = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        other = vault.put('controller', 'tls_authority', authority, ttl=None)
        conn.execute('UPDATE controller_identity SET authority_ref=?', (other,))
    with pytest.raises(cascade.BootstrapError):
        initialize(fresh)


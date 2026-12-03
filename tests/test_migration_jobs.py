from contextlib import asynccontextmanager
import json
from pathlib import Path
import uuid

import pytest

from test_bot_egress import deployment
from test_restore_validation import legacy_copy
from app import migration_jobs, vless_links, backup
from app.jobs import run_once
from app.link_setup import _desired
from app.remote_node import canonical, write_private


@pytest.fixture
def target(deployment):
    store, node, vault, calls, proof = deployment
    vless_links.migrate(store.conn)
    reference = vault.put(node, 'vless_links', vless_links.create_identity(node), ttl=None)
    desired = _desired(store.conn, node, {role: {'port': 443} for role in ('link_a', 'link_b')})
    with store.conn:
        store.conn.execute("INSERT INTO vless_gateways VALUES (?,?,?,'active',0,0)", (node, reference, json.dumps(desired)))
    marker = {'version': 1, 'phase': 'standby', 'id': str(uuid.uuid4())}
    write_private(migration_jobs.marker_path(store.conn), canonical(marker))
    return store, node, vault, marker


@pytest.mark.parametrize('healthy', [True, False])
def test_target_network_never_connects_to_foreign_ssh(target, monkeypatch, healthy):
    from unittest.mock import AsyncMock
    store, node, vault, marker = target
    operations = []
    @asynccontextmanager
    async def connect(destination, trusted, secret):
        assert destination.address == '4.2.2.2'
        yield object()
    async def call(connection, request, **kwargs):
        assert request['node_id'] == 'local'
        operation = request['operation']
        operations.append(operation)
        if operation == 'status':
            return {'node_id': 'local', 'version': 1, 'fence': 40, 'capabilities': ['vless-links-v1']}
        if operation == 'probe_vless_link':
            return {'healthy': healthy}
        if operation == 'probe_bot_egress':
            return {'address': '8.8.8.8'}
        if operation == 'configure_vless_link':
            assert 'key' not in request['payload'] and 'certificate' not in request['payload']
        return {}
    monkeypatch.setattr(migration_jobs, 'connect', connect)
    monkeypatch.setattr(migration_jobs, 'remote_call', call)
    monkeypatch.setattr(migration_jobs.asyncio, 'sleep', AsyncMock())
    foreign_job = store.enqueue(node, 'inventory', request_id=str(uuid.uuid4()))
    job = migration_jobs.enqueue_target(store, 'network', request_id=str(uuid.uuid4()))
    handlers = {'configure_links': migration_jobs.dispatch(lambda *_: pytest.fail('not a legacy job'), lambda: vault)}
    assert run_once(store, handlers, node_id='local')
    assert store.get(foreign_job)['state'] == 'queued'
    assert store.get(job)['state'] == ('succeeded' if healthy else 'failed')
    state = json.loads(migration_jobs.marker_path(store.conn).read_text())
    assert ('network_ready' in state) == healthy
    if healthy:
        assert operations.index('activate_vless_links') < operations.index('apply_user_policy') < operations.index('probe_bot_egress')
        assert vless_links.active_transport(store.conn, node) == 'vless'
    else:
        assert 'activate_vless_links' not in operations


def prepare_protocol_target(target, legacy_copy):
    store, node, vault, marker = target
    files, meta, archive, directory = legacy_copy
    network = migration_jobs._desired_network(store.conn)
    marker['network_ready'] = {'host_revision': network['hosts']['local'], 'policy_digest': network['policy_digest'], 'job_id': str(uuid.uuid4())}
    write_private(migration_jobs.marker_path(store.conn), canonical(marker))
    target_archive = migration_jobs.marker_path(store.conn).parent / 'controller-transfer/full.tar.gz'
    write_private(target_archive, archive.read_bytes())
    return store, files


def test_protocol_restore_is_local_durable_and_idempotent(target, legacy_copy, monkeypatch):
    store, files = prepare_protocol_target(target, legacy_copy)
    installed = {}
    restored = []
    monkeypatch.setattr('app.detect.refresh', lambda: None)
    monkeypatch.setattr('app.detect.installed', lambda protocol: protocol in installed)
    monkeypatch.setattr(migration_jobs, '_restore_subscription', lambda *_: True)
    def restore(protocol, directory, progress, meta):
        restored.append(protocol)
        installed[protocol] = True
    monkeypatch.setattr(backup, 'restore_protocol', restore)
    monkeypatch.setattr('app.docker_util.docker', lambda *args, **kwargs: '')
    for protocol in ('awg', 'xray', 'hy2'):
        selected = {name[len(protocol)+1:]: value for name, value in files.items() if name.startswith(protocol + '/')}
        monkeypatch.setitem(backup.COLLECTORS, protocol, lambda selected=selected: (dict(selected), {}))
    handlers = {'adopt': migration_jobs.dispatch(lambda *_: pytest.fail('unexpected legacy job'))}
    for _ in range(2):
        job = migration_jobs.enqueue_target(store, 'protocols', request_id=str(uuid.uuid4()))
        assert run_once(store, handlers, node_id='local')
        assert store.get(job)['state'] == 'succeeded'
    assert restored == ['awg', 'xray', 'hy2']
    state = json.loads(migration_jobs.marker_path(store.conn).read_text())
    assert state['phase'] == 'standby'
    assert state['protocols_ready']['protocols'] == ['awg', 'hy2', 'xray']


def test_protocol_restore_refuses_occupied_container_names(target, legacy_copy, monkeypatch):
    store, _ = prepare_protocol_target(target, legacy_copy)
    monkeypatch.setattr('app.detect.refresh', lambda: None)
    monkeypatch.setattr('app.detect.installed', lambda _: False)
    monkeypatch.setattr('app.docker_util.docker', lambda *args, **kwargs: 'foreign-container-id')
    monkeypatch.setattr(backup, 'restore_protocol', lambda *_: pytest.fail('must not replace another installation'))
    job = migration_jobs.enqueue_target(store, 'protocols', request_id=str(uuid.uuid4()))
    assert run_once(store, {'adopt': migration_jobs.dispatch(lambda *_: None)}, node_id='local')
    assert store.get(job)['state'] == 'failed'
    assert store.get(job)['error_code'] == 'migration_conflict'


def test_changed_local_host_invalidates_protocol_setup(target, legacy_copy, monkeypatch):
    from app.ssh import HostTrust, Target
    store, _ = prepare_protocol_target(target, legacy_copy)
    job = migration_jobs.enqueue_target(store, 'protocols', request_id=str(uuid.uuid4()))
    trust = HostTrust(store.conn)
    trust.configure('local', Target('4.4.4.4', 22, 'root'), expected_revision=trust.get('local')['revision'])
    monkeypatch.setattr(backup, 'restore_protocol', lambda *_: pytest.fail('must recheck target host before mutation'))
    assert run_once(store, {'adopt': migration_jobs.dispatch(lambda *_: None)}, node_id='local')
    assert store.get(job)['state'] == 'failed'


def test_lost_lease_stops_protocol_restore_at_next_step(target, legacy_copy, monkeypatch):
    import threading
    from app.jobs import LeaseLost
    store, _ = prepare_protocol_target(target, legacy_copy)
    monkeypatch.setattr('app.detect.refresh', lambda: None)
    monkeypatch.setattr('app.detect.installed', lambda _: False)
    monkeypatch.setattr('app.docker_util.docker', lambda *args, **kwargs: '')
    reached = []
    def restore(protocol, directory, progress, meta):
        progress('first step')
        threading.Event().wait(.05)
        progress('must check ownership before next command')
        reached.append('unsafe next command')
    monkeypatch.setattr(backup, 'restore_protocol', restore)
    def checkpoint(*args, **kwargs):
        raise LeaseLost('test lease lost')
    monkeypatch.setattr(store, 'checkpoint', checkpoint)
    job = migration_jobs.enqueue_target(store, 'protocols', request_id=str(uuid.uuid4()))
    assert run_once(store, {'adopt': migration_jobs.dispatch(lambda *_: None)}, node_id='local')
    assert not reached

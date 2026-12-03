"""Fresh activation keeps polling fenced until independent checks succeed."""
import asyncio
import json
import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app import cascade_activation as activation, cascade_bootstrap as cascade
from app.inventory import Inventory


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    database = tmp_path / 'data/bot.db'
    private = tmp_path / 'private'
    monkeypatch.setenv('DB_PATH', str(database))
    for key in ('SERVER_VAULT_DIR', 'SERVER_VAULT_KEY_FILE', 'SERVER_TLS_DIR', 'SERVER_TLS_PASSWORD_FILE'):
        monkeypatch.delenv(key, raising=False)
    cascade.initialize_fresh(database, private, 'controller.example.com')
    with sqlite3.connect(database) as conn:
        node = Inventory(conn).add_foreign_node('Germany')
        cascade.set_foreign_node(conn, node)
        # Stage execution/readiness are covered by test_cascade_bootstrap; this
        # fixture isolates activation with a real initialized DB, CA and keypair.
        conn.execute("UPDATE cascade_run SET phase='ready' WHERE singleton=1")
        conn.execute("INSERT INTO node_reports VALUES (?,1,'hash','[]',?,?)",
                     (node, json.dumps({'missing': [], 'new': []}), time.time()))
        conn.commit()
        cascade._publish(conn)
    runtime = {
        'BOT_TOKEN': '123456:unit-test-token', 'ADMIN_IDS': '1',
        'VPN_HOST': 'vpn.example.com', 'SUB_HOST': 'sub.example.com',
        'NODE_CONTROL_URL': 'https://controller.example.com:18443',
        'BOT_EGRESS_MARK': '44050', 'CONTROLLER_STANDBY': '1',
        'SERVER_TLS_DIR': str(private / 'tls'),
        'SERVER_TLS_PASSWORD_FILE': str(private / 'tls-password/key-password'),
    }
    for key, value in runtime.items():
        monkeypatch.setenv(key, value)
    environment = tmp_path / 'controller.env'
    environment.write_text(''.join(f'{key}={json.dumps(value)}\n' for key, value in runtime.items())
                           + f'DATA_DIR={json.dumps(str(database.parent))}\n'
                           + 'DB_PATH=/data/bot.db\nCOMPOSE_FILE="before"\n')
    environment.chmod(0o600)
    paths = AsyncMock(return_value={'address': '8.8.8.8', 'host_revision': 1, 'policy_digest': 'digest'})
    policy = AsyncMock()
    dns = Mock()
    monkeypatch.setattr(activation, 'verify_paths', paths)
    monkeypatch.setattr(activation, 'verify_policy', policy)
    monkeypatch.setattr(activation, 'verify_dns', dns)
    monkeypatch.setattr(activation, 'verify_environment_bindings', Mock())
    monkeypatch.setattr('app.migration_jobs._desired_network', lambda conn: {'node_id': node})
    monkeypatch.setattr('app.docker_util.host_data_dir', lambda path: str(database.parent))
    api = {'error': None, 'calls': 0, 'sessions': []}
    def session():
        value = SimpleNamespace(close=AsyncMock())
        api['sessions'].append(value)
        return value
    class Bot:
        def __init__(self, token, *, session):
            assert token == runtime['BOT_TOKEN']
            self.session = session
        async def get_me(self):
            api['calls'] += 1
            if api['error']:
                raise api['error']
            return SimpleNamespace(username='cascade_test')
    monkeypatch.setattr('aiogram.Bot', Bot)
    monkeypatch.setattr('app.bot_transport.create_session', session)
    return SimpleNamespace(database=database, private=private, node=node, environment=environment,
                           api=api, paths=paths, policy=policy, dns=dns)


def assert_fenced(prepared, before):
    assert prepared.environment.read_bytes() == before
    assert cascade.blocked()
    with sqlite3.connect(prepared.database) as conn:
        assert cascade.load(conn)['phase'] != 'active'


@pytest.mark.parametrize('phase,confirmed', [('ready', False), ('configuring', True), ('initializing', True)])
def test_activation_requires_ready_phase_and_explicit_confirmation(prepared, phase, confirmed):
    with sqlite3.connect(prepared.database) as conn:
        conn.execute('UPDATE cascade_run SET phase=? WHERE singleton=1', (phase,))
        conn.commit()
        cascade._publish(conn)
    before = prepared.environment.read_bytes()
    with pytest.raises(cascade.BootstrapError):
        asyncio.run(activation.activate(prepared.environment, confirmed=confirmed))
    assert_fenced(prepared, before)
    prepared.paths.assert_not_awaited()
    assert prepared.api['calls'] == 0


@pytest.mark.parametrize('key,value', [
    ('BOT_TOKEN', '999999:other-token'), ('ADMIN_IDS', '2'),
    ('VPN_HOST', 'another.example.com'), ('SUB_HOST', 'another.example.com'),
    ('NODE_CONTROL_URL', 'https://other.example.com:18443'),
    ('DATA_DIR', '/other/data'), ('MIGRATION_DATA_DIR', '/other/data'), ('DB_PATH', '/other/bot.db'),
])
def test_activation_refuses_mismatched_environment(prepared, key, value):
    activation._write_environment(prepared.environment, {key: value})
    before = prepared.environment.read_bytes()
    with pytest.raises(ValueError):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    prepared.paths.assert_not_awaited()


@pytest.mark.parametrize('url', [
    'http://controller.example.com:18443', 'https://other.example.com:18443',
    'https://user:password@controller.example.com:18443',
    'https://controller.example.com:18443/path', 'https://controller.example.com:18443?query=yes',
    'https://controller.example.com:18443#fragment',
])
def test_activation_refuses_untrusted_control_urls(prepared, monkeypatch, url):
    activation._write_environment(prepared.environment, {'NODE_CONTROL_URL': url})
    monkeypatch.setenv('NODE_CONTROL_URL', url)
    before = prepared.environment.read_bytes()
    with pytest.raises(cascade.BootstrapError, match='URL'):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    prepared.paths.assert_not_awaited()


@pytest.mark.parametrize('report', ['missing', 'stale', 'future', 'wrong_roles', 'malformed', 'before_bootstrap'])
def test_activation_requires_fresh_healthy_german_report(prepared, report):
    with sqlite3.connect(prepared.database) as conn:
        if report == 'missing':
            conn.execute('DELETE FROM node_reports')
        else:
            seen = time.time() + 60 if report == 'future' else time.time() - 120 if report == 'stale' else time.time()
            if report == 'before_bootstrap':
                seen = cascade.load(conn)['created_at'] - 1
            condition = '{broken' if report == 'malformed' else json.dumps(
                {'missing': ['link_a'] if report == 'wrong_roles' else [], 'new': []})
            conn.execute('UPDATE node_reports SET seen_at=?,condition=?', (seen, condition))
    before = prepared.environment.read_bytes()
    with pytest.raises(ValueError):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    assert prepared.api['calls'] == 0


@pytest.mark.parametrize('check', ['paths', 'policy', 'dns', 'unmarked', 'tls'])
def test_activation_check_failures_preserve_barrier_and_environment(prepared, monkeypatch, check):
    if check == 'paths':
        prepared.paths.side_effect = ConnectionError('path unavailable')
    elif check == 'policy':
        prepared.policy.side_effect = ValueError('guard missing')
    elif check == 'dns':
        prepared.dns.side_effect = ValueError('wrong DNS')
    elif check == 'unmarked':
        monkeypatch.delenv('BOT_EGRESS_MARK')
    else:
        monkeypatch.setattr('app.node_pki.server_context', Mock(side_effect=ValueError('bad TLS')))
    before = prepared.environment.read_bytes()
    with pytest.raises((ValueError, ConnectionError)):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    assert prepared.api['calls'] == 0


def test_guarded_bot_api_failure_retains_fence_and_closes_session(prepared):
    before = prepared.environment.read_bytes()
    prepared.api['error'] = ConnectionError('Bot API unavailable')
    with pytest.raises(ConnectionError):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    assert prepared.api['calls'] == 1
    prepared.api['sessions'][0].close.assert_awaited_once()


def test_activation_can_retry_after_bot_api_recovers_without_losing_fence(prepared):
    before = prepared.environment.read_bytes()
    prepared.api['error'] = TimeoutError('Bot API timed out')
    with pytest.raises(TimeoutError):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)
    prepared.api['error'] = None
    assert asyncio.run(activation.activate(prepared.environment, confirmed=True))['activated']
    assert not cascade.blocked()
    assert prepared.api['calls'] == 2
    for session in prepared.api['sessions']:
        session.close.assert_awaited_once()


def test_success_changes_persistent_environment_and_retry_does_not_repeat_network_work(prepared):
    assert cascade.blocked()
    result = asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert result == {'activated': True, 'next': 'start_bot', 'bot_username': 'cascade_test'}
    assert not cascade.blocked()
    text = prepared.environment.read_text()
    assert 'CONTROLLER_STANDBY="0"' in text
    assert 'BOT_EGRESS_MARK="44050"' in text and 'SUB_LISTEN="0.0.0.0"' in text
    # Layered Compose selection from earlier releases is dropped on activation.
    assert 'COMPOSE_FILE' not in text and 'MIGRATION_DATA_DIR' not in text
    prepared.paths.assert_awaited_once()
    prepared.policy.assert_awaited_once()
    prepared.dns.assert_called_once_with('8.8.8.8')
    prepared.api['sessions'][0].close.assert_awaited_once()
    again = asyncio.run(activation.activate(prepared.environment))
    assert again['activated'] and again['next'] == 'start_bot'
    assert prepared.api['calls'] == 1
    prepared.paths.assert_awaited_once()


def test_wrong_foreign_gateway_cannot_activate(prepared, monkeypatch):
    monkeypatch.setattr('app.migration_jobs._desired_network', lambda conn: {'node_id': 'another-node'})
    before = prepared.environment.read_bytes()
    with pytest.raises(cascade.BootstrapError, match='узел'):
        asyncio.run(activation.activate(prepared.environment, confirmed=True))
    assert_fenced(prepared, before)


@pytest.fixture
def bindings(monkeypatch):
    runtime = {'DB_PATH': '/data/bot.db', 'SERVER_VAULT_DIR': '/vault/credentials',
               'SERVER_VAULT_KEY_FILE': '/vault/key/master.key', 'SERVER_TLS_DIR': '/tls/bundle',
               'SERVER_TLS_PASSWORD_FILE': '/tls/password/key-password'}
    for key, value in runtime.items():
        monkeypatch.setenv(key, value)
    targets = {'HOST_DATA_DIR': '/data', 'SERVER_VAULT_HOST_DIR': '/vault/credentials',
               'SERVER_VAULT_HOST_KEY_DIR': '/vault/key', 'NODE_TLS_BUNDLE_DIR': '/tls/bundle',
               'NODE_TLS_PASSWORD_DIR': '/tls/password'}
    values = {key: '/srv/cascade/' + key.lower() for key in targets}
    mounts = [{'Type': 'bind', 'Source': values[key], 'Destination': target} for key, target in targets.items()]
    inspect = Mock(return_value={'Mounts': mounts, 'HostConfig': {'NetworkMode': 'host'}})
    monkeypatch.setattr('app.docker_util._self_container_id', lambda: 'own-container')
    monkeypatch.setattr('app.docker_util.inspect', inspect)
    return SimpleNamespace(values=values, mounts=mounts, inspect=inspect)


def test_activation_binds_environment_to_current_data_and_all_secret_mounts(bindings):
    activation.verify_environment_bindings(bindings.values)
    bindings.inspect.assert_called_once_with('own-container')


@pytest.mark.parametrize('key', ['HOST_DATA_DIR', 'SERVER_VAULT_HOST_DIR', 'SERVER_VAULT_HOST_KEY_DIR',
                               'NODE_TLS_BUNDLE_DIR', 'NODE_TLS_PASSWORD_DIR'])
def test_activation_refuses_repointed_data_or_secret_host_paths(bindings, key):
    bindings.values[key] = '/another/installation'
    with pytest.raises(cascade.BootstrapError):
        activation.verify_environment_bindings(bindings.values)


@pytest.mark.parametrize('change', ['missing', 'duplicate', 'volume', 'wrong_destination'])
def test_activation_refuses_missing_or_ambiguous_runtime_mounts(bindings, change):
    if change == 'missing':
        bindings.mounts.pop()
    elif change == 'duplicate':
        bindings.mounts.append(dict(bindings.mounts[-1]))
    elif change == 'volume':
        bindings.mounts[-1]['Type'] = 'volume'
    else:
        bindings.mounts[-1]['Destination'] = '/different/tls-password'
    with pytest.raises(cascade.BootstrapError):
        activation.verify_environment_bindings(bindings.values)


def test_activation_requires_an_inspectable_installed_container(bindings):
    bindings.inspect.return_value = None
    with pytest.raises(cascade.BootstrapError, match='Compose'):
        activation.verify_environment_bindings(bindings.values)


def test_activation_refuses_a_bridge_namespace_that_can_scrub_socket_marks(bindings):
    bindings.inspect.return_value['HostConfig']['NetworkMode'] = 'bridge'
    with pytest.raises(cascade.BootstrapError, match='сети хоста'):
        activation.verify_environment_bindings(bindings.values)

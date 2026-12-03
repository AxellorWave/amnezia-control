"""Final handoff preserves new writes while keeping each host's control identity."""
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid

import asyncssh
import pytest

from test_bot_egress import deployment
from test_migration_jobs import target
from test_restore_validation import legacy_copy, pair
from app import backup, controller_handoff as handoff, controller_migration as migration
from app.node_pki import initialize_controller
from app.remote_node import canonical, write_private
from app.ssh import HostTrust, Target

PASSWORD = 'a private final handoff passphrase'
SERVICES = [{'service': service, 'id': service + '-container', 'running': False}
            for service in ('bot', 'worker', 'node-controller')]


@pytest.fixture
def prepared(target, monkeypatch, tmp_path, tmp_path_factory):
    store, node, vault, _ = target
    private = tmp_path_factory.mktemp('handoff-private')
    tls = private / 'tls'
    tls_password = private / 'tls-password/key-password'
    initialize_controller(store.conn, vault, 'controller.example.com', tls, tls_password)
    with store.conn:
        store.conn.execute("INSERT INTO users (chat_id,status,uuid,hy2_pass,sub_token) VALUES (123,'approved',?,?,?)",
                           (str(uuid.uuid4()), 'old-hy2-secret', 'old-sub-token'))
    base = {'secrets/master.key': Path(vault.key_file).read_bytes(),
            'secrets/tls-password': tls_password.read_bytes(),
            'controller.env': b'BOT_TOKEN=123:secret\nADMIN_IDS=1\nVPN_HOST=vpn.example.com\n'}
    for name in ('ca.crt', 'server.crt', 'server.key'):
        base['tls/' + name] = (tls / name).read_bytes()
    for entry in vault.directory.glob('*.enc'):
        base['vault/' + entry.name] = entry.read_bytes()
    serial = [0]
    freeze_id = str(uuid.uuid4())
    acceptance = {}
    def snapshot(*, final=True, receipt=None):
        serial[0] += 1
        source = tmp_path / f'snapshot-{serial[0]}.db'
        with sqlite3.connect(source) as conn:
            store.conn.backup(conn)
        archive = tmp_path / f'full-{serial[0]}.tar.gz'
        backup.build_archive(str(archive), 'full', {'bot.db': source.read_bytes(), '.env': base['controller.env']},
                             {'protocols': {}, 'token_included': True})
        files = dict(base, **{'full.tar.gz': archive.read_bytes()})
        if final:
            files['handoff.json'] = canonical(receipt or {'version': 1, 'freeze_id': freeze_id,
                'created_at': time.time()-1, 'services': SERVICES, **acceptance})
        package = tmp_path / f'package-{serial[0]}.acm'
        migration.seal(package, files, PASSWORD, final=final)
        confirmation = migration.inspect_package(package, PASSWORD)['confirmation']
        return package, confirmation
    draft, confirmation = snapshot(final=False)
    destination = tmp_path / 'new-controller'
    migration.stage_package(draft, PASSWORD, destination, confirmation)
    path = destination / 'data/bot.db'
    with sqlite3.connect(path) as conn:
        trust = HostTrust(conn)
        revision = trust.get('local')['revision']
        trust.configure('local', Target('4.4.4.4', 22, 'root'), expected_revision=revision)
        revision = trust.get('local')['revision']
        key = asyncssh.generate_private_key('ssh-ed25519')
        fingerprint = trust.observe('local', key, expected_revision=revision)
        trust.approve('local', fingerprint, expected_revision=revision)
        conn.execute("UPDATE node_services SET state='ready',helper_hash='new-host-helper' WHERE node_id='local'")
        conn.commit()
        proof = handoff._proof(conn)
    marker = json.loads((destination / 'data/controller-migration.json').read_text())
    marker.update(network_ready=proof, protocols_ready={'protocols': [], 'subscription_renewal_ready': True})
    write_private(destination / 'data/controller-migration.json', canonical(marker))
    monkeypatch.setenv('DB_PATH', str(path))
    monkeypatch.setenv('SERVER_VAULT_KEY_FILE', str(destination / 'private/key/master.key'))
    monkeypatch.setenv('SERVER_TLS_DIR', str(destination / 'private/tls'))
    monkeypatch.setenv('SERVER_TLS_PASSWORD_FILE', str(destination / 'private/tls-password/key-password'))
    monkeypatch.setenv('NODE_CONTROL_URL', '')
    monkeypatch.setenv('VPN_HOST', 'vpn.example.com')
    monkeypatch.setenv('ADMIN_IDS', '1')
    monkeypatch.setenv('CONTROLLER_STANDBY', '0')
    monkeypatch.setattr('app.config.DATA_DIR', str(destination / 'data'))
    monkeypatch.setattr('app.detect.refresh', lambda: None)
    monkeypatch.setattr(handoff, 'service_inventory', lambda **kwargs: SERVICES)
    handoff.prepare_handoff(tmp_path / 'target-ready.json')
    acceptance.update(handoff.marker()['acceptance'])
    return store, destination, snapshot, draft, freeze_id


def test_final_sync_carries_new_data_and_preserves_target_identity(prepared):
    store, destination, snapshot, _, _ = prepared
    path = destination / 'data/bot.db'
    with sqlite3.connect(path) as conn:
        host_before = conn.execute("SELECT * FROM ssh_hosts WHERE node_id='local'").fetchone()
        service_before = conn.execute("SELECT * FROM node_services WHERE node_id='local'").fetchone()
    with store.conn:
        store.conn.execute("INSERT INTO users (chat_id,status,uuid,hy2_pass,sub_token) VALUES (456,'approved',?,?,?)",
                           (str(uuid.uuid4()), 'new-hy2-secret', 'new-sub-token'))
        store.conn.execute("UPDATE users SET status='revoked' WHERE chat_id=123")
        store.conn.execute("INSERT INTO devices (id,chat_id,name,ip,priv,pub,psk,rx_total,tx_total,rx_last,tx_last) VALUES (20,456,'new','10.8.0.2','private','public','psk',100,200,7,9)")
        store.conn.execute("INSERT INTO sub_devices (chat_id,hwid) VALUES (456,'new-device')")
        store.conn.execute("INSERT INTO traffic (owner_kind,owner_id,proto,rx_total,tx_total,rx_last,tx_last) VALUES ('user',456,'hy2',111,222,10,20)")
        store.conn.execute("INSERT INTO site_requests VALUES (7,456,?,'https://example.com/','new site','new',1,1)", (str(uuid.uuid4()),))
        store.conn.execute("INSERT INTO site_request_events VALUES (9,7,456,'new','',1)")
        store.conn.execute("INSERT INTO site_request_outbox VALUES (9,1,2,3,'old-lease',999,NULL)")
        store.conn.execute("INSERT INTO broadcasts (id,status,scheduled_at) VALUES (5,'scheduled',999)")
    package, confirmation = snapshot()
    result = handoff.apply_final(package, PASSWORD, confirmation)
    assert result['counts'] == {'users': 2, 'devices': 1, 'sub_devices': 1, 'site_requests': 1}
    assert result['polling_enabled'] is False
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT * FROM ssh_hosts WHERE node_id='local'").fetchone() == host_before
        assert conn.execute("SELECT * FROM node_services WHERE node_id='local'").fetchone() == service_before
        assert conn.execute('SELECT status,hy2_pass,sub_token FROM users WHERE chat_id=456').fetchone() == ('approved', 'new-hy2-secret', 'new-sub-token')
        assert conn.execute('SELECT rx_total,tx_total,rx_last,tx_last FROM devices').fetchone() == (100,200,0,0)
        assert conn.execute('SELECT rx_total,tx_total,rx_last,tx_last FROM traffic').fetchone() == (111,222,0,0)
        assert conn.execute('SELECT attempts,next_at,lease,lease_until,delivered_at FROM site_request_outbox').fetchone() == (2,3,None,0,None)
        assert conn.execute('SELECT status,scheduled_at FROM broadcasts WHERE id=5').fetchone() == ('draft',None)
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    assert migration.standby(destination / 'data/controller-migration.json')
    assert not migration.local_setup_allowed(destination / 'data/controller-migration.json')
    assert handoff.apply_final(package, PASSWORD, confirmation) == result
    assert len(list((destination / 'data/controller-transfer').glob('before-final-*'))) == 1


def test_deleted_last_device_keeps_autoincrement_high_water(prepared):
    store, destination, snapshot, _, _ = prepared
    with store.conn:
        store.conn.execute("INSERT INTO devices (id,chat_id,name) VALUES (800,123,'deleted')")
        store.conn.execute('DELETE FROM devices')
    package, confirmation = snapshot()
    handoff.apply_final(package, PASSWORD, confirmation)
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        identifier = conn.execute("INSERT INTO devices (chat_id,name) VALUES (123,'next')").lastrowid
        assert identifier > 800


def test_existing_awg_counters_are_recorded_without_recounting_historic_traffic(prepared, monkeypatch):
    store, destination, snapshot, _, _ = prepared
    with store.conn:
        store.conn.execute("INSERT INTO devices (chat_id,name,pub,rx_total,tx_total,rx_last,tx_last) VALUES (123,'phone','public',1000,2000,111,222)")
    monkeypatch.setattr(handoff, '_counter_baseline', lambda protocols: {'public': (300,400)})
    package, confirmation = snapshot()
    handoff.apply_final(package, PASSWORD, confirmation)
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        assert conn.execute('SELECT rx_total,tx_total,rx_last,tx_last FROM devices').fetchone() == (1000,2000,300,400)


@pytest.mark.parametrize('bad_dump', ['', 'interface\nmalformed', 'interface\npublic\tpsk\tendpoint\tallowed\tstamp\t-1\t2\t0'])
def test_awg_counter_baseline_failure_is_not_treated_as_zero(monkeypatch, bad_dump):
    monkeypatch.setattr('app.protocols.awg.dexec', lambda command: bad_dump)
    with pytest.raises(migration.MigrationError, match='счётчики AWG'):
        handoff._counter_baseline(['awg'])


def test_counter_baseline_captures_awg_and_requires_hysteria_clear_ack(monkeypatch):
    calls = []
    monkeypatch.setattr('app.protocols.awg.dexec', lambda command: 'interface\npublic\tpsk\tendpoint\tallowed\tstamp\t300\t400\t0')
    def clear(path):
        calls.append(path)
        return {}
    monkeypatch.setattr('app.protocols.hysteria.stats_api', clear)
    assert handoff._counter_baseline(['awg','hy2']) == {'public': (300,400)}
    assert calls == ['/traffic?clear=1']
    monkeypatch.setattr('app.protocols.hysteria.stats_api', lambda path: None)
    with pytest.raises(migration.MigrationError, match='Hysteria'):
        handoff._counter_baseline(['hy2'])


@pytest.mark.parametrize('archived_name', ['awg0.conf','wg0.conf'])
def test_awg_final_plan_updates_live_wg0_and_keeps_only_local_hooks(legacy_copy, monkeypatch, tmp_path, archived_name):
    files, _, _, _ = legacy_copy
    original = files['awg/awg0.conf'].decode()
    _, new_public = pair()
    new_psk, _ = pair()
    archived = (original + f'[Peer]\nPublicKey = {new_public}\n'
                f'PresharedKey = {new_psk}\nAllowedIPs = 10.8.1.3/32\n')
    local_hook = 'PostUp = local verified hook'
    live = original.replace('PostUp = untrusted hook containing a secret', local_hook)
    full_files = {f'awg/{archived_name}': archived.encode(), 'awg/clientsTable': b'[{"clientId":"new"}]'}
    root = tmp_path / 'final-plan'
    for name, value in full_files.items():
        write_private(root / 'full' / name, value)
    monkeypatch.setattr('app.detect.refresh', lambda: None)
    monkeypatch.setattr('app.detect.running', lambda protocol: protocol == 'awg')
    monkeypatch.setitem(backup.COLLECTORS, 'awg', lambda: ({'wg0.conf': live.encode()}, {}))
    protocols, update = handoff._protocol_plan(root, {'type': 'full', 'protocols': {'awg': {}}, 'files': full_files}, ['awg'])
    assert protocols == ['awg']
    assert set(update) == {'wg0.conf','clientsTable'}
    assert update['wg0.conf'].split('[Peer]', 1)[0].rstrip() == live.split('[Peer]', 1)[0].rstrip()
    assert local_hook in update['wg0.conf']
    assert 'untrusted hook' not in update['wg0.conf']
    assert new_public in update['wg0.conf'] and new_psk in update['wg0.conf']
    assert update['clientsTable'] == '[{"clientId":"new"}]'


def test_agent_events_merge_preserves_new_target_reports_and_delivery_receipts(prepared):
    store, destination, snapshot, _, _ = prepared
    node = store.conn.execute("SELECT id FROM nodes WHERE kind='foreign'").fetchone()[0]
    with store.conn:
        store.conn.execute("INSERT INTO node_report_events VALUES ('old-event',?,'agent_online','{}',1,1)", (node,))
        store.conn.execute("INSERT INTO node_event_deliveries VALUES ('old-event',1,2)")
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        conn.execute("INSERT INTO node_report_events VALUES ('new-event',?,'agent_online','{}',3,0)", (node,))
        conn.execute("INSERT INTO node_reports VALUES (?,99,'hash','[]','{}',12345)", (node,))
    package, confirmation = snapshot()
    handoff.apply_final(package, PASSWORD, confirmation)
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        assert conn.execute('SELECT id FROM node_report_events ORDER BY id').fetchall() == [('new-event',),('old-event',)]
        assert conn.execute('SELECT * FROM node_event_deliveries').fetchall() == [('old-event',1,2)]
        assert conn.execute('SELECT sequence,seen_at FROM node_reports').fetchone() == (99,12345)


def test_draft_or_live_control_service_never_changes_target(prepared, monkeypatch):
    _, destination, snapshot, draft, _ = prepared
    before = (destination / 'data/bot.db').read_bytes()
    confirmation = migration.inspect_package(draft, PASSWORD)['confirmation']
    with pytest.raises(migration.MigrationError, match='финальный'):
        handoff.apply_final(draft, PASSWORD, confirmation)
    assert (destination / 'data/bot.db').read_bytes() == before
    package, confirmation = snapshot()
    def running(**kwargs):
        raise migration.MigrationError('Сначала останови bot, worker и node-controller')
    monkeypatch.setattr(handoff, 'service_inventory', running)
    with pytest.raises(migration.MigrationError, match='останови'):
        handoff.apply_final(package, PASSWORD, confirmation)
    assert (destination / 'data/bot.db').read_bytes() == before
    assert 'finalizing' not in handoff.marker()


def test_runtime_failure_leaves_retry_journal_and_blocks_other_package(prepared, monkeypatch):
    store, destination, snapshot, _, _ = prepared
    with store.conn:
        store.conn.execute("UPDATE users SET status='revoked' WHERE chat_id=123")
    package, confirmation = snapshot()
    calls = []
    def fail(protocols, revoked):
        calls.append(revoked)
        raise migration.MigrationError('runtime unavailable')
    monkeypatch.setattr(handoff, '_sync_proxy_users', fail)
    with pytest.raises(migration.MigrationError, match='runtime'):
        handoff.apply_final(package, PASSWORD, confirmation)
    state = handoff.marker()
    assert state['phase'] == 'standby' and state['finalizing']['revoked'] == [123]
    assert 'final_data' not in state
    other, other_confirmation = snapshot()
    with pytest.raises(migration.MigrationError, match='предыдущий'):
        handoff.apply_final(other, PASSWORD, other_confirmation)
    monkeypatch.setattr(handoff, '_sync_proxy_users', lambda protocols, revoked: calls.append(revoked))
    handoff.apply_final(package, PASSWORD, confirmation)
    assert calls == [[123],[123]]
    assert 'finalizing' not in handoff.marker()
    assert len(list((destination / 'data/controller-transfer').glob('before-final-*'))) == 1


def test_same_source_snapshot_cannot_be_used_as_rollback(prepared):
    _, destination, snapshot, _, freeze_id = prepared
    state = handoff.marker()
    state.update(phase='frozen', freeze={'id': freeze_id, 'created_at': time.time()-2})
    write_private(destination / 'data/controller-migration.json', canonical(state))
    package, confirmation = snapshot()
    with pytest.raises(migration.MigrationError, match='свежие данные'):
        handoff.apply_final(package, PASSWORD, confirmation, rollback=True)
    assert handoff.marker()['phase'] == 'frozen'


def test_fresh_reverse_transfer_preserves_writes_after_first_cutover(prepared):
    store, destination, snapshot, _, _ = prepared
    state = handoff.marker()
    state.update(phase='frozen', freeze={'id': str(uuid.uuid4()), 'created_at': time.time()-2})
    write_private(destination / 'data/controller-migration.json', canonical(state))
    with store.conn:
        store.conn.execute("INSERT INTO users (chat_id,status,sub_token) VALUES (456,'approved','post-cutover-token')")
    package, confirmation = snapshot()
    assert handoff.apply_final(package, PASSWORD, confirmation, rollback=True)['counts']['users'] == 2
    assert handoff.marker()['final_data']['rollback'] is True
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        assert conn.execute('SELECT sub_token FROM users WHERE chat_id=456').fetchone() == ('post-cutover-token',)
    assert migration.standby(destination / 'data/controller-migration.json')


def test_activation_requires_fresh_agent_report_and_bot_connectivity(prepared, monkeypatch):
    store, destination, snapshot, _, _ = prepared
    package, confirmation = snapshot()
    handoff.apply_final(package, PASSWORD, confirmation)
    environment = destination / 'controller.env.standby'
    before = environment.read_bytes()
    proof = handoff.marker()['network_ready']
    async def paths(conn):
        return proof
    monkeypatch.setattr(handoff, 'verify_paths', paths)
    monkeypatch.setattr(handoff, 'verify_dns', lambda address: None)
    monkeypatch.setattr('app.docker_util.host_data_dir', lambda path: str(destination / 'data'))
    monkeypatch.setenv('BOT_EGRESS_MARK', '44050')
    with pytest.raises(migration.MigrationError, match='свежего отчёта'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'
    node = store.conn.execute("SELECT id FROM nodes WHERE kind='foreign'").fetchone()[0]
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        conn.execute("INSERT INTO node_reports VALUES (?,99,'hash','[]',?,?)", (node, json.dumps({'missing': [],'new': []}), time.time()))
    class Bot:
        available = False
        def __init__(self, *args, session=None, **kwargs):
            self.session = self
        async def close(self):
            pass
        async def get_me(self):
            if not self.available:
                raise ConnectionError('Bot API unavailable')
            return object()
    monkeypatch.setattr('aiogram.Bot', Bot)
    monkeypatch.setattr('app.bot_transport.create_session', lambda: None)
    with pytest.raises(ConnectionError):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'
    Bot.available = True
    activated = asyncio.run(handoff.activate(environment, clients_tested=True))
    assert activated['activated']
    assert handoff.marker()['phase'] == 'active'
    assert 'CONTROLLER_STANDBY="0"' in environment.read_text()
    assert asyncio.run(handoff.activate(environment, clients_tested=True)) == activated
    with pytest.raises(migration.MigrationError):
        handoff.abort_target(package, PASSWORD, destination / 'invalid-abort.json')
    handoff._write_environment(environment, {'MAX_DEVICES': '99'})
    with pytest.raises(migration.MigrationError):
        asyncio.run(handoff.activate(environment, clients_tested=True))


@pytest.fixture
def activation(prepared, monkeypatch):
    store, destination, snapshot, _, _ = prepared
    package, confirmation = snapshot()
    handoff.apply_final(package, PASSWORD, confirmation)
    environment = destination / 'controller.env.standby'
    proof = handoff.marker()['network_ready'].copy()
    async def paths(conn):
        return proof
    monkeypatch.setattr(handoff, 'verify_paths', paths)
    monkeypatch.setattr(handoff, 'verify_dns', lambda address: None)
    monkeypatch.setattr('app.docker_util.host_data_dir', lambda path: str(destination / 'data'))
    monkeypatch.setenv('BOT_EGRESS_MARK', '44050')
    node = store.conn.execute("SELECT id FROM nodes WHERE kind='foreign'").fetchone()[0]
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        conn.execute("INSERT INTO node_reports VALUES (?,99,'hash','[]',?,?)", (node, json.dumps({'missing': [],'new': []}), time.time()))
    class Bot:
        def __init__(self, *args, session=None, **kwargs):
            self.session = self
        async def close(self):
            pass
        async def get_me(self):
            return object()
    monkeypatch.setattr('aiogram.Bot', Bot)
    monkeypatch.setattr('app.bot_transport.create_session', lambda: None)
    monkeypatch.setattr('app.sub_server.tls_paths', lambda: None)
    return destination, environment, proof


@pytest.mark.parametrize('key,value,message', [
    ('MIGRATION_DATA_DIR','/another/controller/data','другому каталогу'),
    ('DB_PATH','/another/controller.db','путь БД'),
])
def test_activation_rejects_environment_of_another_installation(activation, key, value, message):
    _, environment, _ = activation
    handoff._write_environment(environment, {key: value})
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match=message):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


@pytest.mark.parametrize('key', ['host_revision','policy_digest'])
def test_activation_rejects_network_proof_changed_after_preparation(activation, key):
    _, environment, proof = activation
    proof[key] = proof[key]+1 if isinstance(proof[key], int) else 'different-policy'
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match='подготовка устарела'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


@pytest.mark.parametrize('condition,age', [
    ({'missing': [],'new': []}, 'before-final'),
    ({'missing': [],'new': []}, 'stale'),
    ({'missing': ['exit'],'new': []}, 'fresh'),
    ({'missing': [],'new': ['9.9.9.9']}, 'fresh'),
])
def test_activation_rejects_old_or_incomplete_agent_report(activation, condition, age):
    destination, environment, _ = activation
    stamp = handoff.marker()['final_data']['synced_at']-1 if age == 'before-final' else time.time()-(100 if age == 'stale' else 0)
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        conn.execute('UPDATE node_reports SET seen_at=?,condition=?', (stamp, json.dumps(condition)))
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match='свежего отчёта'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


@pytest.mark.parametrize('mark', [None,'0'])
def test_activation_requires_protected_bot_egress(activation, monkeypatch, mark):
    _, environment, _ = activation
    if mark is None:
        monkeypatch.delenv('BOT_EGRESS_MARK', raising=False)
    else:
        monkeypatch.setenv('BOT_EGRESS_MARK', mark)
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match='выхода Telegram'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


def test_activation_rejects_lost_subscription_certificate(activation):
    destination, environment, _ = activation
    state = handoff.marker()
    state['subscription_certificate'] = True
    write_private(destination / 'data/controller-migration.json', canonical(state))
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match='Сертификат подписок утрачен'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


def test_activation_requires_explicit_client_acceptance_and_working_renewal(activation):
    destination, environment, _ = activation
    before = environment.read_bytes()
    with pytest.raises(migration.MigrationError, match='клиентских конфигов'):
        asyncio.run(handoff.activate(environment))
    state = handoff.marker()
    state['protocols_ready']['subscription_renewal_ready'] = False
    write_private(destination / 'data/controller-migration.json', canonical(state))
    with pytest.raises(migration.MigrationError, match='продление сертификата'):
        asyncio.run(handoff.activate(environment, clients_tested=True))
    assert environment.read_bytes() == before and handoff.marker()['phase'] == 'standby'


def test_path_verification_rejects_exit_changed_to_link_address(prepared, monkeypatch):
    store, destination, _, _, _ = prepared
    vault_key = Path(os.environ['SERVER_VAULT_KEY_FILE'])
    from app.vault import SecretVault
    vault = SecretVault(destination / 'private/credentials', vault_key)
    monkeypatch.setattr('app.server_inventory.configured_vault', lambda: vault)
    calls = []
    @asynccontextmanager
    async def connect(target, trusted, credentials):
        assert target.address == '4.4.4.4'
        yield object()
    async def call(connection, request):
        calls.append(request['operation'])
        return {'healthy': True} if request['operation'] == 'probe_vless_link' else {'address': '8.8.4.4'}
    monkeypatch.setattr('app.ssh.connect', connect)
    monkeypatch.setattr('app.node_setup.remote_call', call)
    with sqlite3.connect(destination / 'data/bot.db') as conn:
        with pytest.raises(migration.MigrationError, match='защищённого EXIT'):
            asyncio.run(handoff.verify_paths(conn))
    assert calls == ['probe_vless_link','probe_vless_link','probe_bot_egress']


def test_final_package_is_bound_to_exact_prepared_target(prepared):
    _, destination, snapshot, _, freeze_id = prepared
    acceptance = handoff.marker()['acceptance']
    receipt = {'version': 1, 'freeze_id': freeze_id, 'created_at': time.time()-1,
               'services': SERVICES, **acceptance, 'target_id': str(uuid.uuid4())}
    package, confirmation = snapshot(receipt=receipt)
    before = (destination / 'data/bot.db').read_bytes()
    with pytest.raises(migration.MigrationError, match='другому'):
        handoff.apply_final(package, PASSWORD, confirmation)
    with pytest.raises(migration.MigrationError, match='другому'):
        handoff.abort_target(package, PASSWORD, destination / 'wrong-receipt.json')
    assert (destination / 'data/bot.db').read_bytes() == before
    assert handoff.marker()['phase'] == 'standby'
    receipt.update(acceptance, challenge=str(uuid.uuid4()))
    package, confirmation = snapshot(receipt=receipt)
    with pytest.raises(migration.MigrationError, match='другому'):
        handoff.apply_final(package, PASSWORD, confirmation)


def test_freeze_is_durable_bound_to_target_and_requires_idle_jobs(prepared, monkeypatch):
    store, destination, _, _, _ = prepared
    ready = destination.parent / 'target-ready.json'
    source_path = Path(store.conn.execute('PRAGMA database_list').fetchone()[2])
    source_marker = source_path.parent / 'controller-migration.json'
    write_private(source_marker, canonical({'version': 1, 'phase': 'active', 'id': str(uuid.uuid4())}))
    monkeypatch.setenv('DB_PATH', str(source_path))
    monkeypatch.setattr('app.detect.installed', lambda protocol: protocol == 'xray')
    monkeypatch.setattr('app.detect.running', lambda protocol: True)
    monkeypatch.setattr('app.sub_server.tls_paths', lambda: None)
    job = store.enqueue('local', 'inventory', request_id=str(uuid.uuid4()))
    with store.conn:
        store.conn.execute("UPDATE server_jobs SET state='waiting' WHERE id=?", (job,))
    with pytest.raises(migration.MigrationError, match='операции'):
        handoff.freeze_source(ready)
    assert handoff.marker()['phase'] == 'active'
    with store.conn:
        store.conn.execute("UPDATE server_jobs SET state='cancelled' WHERE id=?", (job,))
    result = handoff.freeze_source(ready)
    assert result['frozen']
    assert migration.standby(source_marker)
    assert not migration.local_setup_allowed(source_marker)
    assert handoff.freeze_source(ready) == result
    receipt = handoff.stopped_source_receipt()
    target_receipt = json.loads(ready.read_text())
    assert receipt['target_id'] == target_receipt['target_id']
    assert receipt['challenge'] == target_receipt['challenge']
    assert receipt['freeze_id'] == result['freeze_id']
    with store.conn:
        store.conn.execute("UPDATE server_jobs SET state='running',lease_token='lease',lease_until=9999999999 WHERE id=?", (job,))
    with pytest.raises(migration.MigrationError, match='операции'):
        handoff.stopped_source_receipt()


def test_abort_receipt_disarms_target_and_only_authentic_receipt_resumes_source(prepared, monkeypatch, tmp_path):
    _, destination, snapshot, _, freeze_id = prepared
    package, _ = snapshot()
    receipt = tmp_path / 'abort-receipt.json'
    result = handoff.abort_target(package, PASSWORD, receipt)
    signed_once = receipt.read_bytes()
    assert handoff.abort_target(package, PASSWORD, receipt) == result
    assert receipt.read_bytes() == signed_once
    original_target = json.loads(receipt.read_text())
    assert result['aborted'] and result['polling_enabled'] is False
    assert handoff.marker()['phase'] == 'aborted'
    assert migration.standby(destination / 'data/controller-migration.json')
    assert not migration.local_setup_allowed(destination / 'data/controller-migration.json')
    with pytest.raises(migration.MigrationError):
        asyncio.run(handoff.activate(destination / 'controller.env.standby', clients_tested=True))
    source = tmp_path / 'resume-source'
    source.mkdir()
    monkeypatch.setenv('DB_PATH', str(source / 'bot.db'))
    state = {'version': 1, 'id': str(uuid.uuid4()), 'phase': 'frozen',
             'freeze': {'id': freeze_id, 'created_at': time.time()-10,
                        'target_id': original_target['target_id'], 'challenge': original_target['challenge']}}
    write_private(source / 'controller-migration.json', canonical(state))
    environment = source / '.env'
    write_private(environment, b'BOT_TOKEN=123:secret\nCONTROLLER_STANDBY=1\n')
    async def paths(conn):
        return {'address': '4.2.2.2'}
    monkeypatch.setattr(handoff, 'verify_paths', paths)
    monkeypatch.setattr(handoff, 'verify_dns', lambda address: None)
    monkeypatch.setattr('app.docker_util.host_data_dir', lambda path: str(source))
    original = json.loads(receipt.read_text())
    forged = dict(original, freeze_id=str(uuid.uuid4()))
    write_private(receipt, canonical(forged))
    with pytest.raises(migration.MigrationError, match='подлинного'):
        asyncio.run(handoff.resume_source(receipt, environment))
    assert handoff.marker()['phase'] == 'frozen'
    assert 'CONTROLLER_STANDBY=1' in environment.read_text()
    write_private(receipt, canonical(original))
    resumed = asyncio.run(handoff.resume_source(receipt, environment))
    assert resumed['resumed']
    assert handoff.marker()['phase'] == 'active'
    assert 'CONTROLLER_STANDBY="0"' in environment.read_text()
    assert asyncio.run(handoff.resume_source(receipt, environment)) == resumed
    handoff._write_environment(environment, {'MAX_DEVICES': '99'})
    with pytest.raises(migration.MigrationError, match='не заморожен'):
        asyncio.run(handoff.resume_source(receipt, environment))


def test_service_inventory_rejects_live_foreign_writer_and_missing_service(monkeypatch, tmp_path):
    from app import docker_util
    monkeypatch.setenv('DB_PATH', str(tmp_path / 'bot.db'))
    containers = {}
    for service in ('bot','worker','node-controller'):
        name = 'amnezia-bot' if service == 'bot' else service
        containers[name] = {'Id': name, 'Config': {'Labels': {'com.docker.compose.project': 'owned',
                           'com.docker.compose.service': service}}, 'State': {'Running': False},
                           'Mounts': [{'Destination': str(tmp_path), 'Source': '/host/data'}]}
    monkeypatch.setattr(docker_util, '_self_container_id', lambda: None)
    monkeypatch.setattr(docker_util, 'inspect', lambda name: containers.get(name))
    monkeypatch.setattr(docker_util, 'ps_all', lambda: [{'name': name} for name in containers])
    monkeypatch.setattr(docker_util, 'host_data_dir', lambda path: '/host/data')
    assert len(handoff.service_inventory(stopped=True)) == 3
    containers['worker']['State']['Running'] = True
    with pytest.raises(migration.MigrationError, match='останови'):
        handoff.service_inventory(stopped=True)
    containers['worker']['State']['Running'] = False
    containers['foreign'] = {'Id': 'foreign', 'Config': {'Labels': {}}, 'State': {'Running': True},
                             'Mounts': [{'Destination': str(tmp_path), 'Source': '/host/data'}]}
    with pytest.raises(migration.MigrationError, match='Другой процесс'):
        handoff.service_inventory(stopped=True)
    del containers['foreign'], containers['node-controller']
    with pytest.raises(migration.MigrationError, match='все три'):
        handoff.service_inventory(stopped=True)


@pytest.mark.parametrize('final_synced', [False, True])
def test_standby_cannot_become_a_source_before_activation(prepared, final_synced):
    _, destination, snapshot, _, _ = prepared
    if final_synced:
        package, confirmation = snapshot()
        handoff.apply_final(package, PASSWORD, confirmation)
    ready = destination.parent / 'target-ready.json'
    with pytest.raises(migration.MigrationError, match='заверши подготовку'):
        handoff.freeze_source(ready)
    assert handoff.marker()['phase'] == 'standby'


def test_failed_export_can_be_cancelled_using_signed_stop_proof(prepared, monkeypatch, tmp_path):
    _, _, _, _, freeze_id = prepared
    acceptance = handoff.marker()['acceptance']
    receipt = dict(acceptance, version=1, freeze_id=freeze_id,
                   created_at=time.time()-1, services=SERVICES)
    monkeypatch.setattr(handoff, 'stopped_source_receipt', lambda: receipt)
    frozen = tmp_path / 'source-frozen.json'
    assert handoff.freeze_proof(frozen)['frozen']
    signed = frozen.read_bytes()
    altered = json.loads(signed)
    altered['target_id'] = str(uuid.uuid4())
    write_private(frozen, canonical(altered))
    with pytest.raises(migration.MigrationError, match='повреждено'):
        handoff.abort_target(frozen, None, tmp_path / 'no-receipt.json', source_receipt=True)
    assert handoff.marker()['phase'] == 'standby'
    write_private(frozen, signed)
    output = tmp_path / 'target-aborted.json'
    assert handoff.abort_target(frozen, None, output, source_receipt=True)['aborted']
    assert handoff.marker()['phase'] == 'aborted'
    assert json.loads(output.read_text())['freeze_id'] == freeze_id

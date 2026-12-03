import json
from pathlib import Path
import time
import uuid

import asyncssh
import pytest

from test_cascade_bootstrap import fresh, initialize
from app import cascade_bootstrap as cascade, cascade_wizard as wizard
from app.inventory import Inventory
from app.jobs import JobStore
from app.ssh import HostTrust, Target


@pytest.fixture
def console(fresh, monkeypatch):
    database, private = fresh
    initialize(fresh)
    monkeypatch.setenv('SERVER_VAULT_DIR', str(private / 'credentials'))
    monkeypatch.setenv('SERVER_VAULT_KEY_FILE', str(private / 'key/master.key'))
    monkeypatch.setenv('SERVER_TLS_DIR', str(private / 'tls'))
    monkeypatch.setenv('SERVER_TLS_PASSWORD_FILE', str(private / 'tls-password/key-password'))
    store = JobStore(database)
    monkeypatch.setattr(wizard, '_target', lambda title: Target('8.8.4.4',22,'root'))
    node = wizard._foreign_node(store)
    yield store, node, private
    store.close()


def report(store, node, *, stamp=None, addresses=None, privileged=True, containers=()):
    identifier = store.enqueue(node, 'inventory', request_id=str(uuid.uuid4()))
    value = {'public_ipv4': addresses or ['8.8.8.8','8.8.4.4','1.1.1.1'],
             'privileged': privileged, 'containers': list(containers)}
    store.conn.execute('INSERT INTO node_inventory_reports VALUES (?,?,?,?)',
                       (identifier,node,json.dumps(value),time.time() if stamp is None else stamp))
    store.conn.commit()
    return identifier


def test_foreign_and_local_identity_remain_fixed_when_console_resumes(console, monkeypatch):
    store, node, private = console
    state = cascade.load(store.conn)
    key = (private / 'key/master.key').read_bytes()
    monkeypatch.setattr(wizard, '_target', lambda title: pytest.fail('must retain the selected foreign node'))
    assert wizard._foreign_node(store) == node
    assert cascade.load(store.conn) == state
    monkeypatch.setattr(wizard, '_target', lambda title: Target('4.2.2.2',22,'root'))
    wizard._local_host(store, node)
    before = HostTrust(store.conn).get('local')
    monkeypatch.setattr(wizard, '_target', lambda title: pytest.fail('must retain the selected local SSH target'))
    wizard._local_host(store, node)
    assert HostTrust(store.conn).get('local') == before
    assert (private / 'key/master.key').read_bytes() == key
    assert cascade.blocked()


def test_single_host_cannot_be_both_sides_of_cascade(console):
    store, node, _ = console
    with pytest.raises(wizard.WizardError, match='разные'):
        wizard._local_host(store, node)
    assert HostTrust(store.conn).get('local') is None


def test_roles_are_atomic_and_reentry_never_replaces_exit(console, monkeypatch):
    store, node, _ = console
    identifier = report(store, node)
    answers = iter(['8.8.8.8','8.8.4.4','1.1.1.1','да'])
    monkeypatch.setattr('builtins.input', lambda prompt: next(answers))
    wizard._roles(store, node, identifier)
    expected = {'exit':'8.8.8.8','link_a':'8.8.4.4','link_b':'1.1.1.1'}
    assert dict(store.conn.execute('SELECT role,address FROM node_endpoints WHERE node_id=?',(node,))) == expected
    history = store.conn.execute('SELECT count(*) FROM endpoint_events').fetchone()[0]
    monkeypatch.setattr('builtins.input', lambda prompt: pytest.fail('must not ask to change established roles'))
    wizard._roles(store, node, identifier)
    assert store.conn.execute('SELECT count(*) FROM endpoint_events').fetchone()[0] == history


@pytest.mark.parametrize('answers', [
    ['8.8.8.8','8.8.8.8'],
    ['9.9.9.9'],
    ['8.8.8.8','8.8.4.4','1.1.1.1','нет'],
    ['8.8.8.8; echo unsafe'],
])
def test_invalid_or_cancelled_role_selection_never_partially_assigns(console, monkeypatch, answers):
    store, node, _ = console
    identifier = report(store,node)
    values = iter(answers)
    monkeypatch.setattr('builtins.input', lambda prompt: next(values))
    with pytest.raises(wizard.WizardError):
        wizard._roles(store,node,identifier)
    assert store.conn.execute('SELECT count(*) FROM node_endpoints').fetchone()[0] == 0


@pytest.mark.parametrize('parameters,message', [
    ({'stamp':0},'свежая'),
    ({'addresses':['8.8.8.8','8.8.4.4']},'три разных'),
    ({'addresses':['8.8.8.8','8.8.4.4','10.0.0.1']},'три разных'),
    ({'privileged':False},'root'),
    ({'containers':[{'names':'ac-vless-a'}]},'перенос контроллера'),
])
def test_unverified_inventory_and_existing_foreign_channels_are_not_overwritten(console, parameters, message):
    store, node, _ = console
    identifier = report(store,node,**parameters)
    with pytest.raises(wizard.WizardError, match=message):
        wizard._roles(store,node,identifier)
    assert store.conn.execute('SELECT count(*) FROM node_endpoints').fetchone()[0] == 0
    assert store.conn.execute('SELECT count(*) FROM vless_gateways').fetchone()[0] == 0


def test_ssh_secret_prompts_never_print_key_passphrase_password_or_sudo(monkeypatch, tmp_path, capsys):
    key = tmp_path / 'key'
    private = asyncssh.generate_private_key('ssh-ed25519').export_private_key().decode()
    key.write_text(private)
    key.chmod(0o600)
    values = iter(['2',str(key)])
    hidden = iter(['private-key-passphrase','private-sudo-password'])
    monkeypatch.setattr('builtins.input',lambda prompt: next(values))
    monkeypatch.setattr('getpass.getpass',lambda prompt: next(hidden))
    credentials = wizard._credentials(Target('8.8.4.4',22,'admin'))
    assert credentials == {'private_key':private,'passphrase':'private-key-passphrase','sudo_password':'private-sudo-password'}
    printed = capsys.readouterr().out
    assert private not in printed and 'private-key-passphrase' not in printed and 'private-sudo-password' not in printed
    key.chmod(0o644)
    values = iter(['2',str(key)])
    with pytest.raises(Exception):
        wizard._credentials(Target('8.8.4.4',22,'root'))
    assert private not in capsys.readouterr().out


def test_completed_ssh_stage_reuses_job_and_removes_temporary_credentials(console, monkeypatch, capsys):
    from app.server_inventory import configured_vault
    store, node, _ = console
    secret = 'private-ssh-password'
    monkeypatch.setattr('builtins.input',lambda prompt:'1')
    monkeypatch.setattr('getpass.getpass',lambda prompt:secret)
    def wait(store, identifier):
        store.conn.execute("UPDATE server_jobs SET state='succeeded' WHERE id=?",(identifier,))
        store.conn.commit()
    monkeypatch.setattr('app.target_wizard.wait',wait)
    identifier = wizard._ssh_stage(store,'inventory_foreign','Inventory',node,cache={},inventory=True)
    params = json.loads(store.get(identifier)['parameters'])
    assert not configured_vault()._path(params['credential_ref']).exists()
    monkeypatch.setattr('getpass.getpass',lambda prompt:pytest.fail('completed jobs must not request secrets again'))
    assert wizard._ssh_stage(store,'inventory_foreign','Inventory',node,cache={},inventory=True) == identifier
    assert secret not in capsys.readouterr().out
    assert secret not in json.dumps(store.get(identifier))


def test_interrupted_inventory_can_resume_then_refresh_before_roles(console, monkeypatch):
    from app.server_inventory import configured_vault
    store, node, _ = console
    monkeypatch.setattr('builtins.input',lambda prompt:'1')
    monkeypatch.setattr('getpass.getpass',lambda prompt:'private-password')
    def interrupt(*args):
        raise KeyboardInterrupt()
    monkeypatch.setattr('app.target_wizard.wait',interrupt)
    with pytest.raises(KeyboardInterrupt):
        wizard._ssh_stage(store,'inventory_foreign','Inventory',node,cache={},inventory=True)
    original = cascade.status(store.conn)['jobs'][0]['id']
    reference = json.loads(store.get(original)['parameters'])['credential_ref']
    assert configured_vault()._path(reference).exists()
    def complete(store, identifier):
        store.conn.execute("UPDATE server_jobs SET state='succeeded' WHERE id=?",(identifier,))
        store.conn.commit()
    monkeypatch.setattr('app.target_wizard.wait',complete)
    assert wizard._ssh_stage(store,'inventory_foreign','Inventory',node,cache={},inventory=True) == original
    assert not configured_vault()._path(reference).exists()
    renewed = wizard._ssh_stage(store,'inventory_foreign','Inventory',node,cache={},inventory=True,refresh=True)
    assert renewed != original
    assert cascade.status(store.conn)['jobs'][-1]['attempt'] == 2
    assert len({job['stage'] for job in cascade.status(store.conn)['jobs']}) == 1


def test_public_status_exposes_only_phase_and_job_progress(console):
    store, _, private = console
    status = wizard._status(store.conn)
    assert status == {'phase':'configuring','jobs':[]}
    assert str(private) not in json.dumps(status)
    assert 'controller.example.com' not in json.dumps(status)


def test_configure_sequences_existing_job_apis_and_stays_blocked(console, monkeypatch):
    store, node, _ = console
    calls = []
    monkeypatch.setattr(wizard,'_ssh_stage',lambda store,stage,*args,**kwargs: calls.append(stage) or 'inventory-id')
    monkeypatch.setattr(wizard,'_take_over',lambda *args: calls.append('take_over') or False)
    monkeypatch.setattr(wizard,'_roles',lambda *args, **kwargs: calls.append('roles'))
    monkeypatch.setattr(wizard,'_local_host',lambda *args: calls.append('local_target'))
    monkeypatch.setattr(wizard,'_run_stage',lambda store,stage,*args,**kwargs: calls.append(stage) or stage)
    monkeypatch.setattr(cascade,'mark_ready',lambda conn,proof: calls.append(('ready',proof)))
    wizard.configure(store)
    assert calls == ['inventory_foreign','take_over','roles','setup_foreign','local_target','setup_local','vless','policy','agent',('ready',{})]
    assert cascade.blocked()


def _trusted_host(store, node):
    trust = HostTrust(store.conn)
    revision = trust.get(node)['revision']
    fingerprint = trust.observe(node, asyncssh.generate_private_key('ssh-ed25519'), expected_revision=revision)
    trust.approve(node, fingerprint, expected_revision=revision)
    return trust.get(node)


def test_edit_foreign_ssh_cancels_only_own_inventory_and_preserves_identity(console, monkeypatch):
    store, node, private = console
    previous = _trusted_host(store, node)
    own = cascade.enqueue_stage(store,'inventory_foreign',lambda: store.enqueue(node,'inventory',request_id=str(uuid.uuid4())))
    unrelated = store.enqueue(node,'inventory',request_id=str(uuid.uuid4()))
    store.conn.execute("UPDATE server_jobs SET state='waiting',step='verify_host_key' WHERE id=?",(own,))
    store.conn.commit()
    key = (private / 'key/master.key').read_bytes()
    def target(title):
        assert not store.conn.in_transaction, 'Interactive input must not hold a worker database lock'
        return Target('9.9.9.9',2222,'admin')
    monkeypatch.setattr(wizard,'_target',target)
    wizard._edit_ssh(store,'foreign')
    current = HostTrust(store.conn).get(node)
    assert (current['address'],current['port'],current['username']) == ('9.9.9.9',2222,'admin')
    assert current['revision'] == previous['revision']+1
    assert current['trusted_key'] is None and current['candidate_key'] is None
    assert store.get(own)['state'] == 'cancelled'
    assert store.get(unrelated)['state'] == 'queued'
    assert cascade.load(store.conn)['foreign_node'] == node
    assert (private / 'key/master.key').read_bytes() == key
    assert cascade.status(store.conn)['jobs'][0]['id'] == own
    new = cascade.enqueue_stage(store,'inventory_foreign',lambda: store.enqueue(node,'inventory',request_id=str(uuid.uuid4())))
    assert new != own


def test_edit_local_ssh_before_bootstrap_preserves_pending_service_key(console, monkeypatch):
    from app.node_setup import enqueue_setup
    from app.server_inventory import configured_vault
    store, node, private = console
    HostTrust(store.conn).configure('local',Target('4.2.2.2',22,'root'))
    previous = _trusted_host(store,'local')
    vault = configured_vault()
    bootstrap = vault.put('local','ssh_bootstrap',{'password':'old-password'})
    service_key = vault.put('local','ssh_service',{'private_key':'unchanged-service-key'},ttl=None)
    identifier = cascade.enqueue_stage(store,'setup_local',lambda: enqueue_setup(store,'local',bootstrap,request_id=str(uuid.uuid4())))
    with store.conn:
        store.conn.execute("UPDATE server_jobs SET state='waiting',step='approve_setup' WHERE id=?",(identifier,))
        store.conn.execute("INSERT INTO node_services VALUES (?,?,'pending',NULL,?)",('local',service_key,time.time()))
    monkeypatch.setattr(wizard,'_target',lambda title:Target('4.4.4.4',2222,'operator'))
    wizard._edit_ssh(store,'local')
    current = HostTrust(store.conn).get('local')
    assert (current['address'],current['port'],current['username']) == ('4.4.4.4',2222,'operator')
    assert current['revision'] == previous['revision']+1 and current['trusted_key'] is None
    assert store.get(identifier)['state'] == 'cancelled'
    assert vault.get(service_key,node_id='local',purpose='ssh_service') == {'private_key':'unchanged-service-key'}
    assert store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local'").fetchone()[0] == service_key
    assert cascade.load(store.conn)['foreign_node'] == node


@pytest.mark.parametrize('side,blocker', [
    ('foreign','roles'),
    ('foreign','setup'),
    ('local','install_executor'),
    ('local','verify_service_access'),
    ('local','ready'),
])
def test_edit_ssh_refuses_after_potential_remote_mutation(console, monkeypatch, side, blocker):
    store, node, _ = console
    if side == 'local':
        HostTrust(store.conn).configure('local',Target('4.2.2.2',22,'root'))
    selected = node if side == 'foreign' else 'local'
    before = HostTrust(store.conn).get(selected)
    if blocker == 'roles':
        Inventory(store.conn).assign_endpoint(node,'exit','8.8.8.8',reason='already selected')
    elif blocker == 'ready':
        with store.conn:
            store.conn.execute("INSERT INTO node_services VALUES (?,?,'ready','installed',?)",('local',str(uuid.uuid4()),time.time()))
    else:
        identifier = cascade.enqueue_stage(store,'setup_foreign' if side == 'foreign' else 'setup_local',
                                           lambda:store.enqueue(selected,'bootstrap',request_id=str(uuid.uuid4())))
        with store.conn:
            store.conn.execute("UPDATE server_jobs SET state='failed',step=? WHERE id=?",('verify_host_key' if blocker == 'setup' else blocker,identifier))
    monkeypatch.setattr(wizard,'_target',lambda title:pytest.fail('Unsafe retarget must be refused before requesting input'))
    with pytest.raises(wizard.WizardError,match='Настройка могла изменить'):
        wizard._edit_ssh(store,side)
    assert HostTrust(store.conn).get(selected) == before


def test_edit_does_not_cancel_running_inventory_or_delete_its_credentials(console, monkeypatch):
    from app.server_inventory import configured_vault, enqueue_inventory
    store, node, _ = console
    vault = configured_vault()
    reference = vault.put(node,'ssh_bootstrap',{'password':'active-bootstrap-password'})
    identifier = cascade.enqueue_stage(store,'inventory_foreign',lambda:enqueue_inventory(store,node,reference,request_id=str(uuid.uuid4())))
    assert store.claim()['id'] == identifier
    before = HostTrust(store.conn).get(node)
    monkeypatch.setattr(wizard,'_target',lambda title:pytest.fail('Running work must be checked before input'))
    with pytest.raises(wizard.WizardError,match='выполняется задача'):
        wizard._edit_ssh(store,'foreign')
    assert HostTrust(store.conn).get(node) == before
    assert store.get(identifier)['state'] == 'running'
    assert vault.get(reference,node_id=node,purpose='ssh_bootstrap')['password'] == 'active-bootstrap-password'


def test_edit_rechecks_target_revision_after_interactive_input(console, monkeypatch):
    store, node, _ = console
    previous = HostTrust(store.conn).get(node)
    def concurrent_change(title):
        assert not store.conn.in_transaction
        HostTrust(store.conn).configure(node,Target('1.0.0.1',22,'root'),expected_revision=previous['revision'])
        return Target('9.9.9.9',22,'root')
    monkeypatch.setattr(wizard,'_target',concurrent_change)
    with pytest.raises(wizard.WizardError,match='изменились во время ввода'):
        wizard._edit_ssh(store,'foreign')
    assert HostTrust(store.conn).get(node)['address'] == '1.0.0.1'



def test_take_over_shows_previous_components_and_needs_consent(console, monkeypatch, capsys):
    import app.node_release as release
    store, node, _ = console
    plan = {'items': [{'kind': 'container', 'name': 'ac-vless-a'}, {'kind': 'final', 'name': 'helper'},
                      {'kind': 'image', 'name': 'sing-box'}],
            'skipped': [{'kind': 'container', 'name': 'gosha-db-1'}], 'token': 't' * 16}
    seen = []

    def released(conn, node_id, credentials, confirm):
        seen.append((node_id, credentials))
        if not confirm(plan):
            raise release.ReleaseDeclined()
        return {'complete': True}
    monkeypatch.setattr(release, 'release_previous', released)
    cache = {node: {'password': 'p'}}
    monkeypatch.setattr('builtins.input', lambda prompt: 'да')
    assert wizard._take_over(store, node, cache) is True
    out = capsys.readouterr().out
    assert 'контейнер: ac-vless-a' in out and 'не наше, останется: gosha-db-1' in out
    assert 'helper' not in out and 'sing-box' not in out
    assert seen == [(node, {'password': 'p'})]
    monkeypatch.setattr('builtins.input', lambda prompt: 'нет')
    with pytest.raises(wizard.WizardError, match='отменена'):
        wizard._take_over(store, node, cache)


def test_take_over_skipped_for_own_links_and_container_check_relaxed(console, monkeypatch):
    import app.node_release as release
    store, node, _ = console
    monkeypatch.setattr(release, 'release_previous', lambda *args: None)
    assert wizard._take_over(store, node, {node: {}}) is False
    identifier = report(store, node, containers=[{'names': 'ac-vless-a'}])
    with pytest.raises(wizard.WizardError, match='управляемые каналы'):
        wizard._roles(store, node, identifier)
    answers = iter(['8.8.8.8', '8.8.4.4', '1.1.1.1', 'да'])
    monkeypatch.setattr('builtins.input', lambda prompt: next(answers))
    wizard._roles(store, node, identifier, taken_over=True)
    assert store.conn.execute('SELECT count(*) FROM node_endpoints WHERE node_id=?', (node,)).fetchone()[0] == 3

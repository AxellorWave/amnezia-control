"""Unattended target preparation accepts only fingerprints verified by the operator."""
import pytest

from app import target_wizard


class Store:
    def __init__(self, steps):
        self.steps = list(steps)
        self.cancelled = []

    def get(self, identifier):
        state, step = self.steps[0]
        if len(self.steps) > 1:
            self.steps.pop(0)
        return {'state': state, 'step': step, 'progress': 10, 'error_code': None}

    def cancel(self, identifier):
        self.cancelled.append(identifier)
        self.steps = [('cancelled', 'cancelled')]


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    approved = []
    monkeypatch.setattr(target_wizard.time, 'sleep', lambda _: None)
    monkeypatch.setattr(target_wizard, 'approval_details', lambda store, i: {
        'username': 'root', 'address': '1.2.3.4', 'port': 22, 'fingerprint': 'SHA256:good', 'confirmation': 'c'})
    monkeypatch.setattr(target_wizard, 'approve_inventory', lambda store, i, c: approved.append(('key', c)))
    monkeypatch.setattr(target_wizard, 'preview_details', lambda store, i: {
        'os': 'ubuntu', 'architecture': 'x86_64', 'missing_packages': [], 'confirmation': 'p'})
    monkeypatch.setattr(target_wizard, 'approve_setup', lambda store, i, c: approved.append(('plan', c)))
    monkeypatch.setattr('builtins.input', lambda *_: pytest.fail('unattended run must not prompt'))
    return approved


def test_verified_fingerprint_and_plan_need_no_prompts(fakes):
    store = Store([('waiting', 'verify_host_key'), ('waiting', 'approve_setup'), ('succeeded', 'done')])
    target_wizard.wait(store, 'job', fingerprints=('SHA256:other', 'SHA256:good'), approve_plan=True)
    assert fakes == [('key', 'c'), ('plan', 'p')]


def test_unverified_fingerprint_cancels_without_trusting(fakes):
    store = Store([('waiting', 'verify_host_key')])
    with pytest.raises(ValueError, match='не совпал'):
        target_wizard.wait(store, 'job', fingerprints=('SHA256:other',), approve_plan=True)
    assert store.cancelled == ['job'] and fakes == []


def test_interactive_mode_still_asks(monkeypatch, fakes):
    monkeypatch.setattr('builtins.input', lambda *_: 'SHA256:good')
    store = Store([('waiting', 'verify_host_key'), ('succeeded', 'done')])
    target_wizard.wait(store, 'job')
    assert fakes == [('key', 'c')]


def test_update_node_always_deletes_bootstrap_credentials(monkeypatch, tmp_path):
    from types import SimpleNamespace
    events = []

    class Vault:
        def put(self, node, purpose, credentials):
            events.append(('put', node, purpose, sorted(credentials)))
            return 'ref'

        def delete(self, reference):
            events.append(('delete', reference))

    class Trust:
        def __init__(self, conn): pass
        def get(self, node): return {'address': '1.2.3.4'}

    key = tmp_path / 'key'
    key.write_text('PRIVATE')
    key.chmod(0o600)
    monkeypatch.setattr(target_wizard, 'HostTrust', Trust)
    monkeypatch.setattr(target_wizard, 'configured_vault', Vault)
    monkeypatch.setattr(target_wizard, 'enqueue_setup', lambda store, node, ref, request_id, adopt: events.append(('job', node, adopt)) or 'job')

    def failing_wait(*args, **kwargs):
        raise ValueError('stopped')
    monkeypatch.setattr(target_wizard, 'wait', failing_wait)
    args = SimpleNamespace(node='local', password=False, key_file=str(key), trusted_fingerprint=None, approve_plan=True)
    with pytest.raises(ValueError):
        target_wizard.update_node(SimpleNamespace(conn=None), args)
    assert events == [('put', 'local', 'ssh_bootstrap', ['private_key']), ('job', 'local', True), ('delete', 'ref')]

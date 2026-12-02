import os
import uuid

import pytest

from app.vault import SecretUnavailable, SecretVault, create_key


@pytest.fixture
def vault(tmp_path):
    key = tmp_path / "key" / "master.key"
    create_key(key)
    clock = [1000]
    vault = SecretVault(tmp_path / "credentials", key, clock=lambda: clock[0])
    return vault, key, clock


def test_ciphertext_owner_binding_and_reopen(vault):
    store, key, _ = vault
    reference = store.put("node-a", "ssh_bootstrap", {"password": "never-in-plaintext"})
    path = store.directory / (reference + ".enc")
    assert b"never-in-plaintext" not in path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600
    reopened = SecretVault(store.directory, key, clock=lambda: 1000)
    assert reopened.get(reference, node_id="node-a", purpose="ssh_bootstrap") == {
        "password": "never-in-plaintext"}
    for node, purpose in (("node-b", "ssh_bootstrap"), ("node-a", "ssh_service")):
        with pytest.raises(SecretUnavailable):
            reopened.get(reference, node_id=node, purpose=purpose)


def test_expiration_and_purge(vault):
    store, _, clock = vault
    reference = store.put("node", "ssh_bootstrap", {"password": "secret"}, ttl=10)
    second = store.put("node", "ssh_bootstrap", {"password": "other"}, ttl=20)
    clock[0] += 11
    with pytest.raises(SecretUnavailable, match="expired"):
        store.get(reference, node_id="node", purpose="ssh_bootstrap")
    assert not store._path(reference).exists()
    clock[0] += 10
    assert store.purge_expired() == 1
    assert not store._path(second).exists()


def test_key_is_not_overwritten_and_wrong_key_fails(vault, tmp_path):
    store, key, _ = vault
    original = key.read_bytes()
    with pytest.raises(FileExistsError):
        create_key(key)
    assert key.read_bytes() == original
    reference = store.put("node", "ssh_service", {"private_key": "test-key"}, ttl=None)
    other = tmp_path / "other-key" / "master.key"
    create_key(other)
    wrong = SecretVault(store.directory, other)
    with pytest.raises(SecretUnavailable, match="verified"):
        wrong.get(reference, node_id="node", purpose="ssh_service")


def test_tampering_and_swapped_records_rejected(vault):
    store, _, _ = vault
    first = store.put("node", "ssh_bootstrap", {"password": "first"})
    second = store.put("node", "ssh_bootstrap", {"password": "second"})
    # Test corruption is written through the normal atomic ciphertext writer.
    store._write(store._path(first), store._path(second).read_bytes())
    with pytest.raises(SecretUnavailable, match="identity"):
        store.get(first, node_id="node", purpose="ssh_bootstrap")
    store._write(store._path(second), b"corrupt")
    with pytest.raises(SecretUnavailable):
        store.get(second, node_id="node", purpose="ssh_bootstrap")


def test_unsafe_permissions_symlinks_and_backup_roots_rejected(vault, tmp_path):
    store, key, _ = vault
    key.chmod(0o644)
    with pytest.raises(SecretUnavailable, match="mode"):
        SecretVault(store.directory, key)
    key.chmod(0o600)
    link = tmp_path / "key-link"
    link.symlink_to(key)
    with pytest.raises(SecretUnavailable, match="symlink"):
        SecretVault(store.directory, link)
    with pytest.raises(SecretUnavailable, match="backup"):
        SecretVault(store.directory, key, forbidden_roots=[tmp_path])
    store.directory.chmod(0o755)
    with pytest.raises(SecretUnavailable, match="0700"):
        SecretVault(store.directory, key)


def test_record_symlink_and_hardlink_rejected(vault, tmp_path):
    store, _, _ = vault
    reference = store.put("node", "ssh_bootstrap", {"password": "secret"})
    path = store._path(reference)
    os.link(path, tmp_path / "hardlink")
    with pytest.raises(SecretUnavailable):
        store.get(reference, node_id="node", purpose="ssh_bootstrap")
    other = str(uuid.uuid4())
    store._path(other).symlink_to(path)
    with pytest.raises(SecretUnavailable):
        store.get(other, node_id="node", purpose="ssh_bootstrap")


def test_invalid_credential_inputs(vault):
    store, _, _ = vault
    for credentials in ({}, {"password": "a", "private_key": "b"},
                        {"password": "a", "passphrase": "b"}, {"shell": "command"},
                        {"password": "a", "sudo_password": "first\nsecond"}):
        with pytest.raises(ValueError):
            store.put("node", "ssh_bootstrap", credentials)
    with pytest.raises(ValueError):
        store.put("node", "ssh_bootstrap", {"password": "a"}, ttl=None)
    with pytest.raises(SecretUnavailable):
        store.get("../../escape", node_id="node", purpose="ssh_bootstrap")

"""Inventory migration and protected endpoint invariants, without network access."""
import sqlite3

import pytest

from app.inventory import Inventory, LOCAL_NODE, migrate


@pytest.fixture
def conn():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE protocols (id TEXT PRIMARY KEY, origin TEXT, container TEXT, settings TEXT)")
    db.execute("INSERT INTO protocols VALUES ('awg', 'amnezia', 'existing-awg', 'private settings')")
    db.commit()
    migrate(db)
    yield db
    db.close()


def test_legacy_migration_preserves_settings_and_is_idempotent(conn):
    assert conn.execute("SELECT kind, is_local FROM nodes").fetchall() == [("legacy", 1)]
    assert conn.execute("SELECT node_id, protocol, container FROM node_protocols").fetchall() == [
        (LOCAL_NODE, "awg", "existing-awg")]
    assert conn.execute("SELECT settings FROM protocols").fetchone()[0] == "private settings"
    conn.execute("UPDATE node_protocols SET container='new-observation'")
    migrate(conn)
    assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
    assert conn.execute("SELECT container FROM node_protocols").fetchone()[0] == "new-observation"


def test_node_retry_and_protocol_inventory(conn):
    inventory = Inventory(conn)
    node = inventory.add_foreign_node("Foreign")
    assert inventory.add_foreign_node("Foreign", node_id=node) == node
    with pytest.raises(ValueError):
        inventory.add_foreign_node("Other", node_id=node)
    inventory.record_protocol(node, "awg", origin="adopted", container="service-awg")
    inventory.record_protocol(node, "awg", origin="adopted", container="service-awg",
                              observed_version="observed-version")
    assert conn.execute("SELECT observed_version FROM node_protocols WHERE node_id=?",
                        (node,)).fetchone()[0] == "observed-version"


def test_exit_protection_and_no_role_alias(conn):
    inventory = Inventory(conn)
    node = inventory.add_foreign_node("Foreign")
    endpoint = inventory.assign_endpoint(node, "exit", "8.8.8.8", reason="initial assignment")
    assert endpoint["state"] == "candidate"
    assert inventory.assign_endpoint(node, "exit", "8.8.8.8", reason="retry") == endpoint
    with pytest.raises(ValueError, match="protected"):
        inventory.assign_endpoint(node, "exit", "1.1.1.1", reason="automatic rotation")
    with pytest.raises(sqlite3.IntegrityError):
        inventory.assign_endpoint(node, "link_a", "8.8.8.8", reason="alias EXIT")
    for statement in (
        "UPDATE node_endpoints SET address='1.1.1.1' WHERE role='exit'",
        "UPDATE node_endpoints SET role='link_a' WHERE role='exit'",
        "DELETE FROM node_endpoints WHERE role='exit'",
        "INSERT OR REPLACE INTO node_endpoints VALUES "
        f"('{node}', 'exit', '1.1.1.1', 'candidate', 1, 'now')",
        "UPDATE nodes SET kind='ingress' WHERE kind='foreign'",
        "DELETE FROM nodes WHERE kind='foreign'",
        f"INSERT OR REPLACE INTO nodes VALUES ('{node}', 'replaced', 'ingress', 0, 'now')",
    ):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(statement)
    assert conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0] == 1


def test_link_replacement_requires_revision_and_preserves_history(conn):
    inventory = Inventory(conn)
    node = inventory.add_foreign_node("Foreign")
    inventory.assign_endpoint(node, "link_a", "8.8.4.4", reason="initial")
    conn.execute("UPDATE node_endpoints SET state='ready'")
    with pytest.raises(ValueError, match="refresh"):
        inventory.assign_endpoint(node, "link_a", "1.0.0.1", reason="stale replacement")
    replacement = inventory.assign_endpoint(node, "link_a", "1.0.0.1", reason="provider replacement",
                                             expected_revision=1)
    assert replacement["revision"] == 2 and replacement["state"] == "candidate"
    assert conn.execute("SELECT old_address, new_address FROM endpoint_events ORDER BY id").fetchall() == [
        (None, "8.8.4.4"), ("8.8.4.4", "1.0.0.1")]


@pytest.mark.parametrize("address", ["::1", "2606:4700:4700::1111", "10.0.0.1", "127.0.0.1",
                                    "224.0.0.1", "0.0.0.0", "example.com", "8.8.8.8/32"])
def test_endpoint_validation(conn, address):
    inventory = Inventory(conn)
    node = inventory.add_foreign_node("Foreign")
    with pytest.raises(ValueError):
        inventory.assign_endpoint(node, "link_a", address, reason="test")
    assert conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0] == 0


def test_endpoints_cannot_belong_to_local_or_missing_node(conn):
    inventory = Inventory(conn)
    for node in (LOCAL_NODE, "missing"):
        with pytest.raises(sqlite3.IntegrityError):
            inventory.assign_endpoint(node, "link_a", "8.8.4.4", reason="invalid owner")


def test_migration_rollback_and_future_version(conn):
    conn.execute("INSERT INTO inventory_migrations VALUES (99, 'future')")
    with pytest.raises(RuntimeError, match="newer"):
        migrate(conn)
    # No enclosing work is committed or discarded by the migration savepoint.
    assert conn.in_transaction
    assert conn.execute("SELECT COUNT(*) FROM inventory_migrations").fetchone()[0] == 2


def test_legacy_protocol_changes_stay_in_sync(conn):
    conn.execute("INSERT INTO protocols VALUES ('xray', 'bot', 'xray-container', 'secret')")
    conn.execute("UPDATE protocols SET container='updated-container' WHERE id='xray'")
    assert conn.execute("SELECT container FROM node_protocols WHERE protocol='xray'").fetchone()[0] == (
        "updated-container")
    conn.execute("INSERT OR REPLACE INTO protocols VALUES ('xray', 'bot', 'restored', 'same secret')")
    assert conn.execute("SELECT container FROM node_protocols WHERE protocol='xray'").fetchone()[0] == "restored"
    conn.execute("DELETE FROM protocols WHERE id='xray'")
    assert conn.execute("SELECT 1 FROM node_protocols WHERE protocol='xray'").fetchone() is None


def test_failed_migration_rolls_back_schema():
    with sqlite3.connect(":memory:") as conn:
        # A missing legacy table must not leave a half-installed inventory.
        with pytest.raises(sqlite3.OperationalError):
            migrate(conn)
        assert conn.execute("SELECT name FROM sqlite_master WHERE name='nodes'").fetchone() is None


def test_inventory_survives_reopen(tmp_path):
    path = tmp_path / "inventory.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
    migrate(conn)
    inventory = Inventory(conn)
    node = inventory.add_foreign_node("Foreign")
    inventory.assign_endpoint(node, "link_b", "1.1.1.1", reason="initial")
    conn.close()
    with sqlite3.connect(path) as reopened:
        migrate(reopened)
        assert Inventory(reopened).endpoint(node, "link_b")["address"] == "1.1.1.1"
        assert reopened.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0] == 1

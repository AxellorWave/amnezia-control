"""Persistent node inventory. This module never changes the host network.

Legacy protocol settings remain in ``protocols``; node inventory records their
ownership without copying credentials. Endpoint readiness is supplied by later
path checks, never inferred from the presence of an address.
"""
import ipaddress
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone


LOCAL_NODE = "local"
ROLES = ("exit", "link_a", "link_b")
# Address modes of a foreign node, chosen once by the administrator:
#   three: EXIT, LINK-A and LINK-B on three different IPv4 (reserve link, protected EXIT);
#   two:   EXIT and LINK-A on two different IPv4 (one link, no reserve);
#   one:   a single IPv4 is both EXIT and LINK-A (shared, no reserve).
# Nodes without a stored mode were set up before modes existed and use three.
ADDRESS_MODES = ("three", "two", "one")
MODE_ROLES = {"three": ("exit", "link_a", "link_b"), "two": ("exit", "link_a"), "one": ("exit",)}


def link_roles(mode: str) -> tuple:
    """LINK roles that carry traffic in an address mode."""
    if mode not in ADDRESS_MODES:
        raise ValueError("unknown address mode")
    return ("link_a", "link_b") if mode == "three" else ("link_a",)


def mode_for(selected: dict) -> str:
    """The address mode implied by role assignments; refuses address reuse."""
    roles = set(selected)
    values = list(selected.values())
    if roles == {"exit", "link_a", "link_b"} and len(set(values)) == 3:
        return "three"
    if roles == {"exit", "link_a"} and len(set(values)) == 2:
        return "two"
    if roles == {"exit", "link_a"} and selected["exit"] == selected["link_a"]:
        return "one"
    raise ValueError("unsupported role assignment")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _transaction(conn):
    # A savepoint also works when called inside the existing database migration.
    name = "inventory_" + uuid.uuid4().hex
    conn.execute(f"SAVEPOINT {name}")
    try:
        yield
    except BaseException:
        conn.execute(f"ROLLBACK TO {name}")
        conn.execute(f"RELEASE {name}")
        raise
    else:
        conn.execute(f"RELEASE {name}")


def _migrate_initial(conn: sqlite3.Connection):
    """Apply inventory migrations once, without reimporting stale snapshots."""
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS inventory_migrations (
            version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)""")
        versions = {r[0] for r in conn.execute("SELECT version FROM inventory_migrations")}
        if versions - {1, 2}:
            raise RuntimeError("inventory schema is newer than this application")
        if 1 in versions:
            return
        statements = (
            """CREATE TABLE nodes (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 100),
                kind TEXT NOT NULL CHECK(kind IN ('legacy', 'ingress', 'foreign')),
                is_local INTEGER NOT NULL DEFAULT 0 CHECK(is_local IN (0, 1)),
                created_at TEXT NOT NULL,
                CHECK(is_local=0 OR kind IN ('legacy', 'ingress')))""",
            "CREATE UNIQUE INDEX one_local_node ON nodes(is_local) WHERE is_local=1",
            """CREATE TABLE node_protocols (
                node_id TEXT NOT NULL REFERENCES nodes(id),
                protocol TEXT NOT NULL CHECK(protocol IN ('awg', 'xray', 'hy2')),
                origin TEXT, container TEXT, observed_version TEXT,
                observed_at TEXT,
                PRIMARY KEY(node_id, protocol))""",
            """CREATE TABLE node_endpoints (
                node_id TEXT NOT NULL REFERENCES nodes(id),
                role TEXT NOT NULL CHECK(role IN ('exit', 'link_a', 'link_b')),
                address TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'candidate'
                    CHECK(state IN ('candidate', 'ready', 'failed')),
                revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
                updated_at TEXT NOT NULL,
                PRIMARY KEY(node_id, role), UNIQUE(node_id, address))""",
            """CREATE TABLE endpoint_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL REFERENCES nodes(id),
                role TEXT NOT NULL CHECK(role IN ('exit', 'link_a', 'link_b')),
                old_address TEXT, new_address TEXT NOT NULL,
                revision INTEGER NOT NULL, created_at TEXT NOT NULL,
                reason TEXT NOT NULL)""",
            """CREATE TRIGGER endpoint_foreign_node BEFORE INSERT ON node_endpoints
                WHEN NOT EXISTS (SELECT 1 FROM nodes
                    WHERE id=NEW.node_id AND kind='foreign')
                BEGIN SELECT RAISE(ABORT, 'endpoint requires a foreign node'); END""",
            """CREATE TRIGGER endpoint_identity BEFORE UPDATE ON node_endpoints
                WHEN NEW.node_id<>OLD.node_id OR NEW.role<>OLD.role
                BEGIN SELECT RAISE(ABORT, 'endpoint identity is immutable'); END""",
            """CREATE TRIGGER protect_exit_address BEFORE UPDATE ON node_endpoints
                WHEN OLD.role='exit' AND NEW.address<>OLD.address
                BEGIN SELECT RAISE(ABORT, 'EXIT address is protected'); END""",
            """CREATE TRIGGER protect_exit_delete BEFORE DELETE ON node_endpoints
                WHEN OLD.role='exit'
                BEGIN SELECT RAISE(ABORT, 'EXIT address is protected'); END""",
            """CREATE TRIGGER protect_exit_replace BEFORE INSERT ON node_endpoints
                WHEN NEW.role='exit' AND EXISTS (SELECT 1 FROM node_endpoints
                    WHERE node_id=NEW.node_id AND role='exit')
                BEGIN SELECT RAISE(ABORT, 'EXIT address is protected'); END""",
            """CREATE TRIGGER protect_node_kind BEFORE UPDATE OF kind ON nodes
                WHEN NEW.kind<>'foreign' AND EXISTS
                    (SELECT 1 FROM node_endpoints WHERE node_id=OLD.id)
                BEGIN SELECT RAISE(ABORT, 'foreign node has assigned endpoints'); END""",
            """CREATE TRIGGER protect_node_delete BEFORE DELETE ON nodes
                WHEN OLD.is_local=1 OR EXISTS
                    (SELECT 1 FROM node_endpoints WHERE node_id=OLD.id)
                    OR EXISTS (SELECT 1 FROM node_protocols WHERE node_id=OLD.id)
                    OR EXISTS (SELECT 1 FROM endpoint_events WHERE node_id=OLD.id)
                BEGIN SELECT RAISE(ABORT, 'node is still in use'); END""",
            """CREATE TRIGGER protect_node_replace BEFORE INSERT ON nodes
                WHEN EXISTS (SELECT 1 FROM nodes WHERE id=NEW.id)
                BEGIN SELECT RAISE(ABORT, 'node identity already exists'); END""",
            """CREATE TRIGGER protocol_owner BEFORE INSERT ON node_protocols
                WHEN NOT EXISTS (SELECT 1 FROM nodes WHERE id=NEW.node_id)
                BEGIN SELECT RAISE(ABORT, 'unknown protocol owner'); END""",
            """CREATE TRIGGER protocol_owner_update BEFORE UPDATE OF node_id ON node_protocols
                WHEN NOT EXISTS (SELECT 1 FROM nodes WHERE id=NEW.node_id)
                BEGIN SELECT RAISE(ABORT, 'unknown protocol owner'); END""",
            """CREATE TRIGGER legacy_protocol_insert AFTER INSERT ON protocols
                WHEN NEW.id IN ('awg', 'xray', 'hy2')
                BEGIN INSERT INTO node_protocols (node_id, protocol, origin, container)
                    VALUES ('local', NEW.id, NEW.origin, NEW.container)
                    ON CONFLICT(node_id, protocol) DO UPDATE SET
                    origin=excluded.origin, container=excluded.container;
                END""",
            """CREATE TRIGGER legacy_protocol_update AFTER UPDATE ON protocols
                WHEN NEW.id IN ('awg', 'xray', 'hy2')
                BEGIN INSERT INTO node_protocols (node_id, protocol, origin, container)
                    VALUES ('local', NEW.id, NEW.origin, NEW.container)
                    ON CONFLICT(node_id, protocol) DO UPDATE SET
                    origin=excluded.origin, container=excluded.container;
                END""",
            """CREATE TRIGGER legacy_protocol_delete AFTER DELETE ON protocols
                BEGIN DELETE FROM node_protocols WHERE node_id='local' AND protocol=OLD.id;
                END""",
        )
        for statement in statements:
            conn.execute(statement)
        conn.execute("INSERT INTO nodes VALUES (?, ?, 'legacy', 1, ?)",
                     (LOCAL_NODE, "Local server", _now()))
        conn.execute("""INSERT INTO node_protocols
            (node_id, protocol, origin, container)
            SELECT ?, id, origin, container FROM protocols
            WHERE id IN ('awg', 'xray', 'hy2')""", (LOCAL_NODE,))
        conn.execute("INSERT INTO inventory_migrations VALUES (1, ?)", (_now(),))


def migrate(conn: sqlite3.Connection):
    with _transaction(conn):
        _migrate_initial(conn)
        # A foreign node replaced by another one keeps its inventory, protected
        # EXIT and history; readers skip it. Additive, so older code still runs.
        conn.execute("""CREATE TABLE IF NOT EXISTS retired_nodes (
            node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id),
            reason TEXT NOT NULL CHECK(reason IN ('replaced', 'cancelled')),
            replaced_by TEXT REFERENCES nodes(id), retired_at TEXT NOT NULL,
            CHECK(node_id<>'local'))""")
        _migrate_address_modes(conn)
        versions = {row[0] for row in conn.execute("SELECT version FROM inventory_migrations")}
        if 2 in versions:
            return
        conn.execute("DROP TRIGGER protect_exit_replace")
        conn.execute("""CREATE TRIGGER protect_exit_replace BEFORE INSERT ON node_endpoints
            WHEN EXISTS (SELECT 1 FROM node_endpoints WHERE node_id=NEW.node_id AND role='exit'
                AND (NEW.role='exit' OR address=NEW.address))
            BEGIN SELECT RAISE(ABORT, 'EXIT address is protected'); END""")
        conn.execute("""CREATE TRIGGER protect_exit_conflict BEFORE UPDATE ON node_endpoints
            WHEN OLD.role<>'exit' AND EXISTS (SELECT 1 FROM node_endpoints
                WHERE node_id=NEW.node_id AND role='exit' AND address=NEW.address)
            BEGIN SELECT RAISE(ABORT, 'EXIT address is protected'); END""")
        conn.execute("DROP TRIGGER protect_node_replace")
        conn.execute("""CREATE TRIGGER protect_node_replace BEFORE INSERT ON nodes
            WHEN EXISTS (SELECT 1 FROM nodes WHERE id=NEW.id OR (NEW.is_local=1 AND is_local=1))
            BEGIN SELECT RAISE(ABORT, 'node identity already exists'); END""")
        conn.execute("""CREATE TRIGGER protect_node_identity BEFORE UPDATE ON nodes
            WHEN NEW.id<>OLD.id OR NEW.is_local<>OLD.is_local
            BEGIN SELECT RAISE(ABORT, 'node identity is immutable'); END""")
        conn.execute("INSERT INTO inventory_migrations VALUES (2, ?)", (_now(),))


def _migrate_address_modes(conn: sqlite3.Connection):
    """Additive: a node without a row keeps the original three-address mode.

    The mode is fixed before any endpoint is stored and never changes, so
    existing nodes (which already have endpoints) can never gain a row.
    """
    conn.execute("""CREATE TABLE IF NOT EXISTS node_address_modes (
        node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id),
        mode TEXT NOT NULL CHECK(mode IN ('three', 'two', 'one')),
        created_at TEXT NOT NULL)""")
    for statement in (
            """CREATE TRIGGER IF NOT EXISTS address_mode_first BEFORE INSERT ON node_address_modes
                WHEN EXISTS (SELECT 1 FROM node_endpoints WHERE node_id=NEW.node_id)
                    OR NOT EXISTS (SELECT 1 FROM nodes WHERE id=NEW.node_id AND kind='foreign')
                BEGIN SELECT RAISE(ABORT, 'address mode is fixed'); END""",
            """CREATE TRIGGER IF NOT EXISTS address_mode_immutable BEFORE UPDATE ON node_address_modes
                BEGIN SELECT RAISE(ABORT, 'address mode is fixed'); END""",
            """CREATE TRIGGER IF NOT EXISTS address_mode_delete BEFORE DELETE ON node_address_modes
                BEGIN SELECT RAISE(ABORT, 'address mode is fixed'); END""",
            """CREATE TRIGGER IF NOT EXISTS address_mode_roles BEFORE INSERT ON node_endpoints
                WHEN (NEW.role='link_b' AND EXISTS (SELECT 1 FROM node_address_modes
                        WHERE node_id=NEW.node_id AND mode IN ('two', 'one')))
                    OR (NEW.role='link_a' AND EXISTS (SELECT 1 FROM node_address_modes
                        WHERE node_id=NEW.node_id AND mode='one'))
                BEGIN SELECT RAISE(ABORT, 'role is not used in this address mode'); END"""):
        conn.execute(statement)


def address_mode(conn: sqlite3.Connection, node_id: str) -> str:
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='node_address_modes'").fetchone():
        return "three"
    row = conn.execute("SELECT mode FROM node_address_modes WHERE node_id=?", (node_id,)).fetchone()
    return row[0] if row else "three"


def endpoint_rows(conn: sqlite3.Connection, node_id: str) -> dict:
    """role -> {address, revision}; in the shared mode LINK-A is the EXIT row."""
    rows = {row[0]: {"address": row[1], "revision": row[2]} for row in conn.execute(
        "SELECT role,address,revision FROM node_endpoints WHERE node_id=?", (node_id,))}
    if "exit" in rows and address_mode(conn, node_id) == "one":
        rows["link_a"] = dict(rows["exit"])
    return rows


def node_roles(conn: sqlite3.Connection, node_id: str) -> dict:
    """role -> address for every role the node uses, including a shared LINK-A."""
    return {role: entry["address"] for role, entry in endpoint_rows(conn, node_id).items()}


def not_retired(conn: sqlite3.Connection, column: str) -> str:
    """SQL condition excluding nodes retired by a foreign node replacement."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='retired_nodes'").fetchone():
        return "1"
    if column not in ("id", "n.id", "node_id", "s.node_id", "nodes.id"):
        raise ValueError("unsupported column")
    return f"{column} NOT IN (SELECT node_id FROM retired_nodes)"


class Inventory:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def add_foreign_node(self, name: str, *, node_id: str | None = None) -> str:
        name = name.strip()
        if not name or len(name) > 100:
            raise ValueError("node name must contain 1 to 100 characters")
        node_id = str(uuid.UUID(node_id)) if node_id else str(uuid.uuid4())
        with _transaction(self.conn):
            existing = self.conn.execute("SELECT kind, name FROM nodes WHERE id=?",
                                         (node_id,)).fetchone()
            if existing:
                if tuple(existing) != ("foreign", name):
                    raise ValueError("node ID already belongs to a different inventory entry")
                return node_id
            self.conn.execute("INSERT INTO nodes VALUES (?, ?, 'foreign', 0, ?)",
                              (node_id, name, _now()))
        return node_id

    def endpoint(self, node_id: str, role: str) -> dict | None:
        cursor = self.conn.execute("SELECT * FROM node_endpoints WHERE node_id=? AND role=?",
                                   (node_id, role))
        row = cursor.fetchone()
        return dict(zip((c[0] for c in cursor.description), row)) if row else None

    def assign_endpoint(self, node_id: str, role: str, address: str, *, reason: str,
                        expected_revision: int = 0) -> dict:
        """Register a candidate address with optimistic concurrency protection.

        Retried identical assignments are harmless. Replacing a LINK requires the
        current revision; a protected EXIT can only be registered once.
        """
        if role not in ROLES:
            raise ValueError("unknown endpoint role")
        ip = ipaddress.ip_address(address)
        if ip.version != 4 or not ip.is_global or ip.is_multicast:
            raise ValueError("endpoint must be a public unicast IPv4 address")
        address = str(ip)
        if not reason.strip() or len(reason) > 500:
            raise ValueError("an audit reason of 1 to 500 characters is required")
        with _transaction(self.conn):
            old = self.endpoint(node_id, role)
            if old and old["address"] == address:
                return old
            if old and role == "exit":
                raise ValueError("EXIT address is protected")
            revision = old["revision"] if old else 0
            if revision != expected_revision:
                raise ValueError("endpoint changed; refresh inventory before retrying")
            timestamp = _now()
            if old:
                self.conn.execute("""UPDATE node_endpoints SET address=?, state='candidate',
                    revision=?, updated_at=? WHERE node_id=? AND role=?""",
                    (address, revision + 1, timestamp, node_id, role))
            else:
                self.conn.execute("""INSERT INTO node_endpoints
                    (node_id, role, address, updated_at) VALUES (?, ?, ?, ?)""",
                    (node_id, role, address, timestamp))
            self.conn.execute("""INSERT INTO endpoint_events
                (node_id, role, old_address, new_address, revision, created_at, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (node_id, role, old["address"] if old else None, address,
                 revision + 1, timestamp, reason.strip()))
        return self.endpoint(node_id, role)

    def assign_roles(self, node_id: str, selected: dict, *, reason: str) -> str:
        """Store the address mode and initial roles of a new foreign node at once."""
        mode = mode_for(selected)
        with _transaction(self.conn):
            if self.conn.execute("SELECT 1 FROM node_endpoints WHERE node_id=?", (node_id,)).fetchone():
                raise ValueError("roles are already assigned")
            self.conn.execute("INSERT INTO node_address_modes VALUES (?, ?, ?)", (node_id, mode, _now()))
            for role in MODE_ROLES[mode]:
                self.assign_endpoint(node_id, role, selected[role], reason=reason)
        return mode

    def record_protocol(self, node_id: str, protocol: str, *, origin: str,
                        container: str, observed_version: str | None = None):
        """Record observed ownership/version, without guessing from client formats."""
        with _transaction(self.conn):
            if not self.conn.execute("SELECT 1 FROM nodes WHERE id=?", (node_id,)).fetchone():
                raise ValueError("unknown node")
            self.conn.execute("""INSERT INTO node_protocols
                (node_id, protocol, origin, container, observed_version, observed_at)
                VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(node_id, protocol) DO UPDATE SET
                origin=excluded.origin, container=excluded.container,
                observed_version=excluded.observed_version, observed_at=excluded.observed_at""",
                (node_id, protocol, origin, container, observed_version, _now()))

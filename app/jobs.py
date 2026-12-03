"""Durable structured operations; no shell text or credentials in queue records."""
import json
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager


OPERATIONS = {
    "inventory": frozenset({"credential_ref", "plan_ref"}),
    "bootstrap": frozenset({"credential_ref", "plan_ref"}),
    "adopt": frozenset({"credential_ref", "plan_ref"}),
    "configure_links": frozenset({"plan_ref"}),
    "apply_routes": frozenset({"plan_ref"}),
}
ERROR_CODES = frozenset({"operation_failed", "unsupported_operation", "ssh_unavailable",
                         "host_key_changed", "credential_unavailable", "validation_failed",
                         "lease_expired", "verification_failed"})
ERROR_CODES = ERROR_CODES | {"unsupported_platform", "root_privileges_required", "compatible_installation_required",
                             "migration_conflict", "migration_setup_failed",
                             "vless_path_unavailable", "vless_setup_failed",
                             "node_identity_mismatch", "node_busy", "node_setup_failed", "agent_connection_unverified", "node_update_required",
                             "link_setup_failed", "link_verification_failed", "egress_setup_failed", "selected_link_unavailable"}


class LeaseLost(RuntimeError):
    """The worker must stop: it no longer owns this operation."""


def _migrate_initial(conn: sqlite3.Connection):
    from .inventory import _transaction

    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS job_migrations (
            version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)""")
        versions = {r[0] for r in conn.execute("SELECT version FROM job_migrations")}
        if versions - {1, 2}:
            raise RuntimeError("job schema is newer than this application")
        if 1 in versions:
            return
        conn.execute("""CREATE TABLE server_jobs (
            id TEXT PRIMARY KEY NOT NULL,
            request_id TEXT UNIQUE NOT NULL,
            node_id TEXT NOT NULL REFERENCES nodes(id),
            operation TEXT NOT NULL CHECK(operation IN
                ('inventory', 'bootstrap', 'adopt', 'configure_links', 'apply_routes')),
            parameters TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'queued' CHECK(state IN
                ('queued', 'running', 'waiting', 'succeeded', 'failed', 'cancelled')),
            step TEXT NOT NULL DEFAULT 'pending',
            progress INTEGER NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
            max_attempts INTEGER NOT NULL CHECK(max_attempts BETWEEN 1 AND 10),
            available_at REAL NOT NULL,
            lease_token TEXT, lease_until REAL,
            error_code TEXT,
            created_at REAL NOT NULL, updated_at REAL NOT NULL,
            CHECK((state='running' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
                OR (state<>'running' AND lease_token IS NULL AND lease_until IS NULL)))""")
        conn.execute("""CREATE UNIQUE INDEX one_node_operation ON server_jobs(node_id)
            WHERE state IN ('running', 'waiting')""")
        conn.execute("CREATE INDEX queued_server_jobs ON server_jobs(state, available_at)")
        conn.execute("""CREATE TABLE job_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT NOT NULL REFERENCES server_jobs(id),
            kind TEXT NOT NULL, step TEXT NOT NULL, progress INTEGER NOT NULL,
            created_at REAL NOT NULL)""")
        conn.execute("INSERT INTO job_migrations VALUES (1, ?)", (time.time(),))


def migrate(conn: sqlite3.Connection):
    from .inventory import _transaction

    with _transaction(conn):
        _migrate_initial(conn)
        if conn.execute("SELECT 1 FROM job_migrations WHERE version=2").fetchone():
            return
        conn.execute("ALTER TABLE server_jobs ADD COLUMN fence INTEGER NOT NULL DEFAULT 0")
        conn.execute("CREATE TABLE node_fences (node_id TEXT PRIMARY KEY REFERENCES nodes(id), value INTEGER NOT NULL)")
        conn.execute("INSERT INTO job_migrations VALUES (2, ?)", (time.time(),))


def _parameters(operation, parameters):
    if operation not in OPERATIONS:
        raise ValueError("unsupported operation")
    if not isinstance(parameters, dict) or set(parameters) - OPERATIONS[operation]:
        raise ValueError("operation accepts only declared reference fields")
    # Secrets live in a separate vault; queue arguments are opaque UUID references.
    normalized = {key: str(uuid.UUID(value)) for key, value in parameters.items()}
    return json.dumps(normalized, sort_keys=True)


class JobStore:
    """Each worker owns a separate SQLite connection, never the bot's shared handle."""

    def __init__(self, path, *, clock=time.time):
        self.conn = sqlite3.connect(path, timeout=5)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.clock = clock
        migrate(self.conn)

    def close(self):
        self.conn.close()

    @contextmanager
    def _write(self):
        if self.conn.in_transaction:
            from .inventory import _transaction
            with _transaction(self.conn):
                yield
            return
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.conn.rollback()
            raise
        else:
            self.conn.commit()

    def get(self, job_id):
        row = self.conn.execute("SELECT * FROM server_jobs WHERE id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def _event(self, job_id, kind, timestamp):
        self.conn.execute("""INSERT INTO job_events (job_id, kind, step, progress, created_at)
            SELECT id, ?, step, progress, ? FROM server_jobs WHERE id=?""",
            (kind, timestamp, job_id))

    def enqueue(self, node_id, operation, *, request_id, parameters=None, max_attempts=3):
        parameters = _parameters(operation, {} if parameters is None else parameters)
        request_id = str(uuid.UUID(request_id))
        if type(max_attempts) is not int or not 1 <= max_attempts <= 10:
            raise ValueError("attempt limit must be between 1 and 10")
        with self._write():
            old = self.conn.execute("SELECT * FROM server_jobs WHERE request_id=?",
                                    (request_id,)).fetchone()
            if old:
                if (old["node_id"], old["operation"], old["parameters"], old["max_attempts"]) != (
                        node_id, operation, parameters, max_attempts):
                    raise ValueError("request ID already identifies a different operation")
                return old["id"]
            timestamp, job_id = self.clock(), str(uuid.uuid4())
            self.conn.execute("""INSERT INTO server_jobs
                (id, request_id, node_id, operation, parameters, max_attempts,
                 available_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (job_id, request_id, node_id, operation, parameters, max_attempts,
                 timestamp, timestamp, timestamp))
            self._event(job_id, "queued", timestamp)
        return job_id

    def _recover(self, timestamp, job_ids=None):
        scope = '' if job_ids is None else ' AND id IN (' + ','.join('?' for _ in job_ids) + ')'
        expired = self.conn.execute("""SELECT id, attempts, max_attempts FROM server_jobs
            WHERE state='running' AND lease_until<=?""" + scope, (timestamp, *(job_ids or ()))).fetchall()
        for row in expired:
            state = "queued" if row["attempts"] < row["max_attempts"] else "failed"
            self.conn.execute("""UPDATE server_jobs SET state=?, lease_token=NULL,
                lease_until=NULL, error_code='lease_expired', available_at=?, updated_at=?
                WHERE id=?""", (state, timestamp, timestamp, row["id"]))
            self._event(row["id"], "lease_expired", timestamp)

    def claim(self, *, lease_seconds=60, node_id=None, job_ids=None):
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease must be between 1 and 3600 seconds")
        if job_ids is not None:
            if not isinstance(job_ids, (list, tuple)) or len(job_ids) > 100:
                raise ValueError('invalid operation scope')
            job_ids = tuple(str(uuid.UUID(value)) for value in job_ids)
            if not job_ids:
                return None
        scope = '' if job_ids is None else ' AND queued.id IN (' + ','.join('?' for _ in job_ids) + ')'
        with self._write():
            timestamp = self.clock()
            self._recover(timestamp, job_ids)
            row = self.conn.execute("""SELECT queued.id FROM server_jobs AS queued
                WHERE queued.state='queued' AND queued.available_at<=?
                AND (? IS NULL OR queued.node_id=?)""" + scope + """
                AND NOT EXISTS (SELECT 1 FROM server_jobs AS busy
                    WHERE busy.node_id=queued.node_id AND busy.state IN ('running', 'waiting'))
                ORDER BY queued.created_at, queued.rowid LIMIT 1""", (timestamp, node_id, node_id, *(job_ids or ()))).fetchone()
            if not row:
                return None
            node_id = self.get(row["id"])["node_id"]
            self.conn.execute("""INSERT INTO node_fences VALUES (?, 1) ON CONFLICT(node_id)
                DO UPDATE SET value=value+1""", (node_id,))
            fence = self.conn.execute("SELECT value FROM node_fences WHERE node_id=?", (node_id,)).fetchone()[0]
            self.conn.execute("""UPDATE server_jobs SET state='running', attempts=attempts+1,
                lease_token=?, lease_until=?, updated_at=?, error_code=NULL, fence=? WHERE id=?""",
                (str(uuid.uuid4()), timestamp + lease_seconds, timestamp, fence, row["id"]))
            self._event(row["id"], "started", timestamp)
            return self.get(row["id"])

    def _owned(self, job_id, lease_token, timestamp):
        row = self.conn.execute("""SELECT * FROM server_jobs WHERE id=? AND state='running'
            AND lease_token=? AND lease_until>?""", (job_id, lease_token, timestamp)).fetchone()
        if not row:
            raise LeaseLost("operation lease lost")
        return row

    def checkpoint(self, job_id, lease_token, *, step, progress, lease_seconds=60):
        if not isinstance(step, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", step):
            raise ValueError("step must be a declared-style identifier")
        if type(progress) is not int or not 0 <= progress <= 99:
            raise ValueError("unfinished progress must be between 0 and 99")
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ValueError("lease must be between 1 and 3600 seconds")
        with self._write():
            timestamp = self.clock()
            self._owned(job_id, lease_token, timestamp)
            self.conn.execute("""UPDATE server_jobs SET step=?, progress=?, lease_until=?,
                updated_at=? WHERE id=?""",
                (step, progress, timestamp + lease_seconds, timestamp, job_id))
            self._event(job_id, "progress", timestamp)

    def finish(self, job_id, lease_token, *, error_code=None, retry=False):
        if error_code is not None and error_code not in ERROR_CODES:
            raise ValueError("unknown error code; exception text must not be persisted")
        with self._write():
            timestamp = self.clock()
            row = self._owned(job_id, lease_token, timestamp)
            state = "succeeded" if error_code is None else "failed"
            if error_code and retry and row["attempts"] < row["max_attempts"]:
                state = "queued"
            delay = min(300, 5 * 2 ** (row["attempts"] - 1)) if state == "queued" else 0
            self.conn.execute("""UPDATE server_jobs SET state=?, error_code=?,
                progress=CASE WHEN ?='succeeded' THEN 100 ELSE progress END,
                lease_token=NULL, lease_until=NULL, available_at=?, updated_at=? WHERE id=?""",
                (state, error_code, state, timestamp + delay, timestamp, job_id))
            self._event(job_id, state, timestamp)

    def wait_for_approval(self, job_id, lease_token):
        with self._write():
            timestamp = self.clock()
            self._owned(job_id, lease_token, timestamp)
            self.conn.execute("""UPDATE server_jobs SET state='waiting', lease_token=NULL,
                lease_until=NULL, updated_at=? WHERE id=?""", (timestamp, job_id))
            self._event(job_id, "waiting", timestamp)

    def resume(self, job_id):
        """Internal API: Telegram/API callers must authorize the administrator first."""
        with self._write():
            timestamp = self.clock()
            row = self.get(job_id)
            if not row or row["state"] != "waiting":
                raise ValueError("operation is not awaiting approval")
            self.conn.execute("""UPDATE server_jobs SET state='queued', available_at=?,
                updated_at=? WHERE id=?""", (timestamp, timestamp, job_id))
            self._event(job_id, "resumed", timestamp)

    def cancel(self, job_id):
        with self._write():
            timestamp = self.clock()
            row = self.get(job_id)
            if not row or row["state"] not in ("queued", "waiting"):
                raise ValueError("only queued or waiting operations can be cancelled")
            self.conn.execute("UPDATE server_jobs SET state='cancelled', updated_at=? WHERE id=?",
                              (timestamp, job_id))
            self._event(job_id, "cancelled", timestamp)


def run_once(store: JobStore, handlers: dict, *, node_id=None, job_ids=None) -> bool:
    """Dispatch only trusted application handlers, never a command from a message.

    Handlers must checkpoint/renew their lease, recheck ownership before changes,
    and make remote steps idempotent using the persistent job ID. A lease does not
    by itself stop an expired remote process. Unknown exceptions are not logged or
    saved because their text can contain connection credentials.
    """
    job = store.claim(node_id=node_id, job_ids=job_ids)
    if job is None:
        return False
    try:
        handler = handlers.get(job["operation"])
        if handler is None:
            store.finish(job["id"], job["lease_token"], error_code="unsupported_operation")
        else:
            handler(store, job)
            current = store.get(job["id"])
            if current["state"] == "running":
                store.finish(job["id"], job["lease_token"])
    except LeaseLost:
        pass
    except Exception:
        try:
            store.finish(job["id"], job["lease_token"], error_code="operation_failed")
        except LeaseLost:
            pass
    return True

"""Replace the foreign node of a working cascade with a new server.

The old node keeps working until the new one is fully prepared (inventory,
roles, bootstrap). Then the controller host is rebound in one previewed,
token-confirmed executor operation, and the database switches atomically:
the old node is retired, not deleted. Its inventory, protected EXIT and
history stay; every reader that lists or uses foreign nodes skips it, and the
only remaining use of its service access is an explicit purge.
"""
import json
import re
import time
import uuid

from .inventory import _transaction, not_retired

STAGES = {  # stage: (side, allowed job operations)
    'inventory': ('new', {'inventory'}),
    'setup': ('new', {'bootstrap', 'adopt'}),
    'vless': ('new', {'configure_links'}),
    'policy': ('local', {'apply_routes'}),
    'agent': ('new', {'bootstrap'}),
}
OPEN = ('preparing', 'unbinding', 'switched')


class ReplacementError(ValueError):
    """Operator-facing text without secrets."""


def migrate(conn):
    with _transaction(conn):
        conn.execute('''CREATE TABLE IF NOT EXISTS foreign_replacements (
            id TEXT PRIMARY KEY NOT NULL, old_node TEXT NOT NULL REFERENCES nodes(id),
            new_node TEXT REFERENCES nodes(id),
            state TEXT NOT NULL CHECK(state IN ('preparing','unbinding','switched','completed','cancelled')),
            created_at REAL NOT NULL, updated_at REAL NOT NULL, CHECK(new_node IS NULL OR new_node<>old_node))''')
        conn.execute('''CREATE TABLE IF NOT EXISTS foreign_replacement_jobs (
            replacement_id TEXT NOT NULL REFERENCES foreign_replacements(id), stage TEXT NOT NULL,
            job_id TEXT NOT NULL UNIQUE REFERENCES server_jobs(id), created_at REAL NOT NULL)''')


def _row(conn, query, values=()):
    cursor = conn.execute(query, values)
    row = cursor.fetchone()
    return dict(zip((entry[0] for entry in cursor.description), row)) if row else None


def open_replacement(conn):
    migrate(conn)
    rows = conn.execute("SELECT id FROM foreign_replacements WHERE state IN ('preparing','unbinding','switched')").fetchall()
    if len(rows) > 1:
        raise ReplacementError('Найдено несколько незавершённых замен; нужна ручная проверка базы')
    return _row(conn, 'SELECT * FROM foreign_replacements WHERE id=?', (rows[0][0],)) if rows else None


def last_completed(conn):
    migrate(conn)
    return _row(conn, "SELECT * FROM foreign_replacements WHERE state='completed' ORDER BY updated_at DESC LIMIT 1")


def current_foreign(conn):
    """The one working foreign node: active channels, ready service access, not retired."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='vless_gateways'").fetchone():
        raise ReplacementError('Каналы до зарубежного сервера не настроены; заменять нечего')
    rows = conn.execute("""SELECT n.id FROM nodes n JOIN vless_gateways g ON g.node_id=n.id
        JOIN node_services s ON s.node_id=n.id WHERE n.kind='foreign' AND g.state='active'
        AND s.state='ready' AND """ + not_retired(conn, 'n.id')).fetchall()
    if len(rows) != 1:
        raise ReplacementError('Нужен ровно один работающий зарубежный сервер с активными каналами')
    return rows[0][0]


def start(store, old_node):
    migrate(store.conn)
    with store._write():
        if open_replacement(store.conn):
            raise ReplacementError('Замена уже начата')
        identifier = str(uuid.uuid4())
        store.conn.execute("INSERT INTO foreign_replacements VALUES (?,?,NULL,'preparing',?,?)",
                           (identifier, old_node, store.clock(), store.clock()))
    return open_replacement(store.conn)


def _set(store, identifier, expected, **values):
    with store._write():
        row = _row(store.conn, 'SELECT * FROM foreign_replacements WHERE id=?', (identifier,))
        if not row or row['state'] not in expected:
            raise ReplacementError('Состояние замены изменилось; запусти пункт меню заново')
        assignments = ','.join(f'{key}=?' for key in values)
        store.conn.execute(f'UPDATE foreign_replacements SET {assignments},updated_at=? WHERE id=?',
                           (*values.values(), store.clock(), identifier))


def set_new_node(store, identifier, node):
    """Bind the replacement to a freshly registered foreign node (once)."""
    node = str(uuid.UUID(node))
    with store._write():
        row = _row(store.conn, 'SELECT * FROM foreign_replacements WHERE id=?', (identifier,))
        if not row or row['state'] != 'preparing' or row['new_node'] not in (None, node):
            raise ReplacementError('Новый сервер для этой замены уже выбран')
        if node == row['old_node']:
            raise ReplacementError('Это текущий зарубежный сервер. Для замены нужен другой VPS')
        retired = store.conn.execute('SELECT reason FROM retired_nodes WHERE node_id=?', (node,)).fetchone()
        if retired and retired[0] != 'cancelled':
            raise ReplacementError('Этот сервер уже был заменён ранее; его повторное подключение требует отдельной проверки')
        if not store.conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign'", (node,)).fetchone():
            raise ReplacementError('Нужен зарегистрированный зарубежный сервер')
        # A server left by a cancelled replacement may be chosen again.
        store.conn.execute("DELETE FROM retired_nodes WHERE node_id=? AND reason='cancelled'", (node,))
        store.conn.execute('UPDATE foreign_replacements SET new_node=?,updated_at=? WHERE id=?',
                           (node, store.clock(), identifier))


def cancel(store, identifier):
    """Abandon a replacement before the controller host was rebound."""
    with store._write():
        row = _row(store.conn, 'SELECT * FROM foreign_replacements WHERE id=?', (identifier,))
        if not row or row['state'] != 'preparing':
            raise ReplacementError('Отменить можно только до перепривязки российского сервера')
        if row['new_node']:
            store.conn.execute("""UPDATE server_jobs SET state='cancelled',updated_at=? WHERE node_id=?
                AND state IN ('queued','waiting')""", (store.clock(), row['new_node']))
            store.conn.execute("INSERT OR REPLACE INTO retired_nodes VALUES (?, 'cancelled', NULL, ?)",
                               (row['new_node'], _stamp(store.clock())))
        store.conn.execute("UPDATE foreign_replacements SET state='cancelled',updated_at=? WHERE id=?",
                           (store.clock(), identifier))


def _stamp(value):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='seconds')


def _validate(row, stage, job):
    side, operations = STAGES[stage]
    node = 'local' if side == 'local' else row['new_node']
    if not node or not job or job['node_id'] != node or job['operation'] not in operations:
        raise ReplacementError('Задача не относится к этапу замены')


def enqueue_stage(store, identifier, stage, producer, *, refresh=False):
    """Reuse a pending or successful job of this stage; otherwise create one."""
    if stage not in STAGES or not callable(producer):
        raise ReplacementError('Неизвестный этап замены')
    with store._write():
        row = _row(store.conn, 'SELECT * FROM foreign_replacements WHERE id=?', (identifier,))
        if not row or row['state'] not in OPEN:
            raise ReplacementError('Замена не начата или уже завершена')
        previous = store.conn.execute('''SELECT job_id FROM foreign_replacement_jobs WHERE replacement_id=? AND stage=?
            ORDER BY created_at DESC, rowid DESC LIMIT 1''', (identifier, stage)).fetchone()
        if previous:
            job = store.get(previous[0])
            _validate(row, stage, job)
            if job['state'] not in ('failed', 'cancelled') and not (refresh and job['state'] == 'succeeded'):
                return job['id']
        job_id = str(uuid.UUID(producer()))
        job = store.get(job_id)
        _validate(row, stage, job)
        if job['state'] != 'queued':
            raise ReplacementError('Нужна новая задача в очереди')
        store.conn.execute('INSERT INTO foreign_replacement_jobs VALUES (?,?,?,?)',
                           (identifier, stage, job_id, store.clock()))
        return job_id


def endpoints(conn, node):
    """role -> address of the new node; LINK-B is absent with one or two addresses."""
    from .inventory import address_mode, mode_for, node_roles
    values = node_roles(conn, node)
    try:
        if mode_for(values) != address_mode(conn, node):
            raise ValueError()
    except ValueError:
        raise ReplacementError('У нового сервера не назначены роли адресов') from None
    return values


def _unbind_payload(values, **fields):
    from .inventory import mode_for
    mode = mode_for(values)
    payload = dict(fields, endpoints=values)
    if mode != 'three':
        payload['address_mode'] = mode
    return payload


def _local_call(store, vault, operation, payload, **kwargs):
    from .remote_node import UNBIND_CAPABILITY
    from .server_purge import PurgeError, _run
    try:
        return _run(store, vault, 'local', operation, payload, capability=UNBIND_CAPABILITY, **kwargs)
    except PurgeError as error:
        if str(error) == 'node_update_required':
            raise ReplacementError('node_update_required: исполнитель на российском сервере нужно обновить') from None
        raise ReplacementError('Российский сервер отклонил операцию: ' + str(error)) from None


def local_ready(store, vault, **kwargs):
    """False when the controller host executor lacks the rebinding operation."""
    try:
        _local_call(store, vault, 'status', {}, **kwargs)
    except ReplacementError as error:
        if str(error).startswith('node_update_required'):
            return False
        raise
    return True


def unbind_preview(store, vault, values, **kwargs):
    result = _local_call(store, vault, 'unbind_preview', _unbind_payload(values), **kwargs)
    if result.get('node_id') != 'local' or not re.fullmatch(r'[0-9a-f]{16}', str(result.get('token'))):
        raise ReplacementError('Российский сервер вернул неожиданный ответ')
    return result


def unbind(store, vault, identifier, token, values, **kwargs):
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{16}', token):
        raise ReplacementError('Неверный токен предпросмотра')
    # The intent is durable before the host changes: a re-run continues forward.
    _set(store, identifier, ('preparing', 'unbinding'), state='unbinding')
    result = _local_call(store, vault, 'unbind_foreign', _unbind_payload(values, token=token), **kwargs)
    if result.get('node_id') != 'local':
        raise ReplacementError('Российский сервер вернул неожиданный ответ')
    return result


def switch(store, identifier):
    """Retire the old node and make the new one current, in one transaction."""
    now = store.clock()
    with store._write():
        row = _row(store.conn, 'SELECT * FROM foreign_replacements WHERE id=?', (identifier,))
        if not row or row['state'] not in ('unbinding', 'switched'):
            raise ReplacementError('Переключение возможно только после перепривязки российского сервера')
        old, new = row['old_node'], row['new_node']
        endpoints(store.conn, new)
        if not store.conn.execute("SELECT 1 FROM node_services WHERE node_id=? AND state='ready'", (new,)).fetchone():
            raise ReplacementError('Служебный доступ к новому серверу не готов')
        conn = store.conn
        conn.execute("INSERT OR REPLACE INTO retired_nodes VALUES (?, 'replaced', ?, ?)", (old, new, _stamp(now)))
        # The same columns a purge switches off, scoped to the old node. Its
        # service access (node_services) stays for an explicit purge later.
        for table, statement, values in (
                ('vless_gateways', "UPDATE vless_gateways SET state='rolled_back' WHERE node_id=?", (old,)),
                ('gateway_links', "UPDATE gateway_links SET state='pending',checked_at=NULL WHERE node_id=?", (old,)),
                ('node_certificates', "UPDATE node_certificates SET state='revoked' WHERE node_id=? AND state<>'revoked'", (old,)),
                ('node_agent_deployments', 'UPDATE node_agent_deployments SET verified_at=NULL WHERE node_id=?', (old,)),
                ('server_jobs', "UPDATE server_jobs SET state='cancelled',updated_at=? WHERE node_id=? AND state IN ('queued','waiting')", (now, old)),
                ('node_address_prompts', "UPDATE node_address_prompts SET state='stale' WHERE node_id=? AND state='pending'", (old,))):
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                conn.execute(statement, values)
        cascade = conn.execute("SELECT 1 FROM sqlite_master WHERE name='cascade_run'").fetchone()
        if cascade and conn.execute('SELECT 1 FROM cascade_run WHERE foreign_node=?', (old,)).fetchone():
            conn.execute('UPDATE cascade_run SET foreign_node=?,updated_at=? WHERE singleton=1', (new, now))
            cascade = True
        else:
            cascade = False
        conn.execute("UPDATE foreign_replacements SET state='switched',updated_at=? WHERE id=?", (now, identifier))
    if cascade:
        _publish_cascade(store.conn, new)


def _publish_cascade(conn, node):
    """Keep the bootstrap marker in step, preserving its activation fields."""
    from .cascade_bootstrap import marker_path
    from .remote_node import canonical, write_private
    path = marker_path(conn)
    if not path.is_file() or path.is_symlink():
        return
    value = json.loads(path.read_text())
    value['foreign_node'] = node
    write_private(path, canonical(value))


def complete(store, identifier):
    _set(store, identifier, ('switched',), state='completed')


def summary(conn):
    migrate(conn)
    row = open_replacement(conn) or last_completed(conn)
    if not row:
        return {'state': None}
    return {'state': row['state'], 'old_node': row['old_node'], 'new_node': row['new_node'],
            'age_seconds': int(time.time() - row['updated_at'])}

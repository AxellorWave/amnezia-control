"""Low-overhead host sampling through the existing restricted SSH executor."""
import asyncio
import json
import logging
import math
import sqlite3
import threading
import time
import uuid

from .inventory import _transaction, not_retired
from .node_setup import remote_call
from .remote_node import VERSION, SERVICE_USER
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect

log = logging.getLogger(__name__)
INTERVAL = 30
STALE_AFTER = 90


def migrate(conn):
    with _transaction(conn):
        conn.execute('''CREATE TABLE IF NOT EXISTS node_resources (
            node_id TEXT PRIMARY KEY REFERENCES nodes(id), raw TEXT, sample TEXT,
            measured_at REAL, attempted_at REAL NOT NULL, error TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS node_resource_alerts (
            node_id TEXT NOT NULL REFERENCES nodes(id), metric TEXT NOT NULL,
            count INTEGER NOT NULL, active INTEGER NOT NULL, PRIMARY KEY(node_id,metric))''')


def validate(raw):
    fields = {'version', 'boot_id', 'uptime', 'cpu_total', 'cpu_idle', 'cores', 'memory_total',
              'memory_available', 'disk_total', 'disk_available', 'traffic'}
    if not isinstance(raw, dict) or set(raw) != fields or type(raw['version']) is not int or raw['version'] != 1:
        raise ValueError('unsupported resource format')
    uuid.UUID(raw['boot_id'])
    for key in fields - {'boot_id', 'traffic', 'version'}:
        value = raw[key]
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value < 2 ** 64:
            raise ValueError('invalid resource counter')
        if key != 'uptime' and type(value) is not int:
            raise ValueError('invalid resource counter')
    if (raw['cores'] < 1 or raw['cpu_idle'] > raw['cpu_total'] or not raw['memory_total'] or not raw['disk_total']
            or raw['memory_available'] > raw['memory_total'] or raw['disk_available'] > raw['disk_total']):
        raise ValueError('invalid resource totals')
    if not isinstance(raw['traffic'], dict) or len(raw['traffic']) > 16:
        raise ValueError('invalid interface counters')
    for name, counters in raw['traffic'].items():
        if (not isinstance(name, str) or not 1 <= len(name) <= 15 or not isinstance(counters, dict)
                or set(counters) != {'rx', 'tx'} or any(type(value) is not int or not 0 <= value < 2 ** 64 for value in counters.values())):
            raise ValueError('invalid interface counters')
    return raw


def calculate(raw, previous=None):
    validate(raw)
    result = {'cpu_percent': None, 'window_seconds': None, 'cores': raw['cores'], 'uptime': raw['uptime'],
              'memory_total': raw['memory_total'], 'memory_used': raw['memory_total'] - raw['memory_available'],
              'disk_total': raw['disk_total'], 'disk_used': raw['disk_total'] - raw['disk_available'],
              'rx_bytes': sum(item['rx'] for item in raw['traffic'].values()) if raw['traffic'] else None,
              'tx_bytes': sum(item['tx'] for item in raw['traffic'].values()) if raw['traffic'] else None, 'rx_bps': None, 'tx_bps': None}
    if previous and previous['boot_id'] == raw['boot_id']:
        elapsed = raw['uptime'] - previous['uptime']
        total, idle = raw['cpu_total'] - previous['cpu_total'], raw['cpu_idle'] - previous['cpu_idle']
        if 1 <= elapsed <= 180 and total > 0 and 0 <= idle <= total:
            result.update(cpu_percent=round(100 * (1 - idle / total), 1), window_seconds=round(elapsed, 1))
            if raw['traffic'].keys() == previous['traffic'].keys() and raw['traffic']:
                deltas = {key: sum(raw['traffic'][name][key] - previous['traffic'][name][key] for name in raw['traffic'])
                          for key in ('rx', 'tx')}
                if all(value >= 0 for value in deltas.values()):
                    result.update(rx_bps=round(deltas['rx'] * 8 / elapsed), tx_bps=round(deltas['tx'] * 8 / elapsed))
    return result


def record(conn, node_id, raw, *, now=None):
    now = time.time() if now is None else now
    migrate(conn)
    with _transaction(conn):
        row = conn.execute('SELECT raw FROM node_resources WHERE node_id=?', (node_id,)).fetchone()
        sample = calculate(raw, json.loads(row[0]) if row and row[0] else None)
        conn.execute('''INSERT INTO node_resources VALUES (?,?,?,?,?,NULL)
            ON CONFLICT(node_id) DO UPDATE SET raw=excluded.raw,sample=excluded.sample,
            measured_at=excluded.measured_at,attempted_at=excluded.attempted_at,error=NULL''',
                     (node_id, json.dumps(raw), json.dumps(sample), now, now))
        percentages = {'cpu': sample['cpu_percent'], 'memory': 100 * sample['memory_used'] / sample['memory_total'],
                       'disk': 100 * sample['disk_used'] / sample['disk_total']}
        for metric, value in percentages.items():
            if value is None:
                continue
            old = conn.execute('SELECT count,active FROM node_resource_alerts WHERE node_id=? AND metric=?', (node_id, metric)).fetchone()
            count, active = tuple(old) if old else (0, 0)
            count = count + 1 if value >= 90 else 0
            next_active = 1 if count >= 3 else 0 if value < 80 else active
            conn.execute('INSERT OR REPLACE INTO node_resource_alerts VALUES (?,?,?,?)', (node_id, metric, min(count, 3), next_active))
            if next_active != active:
                from .node_reports import migrate as reports_migrate
                reports_migrate(conn)
                details = json.dumps({'metric': metric, 'percent': round(value, 1)})
                conn.execute('INSERT INTO node_report_events VALUES (?,?,?,?,?,0)',
                             (str(uuid.uuid4()), node_id, 'resource_high' if next_active else 'resource_recovered', details, now))


def unavailable(conn, node_id, *, now=None):
    now = time.time() if now is None else now
    with _transaction(conn):
        conn.execute('''INSERT INTO node_resources VALUES (?,NULL,NULL,NULL,?,'unavailable')
            ON CONFLICT(node_id) DO UPDATE SET attempted_at=excluded.attempted_at,error=excluded.error''', (node_id, now))
        conn.execute('UPDATE node_resource_alerts SET count=0 WHERE node_id=?', (node_id,))


async def collect(conn, node_id, vault):
    host = HostTrust(conn).get(node_id)
    reference = conn.execute("SELECT credential_ref FROM node_services WHERE node_id=? AND state='ready'", (node_id,)).fetchone()
    if not host or not host['trusted_key'] or not reference:
        raise ValueError('executor unavailable')
    secret = vault.get(reference[0], node_id=node_id, purpose='ssh_service')
    async with connect(Target(host['address'], host['port'], SERVICE_USER), host['trusted_key'], secret) as connection:
        return await remote_call(connection, {'version': VERSION, 'node_id': node_id, 'operation_id': str(uuid.uuid4()),
                                             'fence': 1, 'operation': 'resources', 'payload': {}})


def sampler(path, stop):
    """Sample until stopped: a locked database must not end the thread for good."""
    while not stop.is_set():
        try:
            _sample(path, stop)
        except Exception as error:
            log.warning('Resource sampling interrupted (%s); retrying', type(error).__name__)
            stop.wait(INTERVAL)


def _sample(path, stop):
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        migrate(conn)
        while not stop.is_set():
            nodes = conn.execute("SELECT node_id FROM node_services WHERE state='ready' AND "
                                 + not_retired(conn, "node_id")).fetchall()
            for row in nodes:
                if stop.is_set():
                    break
                try:
                    raw = asyncio.run(asyncio.wait_for(collect(conn, row[0], configured_vault()), timeout=20))
                    record(conn, row[0], raw)
                except Exception:
                    try:
                        unavailable(conn, row[0])
                    except sqlite3.Error:
                        pass  # Retry after contention; never replace the last good sample.
            stop.wait(INTERVAL)
    finally:
        conn.close()


def start_sampler(path, stop):
    thread = threading.Thread(target=sampler, args=(path, stop), daemon=True, name='node-resources')
    thread.start()
    return thread

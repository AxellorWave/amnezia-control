import json
import sqlite3
import uuid

import pytest

from app.db import init_db
from app.inventory import Inventory
from app.node_resources import calculate, record, unavailable, migrate, validate


def counters(**changes):
    raw = {'version': 1, 'boot_id': '10000000-0000-4000-8000-000000000001', 'uptime': 100,
           'cpu_total': 1000, 'cpu_idle': 400, 'cores': 1, 'memory_total': 1000, 'memory_available': 600,
           'disk_total': 10000, 'disk_available': 6000, 'traffic': {'eth0': {'rx': 1000, 'tx': 500}}}
    return dict(raw, **changes)


def test_rates_need_two_samples_and_reset_after_reboot_or_counter_reset():
    first = counters()
    second = counters(uptime=130, cpu_total=2000, cpu_idle=900, traffic={'eth0': {'rx': 4000, 'tx': 2000}})
    measured = calculate(second, first)
    assert measured['cpu_percent'] == 50
    assert measured['rx_bps'] == 800 and measured['tx_bps'] == 400
    assert measured['window_seconds'] == 30
    assert calculate(first)['cpu_percent'] is None
    assert calculate(dict(second, boot_id=str(uuid.uuid4())), first)['rx_bps'] is None
    assert calculate(first, second)['cpu_percent'] is None
    assert calculate(dict(second, uptime=10000), first)['cpu_percent'] is None
    assert calculate(dict(second, traffic={'eth0': {'rx': 1, 'tx': 1}}), first)['rx_bps'] is None
    assert calculate(counters(traffic={}))['rx_bytes'] is None


@pytest.mark.parametrize('change', [dict(memory_available=1001), dict(disk_available=-1), dict(uptime=float('nan')),
                                   dict(cpu_idle=1001), dict(traffic={'eth0': {'rx': -1, 'tx': 0}})])
def test_malformed_counters_are_not_treated_as_zero_load(change):
    with pytest.raises(ValueError):
        validate(counters(**change))


def test_unavailable_preserves_last_good_sample_and_alerts_are_deduplicated():
    conn = sqlite3.connect(':memory:')
    init_db(conn)
    node = Inventory(conn).add_foreign_node('Test node')
    migrate(conn)
    for index in range(5):
        record(conn, node, counters(uptime=100 + index * 30, memory_available=50), now=100 + index * 30)
    assert conn.execute("SELECT count(*) FROM node_report_events WHERE kind='resource_high'").fetchone()[0] == 1
    sample, stamp = conn.execute('SELECT sample,measured_at FROM node_resources').fetchone()
    unavailable(conn, node, now=300)
    assert conn.execute('SELECT sample,measured_at,error FROM node_resources').fetchone() == (sample, stamp, 'unavailable')
    assert json.loads(sample)['memory_used'] == 950
    record(conn, node, counters(uptime=310, memory_available=300), now=310)
    assert conn.execute("SELECT count(*) FROM node_report_events WHERE kind='resource_recovered'").fetchone()[0] == 1
    assert conn.execute('SELECT error FROM node_resources').fetchone()[0] is None


def test_admin_view_marks_stale_data_and_first_measurement(monkeypatch, tmp_path):
    from app.handlers import servers_admin
    path = tmp_path / 'bot.db'
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node = Inventory(conn).add_foreign_node('Foreign')
        record(conn, node, counters(), now=100)
    monkeypatch.setattr(servers_admin, 'DB_PATH', str(path))
    text, keyboard = servers_admin.resources_view()
    assert 'Свежий замер недоступен' in text and 'ожидаем второй замер' in text
    assert 'память' in text.lower() and 'Мбит/с' not in text
    assert keyboard.inline_keyboard[0][0].callback_data == 'srv:load'


def test_sampler_survives_a_locked_database(monkeypatch, tmp_path):
    import threading
    from app import node_resources
    stop, calls = threading.Event(), []

    def locked_once(conn, column):
        calls.append(column)
        if len(calls) == 1:
            raise sqlite3.OperationalError('database is locked')
        stop.set()
        return '1'
    path = tmp_path / 'bot.db'
    with sqlite3.connect(path) as conn:
        init_db(conn)
    monkeypatch.setattr(node_resources, 'INTERVAL', 0.01)
    monkeypatch.setattr(node_resources, 'not_retired', locked_once)
    thread = node_resources.start_sampler(str(path), stop)
    thread.join(5)
    assert not thread.is_alive() and len(calls) == 2

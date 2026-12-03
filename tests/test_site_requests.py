import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock
import sqlite3
import uuid

import pytest

from app import site_requests as requests
from app.handlers import site_requests as handler


@pytest.fixture
def conn(tmp_path):
    conn = sqlite3.connect(tmp_path / 'requests.db')
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE users (chat_id INTEGER PRIMARY KEY,status TEXT,name TEXT,username TEXT)')
    conn.executemany('INSERT INTO users VALUES (?,?,?,?)', [(2, 'approved', '<user>', 'user'), (3, 'approved', 'other', 'other'), (4, 'pending', 'pending', '')])
    conn.commit()
    requests.migrate(conn)
    yield conn
    conn.close()


def create(conn, uid=2, address='example.com', **kwargs):
    return requests.create(conn, uid, str(uuid.uuid4()), address, 'Does not load', **kwargs)


def test_normalization_strips_login_query_secrets_without_fetching():
    assert requests.website('EXAMPLE.com/page?token=private#fragment') == 'https://example.com/page'
    assert requests.website('https://пример.рф/') == 'https://xn--e1afmkfd.xn--p1ai/'
    assert requests.website('http://8.8.8.8:8080/a') == 'http://8.8.8.8:8080/a'
    for bad in ('ftp://example.com', 'https://user:password@example.com', 'localhost', '127.0.0.1',
                'https://example.com:99999', 'example.com\r\nInjected: yes', 'a'*1025, 'example.com\\evil'):
        with pytest.raises(ValueError):
            requests.website(bad)


def test_submission_preserves_legacy_connection_transaction(conn):
    from app.db import db as legacy
    assert handler.db is not legacy
    conn.execute('BEGIN')
    assert conn.in_transaction
    separate = requests.connect(conn.execute('PRAGMA database_list').fetchone()[2])
    try:
        create(separate)
        assert conn.in_transaction
        assert separate.execute('SELECT count(*) FROM site_requests').fetchone()[0] == 1
    finally:
        separate.close()
        conn.rollback()


def test_submission_dedup_rate_limit_and_authorization(conn):
    submission = str(uuid.uuid4())
    identifier = requests.create(conn, 2, submission, 'example.com', now=1000)
    assert requests.create(conn, 2, submission, 'example.com', now=1001) == identifier
    assert create(conn, address='example.com', now=1002) == identifier
    assert conn.execute('SELECT count(*) FROM site_request_outbox').fetchone()[0] == 1
    for domain in ('two.example', 'three.example'):
        create(conn, address=domain, now=1003)
    with pytest.raises(ValueError, match='позже'):
        create(conn, address='four.example', now=1004)
    for uid in (4, 99):
        with pytest.raises(PermissionError):
            create(conn, uid)
    with pytest.raises(PermissionError):
        requests.get(conn, 3, identifier)
    with pytest.raises(PermissionError):
        requests.listing(conn, 2, admin=True)
    with pytest.raises(PermissionError):
        requests.update(conn, 2, identifier, 'resolved', 'I changed routes')
    assert requests.get(conn, 2, identifier)['status'] == 'new'


def test_answers_are_versioned_and_do_not_mutate_routes(conn):
    conn.execute('CREATE TABLE server_policy (value TEXT)')
    conn.execute("INSERT INTO server_policy VALUES ('unchanged')")
    conn.commit()
    identifier = create(conn)
    row = requests.get(conn, 1, identifier)
    requests.update(conn, 1, identifier, 'in_progress', expected=row['updated_at'], now=row['updated_at']+1)
    with pytest.raises(ValueError, match='изменена'):
        requests.update(conn, 1, identifier, 'resolved', 'stale answer', expected=row['updated_at'])
    requests.update(conn, 1, identifier, 'resolved', 'Added manually', now=row['updated_at']+2)
    assert requests.listing(conn, 1, admin=True, closed=True)[0]['status'] == 'resolved'
    assert conn.execute('SELECT count(*) FROM site_request_events').fetchone()[0] == 3
    assert conn.execute('SELECT value FROM server_policy').fetchone()[0] == 'unchanged'
    conn.execute("UPDATE users SET status='revoked' WHERE chat_id=2")
    conn.commit()
    with pytest.raises(PermissionError):
        requests.get(conn, 2, identifier)


def test_outbox_persists_retries_and_skips_successes_after_restart(conn):
    create(conn, now=1000)
    sender = AsyncMock(return_value=False)
    asyncio.run(requests.deliver(conn, sender, now=1000))
    assert sender.await_count == 1
    path = conn.execute('PRAGMA database_list').fetchone()[2]
    reopened = sqlite3.connect(path)
    reopened.row_factory = sqlite3.Row
    sender = AsyncMock(return_value=True)
    asyncio.run(requests.deliver(reopened, sender, now=1001))
    sender.assert_not_awaited()
    asyncio.run(requests.deliver(reopened, sender, now=1100))
    sender.assert_awaited_once()
    asyncio.run(requests.deliver(conn, sender, now=1200))
    sender.assert_awaited_once()
    reopened.close()


def test_notifications_escape_text_and_callbacks_reject_forgery(conn, monkeypatch):
    monkeypatch.setattr(handler, 'db', conn)
    show = AsyncMock()
    monkeypatch.setattr(handler, 'show', show)
    identifier = create(conn)
    async def scenario():
        for uid, chat_id, chat_type, action in ((2, 2, 'private', 'queue:open:0'), (2, 2, 'private', f'work:{identifier}'),
                                                (3, 3, 'private', f'view:{identifier}'), (1, -100, 'group', f'view:{identifier}'),
                                                (1, 2, 'private', 'queue:open:0'), (4, 4, 'private', 'new')):
            cb = SimpleNamespace(from_user=SimpleNamespace(id=uid), message=SimpleNamespace(chat=SimpleNamespace(id=chat_id, type=chat_type)),
                                 data='sr:'+action, answer=AsyncMock())
            await handler.callback(cb, AsyncMock())
            assert cb.answer.call_args.kwargs['show_alert']
        show.assert_not_awaited()
        notify = AsyncMock(return_value=True)
        monkeypatch.setattr(handler, 'notify', notify)
        row = requests.get(conn, 1, identifier)
        event = conn.execute('SELECT * FROM site_request_events').fetchone()
        await handler.send_event(None, 1, row, event)
        assert '&lt;user&gt;' in notify.call_args.args[2]
        assert '<user>' not in notify.call_args.args[2]
        state = AsyncMock()
        state.get_state.return_value = handler.Report.reply.state
        message = SimpleNamespace(from_user=SimpleNamespace(id=2), chat=SimpleNamespace(id=2, type='private'))
        await handler.input_message(message, state)
        state.clear.assert_awaited_once()
        state.get_data.assert_not_awaited()
    asyncio.run(scenario())


def test_private_form_submission_and_admin_reply(conn, monkeypatch):
    from aiogram.fsm.context import FSMContext
    from aiogram.fsm.storage.memory import MemoryStorage
    from aiogram.fsm.storage.base import StorageKey
    monkeypatch.setattr(handler, 'db', conn)
    show = AsyncMock()
    monkeypatch.setattr(handler, 'show', show)
    async def scenario():
        storage = MemoryStorage()
        def state(uid):
            return FSMContext(storage=storage, key=StorageKey(bot_id=10, chat_id=uid, user_id=uid))
        def callback(uid, action):
            return SimpleNamespace(from_user=SimpleNamespace(id=uid), message=SimpleNamespace(chat=SimpleNamespace(id=uid, type='private')),
                                   data='sr:'+action, answer=AsyncMock())
        def message(uid, text):
            return SimpleNamespace(from_user=SimpleNamespace(id=uid), chat=SimpleNamespace(id=uid, type='private'), text=text)
        user = state(2)
        await handler.callback(callback(2, 'new'), user)
        await handler.input_message(message(2, 'https://example.com/a?login=secret'), user)
        await handler.input_message(message(2, 'Fails on Android'), user)
        await handler.callback(callback(2, 'send'), user)
        identifier = conn.execute('SELECT id FROM site_requests').fetchone()[0]
        row = requests.get(conn, 2, identifier)
        assert row['website'] == 'https://example.com/a'
        assert row['description'] == 'Fails on Android'
        assert await user.get_state() is None
        admin = state(1)
        await handler.callback(callback(1, f'answer:{identifier}'), admin)
        await handler.input_message(message(1, 'Added manually; reconnect if needed.'), admin)
        await handler.callback(callback(1, f'reply:{identifier}:resolved'), admin)
        assert requests.get(conn, 2, identifier)['status'] == 'resolved'
        assert conn.execute('SELECT count(*) FROM site_request_outbox').fetchone()[0] == 2
        await handler.callback(callback(1, f'reply:{identifier}:resolved'), admin)
        assert conn.execute('SELECT count(*) FROM site_request_outbox').fetchone()[0] == 2
        assert all('secret' not in call.args[1] for call in show.call_args_list)
        await storage.close()
    asyncio.run(scenario())

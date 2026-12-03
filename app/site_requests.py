"""Website requests and a durable notification outbox; never fetch submitted URLs."""
import asyncio
import ipaddress
import re
import sqlite3
import time
from urllib.parse import urlsplit, urlunsplit
import uuid

from .config import ADMIN_IDS

STATUSES = {'new': 'Новая', 'in_progress': 'В работе', 'resolved': 'Решено', 'rejected': 'Отклонено'}


def connect(path):
    """Keep request transactions separate from legacy background accounting."""
    conn = sqlite3.connect(path, timeout=2)
    conn.row_factory = sqlite3.Row
    return conn


def migrate(conn):
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS site_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER NOT NULL,
            submission TEXT NOT NULL, website TEXT NOT NULL, description TEXT NOT NULL,
            status TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
            UNIQUE(chat_id,submission));
        CREATE TABLE IF NOT EXISTS site_request_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, request_id INTEGER NOT NULL REFERENCES site_requests(id),
            actor INTEGER NOT NULL, status TEXT NOT NULL, reply TEXT NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS site_request_outbox (
            event_id INTEGER NOT NULL REFERENCES site_request_events(id), recipient INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL DEFAULT 0,
            lease TEXT, lease_until REAL NOT NULL DEFAULT 0, delivered_at REAL,
            PRIMARY KEY(event_id,recipient));
    ''')


def allowed(conn, uid, *, admin=False):
    if uid in ADMIN_IDS:
        return True
    if admin:
        return False
    row = conn.execute('SELECT status FROM users WHERE chat_id=?', (uid,)).fetchone()
    return bool(row and row[0] == 'approved')


def website(value):
    value = value.strip()
    if not value or len(value) > 1024 or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError('Пришли один адрес сайта без пробелов, до 1024 символов.')
    try:
        parsed = urlsplit(value if '://' in value else 'https://' + value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError()
        host = parsed.hostname.rstrip('.').encode('idna').decode().lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or '.' not in host or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
                raise ValueError()
        else:
            if not address.is_global:
                raise ValueError()
            host = '[' + host + ']' if address.version == 6 else host
        port = parsed.port
        authority = host + (':' + str(port) if port else '')
        # Queries/fragments can contain login secrets; the site/path is sufficient
        # for manual investigation. No DNS resolution or outbound request occurs.
        result = urlunsplit((parsed.scheme, authority, parsed.path, '', ''))
        if len(result) > 1024:
            raise ValueError()
        return result
    except (ValueError, UnicodeError):
        raise ValueError('Нужен публичный домен или HTTP/HTTPS-адрес без логина и пароля.') from None


def _text(value):
    value = value.strip()
    if len(value) > 800:
        raise ValueError('Пожалуйста, не больше 800 символов.')
    return value


def _event(conn, request_id, actor, status, reply, recipients, stamp):
    identifier = conn.execute('INSERT INTO site_request_events (request_id,actor,status,reply,created_at) VALUES (?,?,?,?,?)',
                              (request_id, actor, status, reply, stamp)).lastrowid
    conn.executemany('INSERT INTO site_request_outbox (event_id,recipient) VALUES (?,?)', ((identifier, recipient) for recipient in set(recipients)))


def create(conn, uid, submission, address, description='', *, now=None):
    stamp = time.time() if now is None else now
    address, description = website(address), _text(description)
    uuid.UUID(submission)
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if not allowed(conn, uid):
            raise PermissionError()
        previous = conn.execute("SELECT id FROM site_requests WHERE chat_id=? AND (submission=? OR (website=? AND status IN ('new','in_progress'))) ORDER BY id DESC LIMIT 1",
                                (uid, submission, address)).fetchone()
        if previous:
            return previous[0]
        recent = conn.execute('SELECT count(*) FROM site_requests WHERE chat_id=? AND created_at>?', (uid, stamp-600)).fetchone()[0]
        pending = conn.execute("SELECT count(*) FROM site_requests WHERE chat_id=? AND status IN ('new','in_progress')", (uid,)).fetchone()[0]
        if recent >= 3 or pending >= 10:
            raise ValueError('Заявки уже отправлены. Проверь «Мои заявки» и попробуй позже.')
        identifier = conn.execute('INSERT INTO site_requests (chat_id,submission,website,description,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?)',
                                  (uid, submission, address, description, 'new', stamp, stamp)).lastrowid
        _event(conn, identifier, uid, 'new', '', ADMIN_IDS, stamp)
        return identifier


def get(conn, uid, identifier):
    if not allowed(conn, uid):
        raise PermissionError()
    row = conn.execute('SELECT * FROM site_requests WHERE id=?', (identifier,)).fetchone()
    if row is None:
        raise ValueError('Заявка не найдена.')
    if uid not in ADMIN_IDS and row['chat_id'] != uid:
        raise PermissionError()
    return row


def listing(conn, uid, *, admin=False, closed=False, page=0):
    if not allowed(conn, uid, admin=admin):
        raise PermissionError()
    if page < 0 or page > 10000:
        raise ValueError('Страница не найдена.')
    where, args = ('1=1', []) if admin else ('chat_id=?', [uid])
    if admin:
        where += " AND status " + ("NOT IN" if closed else "IN") + " ('new','in_progress')"
    return conn.execute('SELECT * FROM site_requests WHERE ' + where + ' ORDER BY id DESC LIMIT 11 OFFSET ?', (*args, page*10)).fetchall()


def update(conn, uid, identifier, status, reply='', *, expected=None, now=None):
    reply = _text(reply)
    stamp = time.time() if now is None else now
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        if not allowed(conn, uid, admin=True):
            raise PermissionError()
        row = get(conn, uid, identifier)
        if status not in STATUSES or status == 'new':
            raise ValueError('Недопустимый статус.')
        if expected is not None and row['updated_at'] != expected:
            raise ValueError('Заявка уже изменена. Открой её заново.')
        if row['status'] == status and not reply:
            return
        conn.execute('UPDATE site_requests SET status=?,updated_at=? WHERE id=?', (status, stamp, identifier))
        _event(conn, identifier, uid, status, reply, [row['chat_id']], stamp)


async def deliver(conn, sender, *, now=None):
    stamp = time.time() if now is None else now
    candidates = conn.execute('SELECT event_id,recipient FROM site_request_outbox WHERE delivered_at IS NULL AND next_at<=? AND lease_until<=? LIMIT 10', (stamp, stamp)).fetchall()
    for event_id, recipient in candidates:
        token = str(uuid.uuid4())
        with conn:
            claimed = conn.execute('UPDATE site_request_outbox SET lease=?,lease_until=? WHERE event_id=? AND recipient=? AND delivered_at IS NULL AND lease_until<=?',
                                    (token, stamp+120, event_id, recipient, stamp)).rowcount
        if not claimed:
            continue
        event = conn.execute('SELECT * FROM site_request_events WHERE id=?', (event_id,)).fetchone()
        request = conn.execute('SELECT * FROM site_requests WHERE id=?', (event['request_id'],)).fetchone()
        try:
            sent = await sender(recipient, request, event)
        except Exception:
            sent = False
        with conn:
            if sent:
                conn.execute('UPDATE site_request_outbox SET delivered_at=?,lease=NULL,lease_until=0 WHERE event_id=? AND recipient=? AND lease=?', (stamp, event_id, recipient, token))
            else:
                attempts = conn.execute('SELECT attempts FROM site_request_outbox WHERE event_id=? AND recipient=?', (event_id, recipient)).fetchone()[0] + 1
                conn.execute('UPDATE site_request_outbox SET attempts=?,next_at=?,lease=NULL,lease_until=0 WHERE event_id=? AND recipient=? AND lease=?',
                             (attempts, stamp+min(3600, 10*2**min(attempts, 9)), event_id, recipient, token))


async def notifications_loop(bot):
    from .config import DB_PATH
    from .handlers.site_requests import send_event
    conn = connect(DB_PATH)
    try:
        while True:
            try:
                await deliver(conn, lambda recipient, request, event: send_event(bot, recipient, request, event))
            except Exception:
                import logging
                logging.getLogger(__name__).warning('Website request delivery postponed')
            await asyncio.sleep(10)
    finally:
        conn.close()

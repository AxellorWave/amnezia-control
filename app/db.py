"""SQLite: подключение, миграции и простые хелперы."""
import secrets
import sqlite3
import uuid
from datetime import datetime

from .config import DB_PATH

db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row

ROUTE_SCHEMAS = (
    """CREATE TABLE IF NOT EXISTS route_overrides (key TEXT PRIMARY KEY,
        custom INTEGER NOT NULL DEFAULT 0, title TEXT, topic TEXT,
        extra_domains TEXT NOT NULL DEFAULT '[]', extra_cidrs TEXT NOT NULL DEFAULT '[]',
        excluded_domains TEXT NOT NULL DEFAULT '[]', excluded_cidrs TEXT NOT NULL DEFAULT '[]',
        hidden INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS route_prefs (chat_id INTEGER PRIMARY KEY,
        mode TEXT NOT NULL DEFAULT 'include', services TEXT NOT NULL DEFAULT '[]', updated TEXT)""",
)

# These tables were originally created by runtime modules. They also belong to
# the supported legacy backup schema, including inactive block-check history.
LEGACY_SCHEMAS = (
    """CREATE TABLE IF NOT EXISTS broadcasts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, admin_id INTEGER, status TEXT,
        created TEXT, options TEXT, target INTEGER, scheduled_at REAL, started_at REAL,
        finished_at REAL, progress_chat INTEGER, progress_msg INTEGER,
        total INTEGER NOT NULL DEFAULT 0, emoji_fallback INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS bc_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT, bc_id INTEGER, chat_id INTEGER, message_id INTEGER,
        media_group_id TEXT, kind TEXT, meta TEXT)""",
    """CREATE TABLE IF NOT EXISTS bc_queue (
        bc_id INTEGER, chat_id INTEGER, status TEXT NOT NULL DEFAULT 'pending',
        message_ids TEXT, error TEXT, sent_at REAL, PRIMARY KEY(bc_id, chat_id))""",
    """CREATE TABLE IF NOT EXISTS conversations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, direction TEXT, admin_id INTEGER,
        ts TEXT, summary TEXT, src_chat INTEGER, src_msg INTEGER, bc_id INTEGER)""",
    """CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, started_at REAL, closed_at REAL,
        old_ip TEXT, dns_ip TEXT, protocols TEXT, new_ip TEXT, notified_dns TEXT,
        notified_bad_ip TEXT, wrong_dns TEXT, last_check REAL, details TEXT)""",
    """CREATE TABLE IF NOT EXISTS incident_notified (incident_id INTEGER,
        chat_id INTEGER, PRIMARY KEY(incident_id, chat_id))""",
    """CREATE TABLE IF NOT EXISTS block_checks (target TEXT PRIMARY KEY,
        blocked INTEGER, checked_at REAL, details TEXT)""",
)


BOT_SCHEMAS = (
    # request messages sent to the admins, to replace them once somebody decides
    """CREATE TABLE IF NOT EXISTS access_notices (
        chat_id INTEGER NOT NULL, admin_id INTEGER NOT NULL, message_id INTEGER NOT NULL,
        opened INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(chat_id, admin_id))""",
    """CREATE TABLE IF NOT EXISTS donations (
        id TEXT PRIMARY KEY, chat_id INTEGER NOT NULL, amount INTEGER NOT NULL,
        status TEXT NOT NULL, payment_id TEXT UNIQUE, url TEXT, test INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL, checked_at REAL NOT NULL DEFAULT 0, paid_at REAL,
        notified INTEGER NOT NULL DEFAULT 0)""",
    # the sum to collect; only donations paid after `since` count towards it
    """CREATE TABLE IF NOT EXISTS donation_goal (id INTEGER PRIMARY KEY CHECK(id=1),
        amount INTEGER NOT NULL, since REAL NOT NULL)""",
)


def init_db(connection=None):
    """Initialize a supplied staging connection without touching the live DB."""
    _initialize(db if connection is None else connection)


def _initialize(db):
    cols = [r[1] for r in db.execute("PRAGMA table_info(users)")]
    db.execute("""CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, name TEXT,
        ip TEXT, priv TEXT, pub TEXT, psk TEXT, created TEXT)""")
    if "pub" in cols:   # миграция со старой версии (один конфиг на человека)
        db.execute("""INSERT INTO devices (chat_id, name, ip, priv, pub, psk, created)
                      SELECT chat_id, 'Устройство 1', ip, priv, pub, psk, created
                      FROM users WHERE pub IS NOT NULL""")
        db.execute("ALTER TABLE users RENAME TO users_old")
        db.execute("""CREATE TABLE users (chat_id INTEGER PRIMARY KEY, username TEXT,
                      name TEXT, status TEXT, created TEXT)""")
        db.execute("INSERT INTO users SELECT chat_id, username, name, status, created FROM users_old")
        db.execute("DROP TABLE users_old")
    db.execute("""CREATE TABLE IF NOT EXISTS users (chat_id INTEGER PRIMARY KEY,
                  username TEXT, name TEXT, status TEXT, created TEXT)""")
    # личный лимит устройств (NULL = общий MAX_DEVICES)
    if "max_devices" not in [r[1] for r in db.execute("PRAGMA table_info(users)")]:
        db.execute("ALTER TABLE users ADD COLUMN max_devices INTEGER")
    # учёт трафика: *_total — накоплено, *_last — последнее показание счётчика awg
    # (счётчики awg сбрасываются при перезапуске сервера, поэтому копим дельты);
    # у пользователя — трафик уже удалённых устройств
    for table_, cols_ in (("devices", ("rx_total", "tx_total", "rx_last", "tx_last")),
                          ("users", ("rx_deleted", "tx_deleted"))):
        have = [r[1] for r in db.execute(f"PRAGMA table_info({table_})")]
        for c in cols_:
            if c not in have:
                db.execute(f"ALTER TABLE {table_} ADD COLUMN {c} INTEGER NOT NULL DEFAULT 0")
    # протоколы, установленные/известные боту: порты, ключи, SNI и т.п. в settings (JSON)
    db.execute("""CREATE TABLE IF NOT EXISTS protocols (id TEXT PRIMARY KEY, origin TEXT,
                  container TEXT, settings TEXT, installed_at TEXT)""")
    # подписка (VLESS / Hysteria2): общие для всех устройств человека креды и токен ссылки;
    # last_seen_bot — последнее действие в боте, last_online — последний онлайн в любом протоколе
    have = [r[1] for r in db.execute("PRAGMA table_info(users)")]
    for c, typ in (("uuid", "TEXT"), ("hy2_pass", "TEXT"), ("sub_token", "TEXT"),
                   ("last_seen_bot", "TEXT"), ("last_online", "TEXT"),
                   ("blocked_bot", "INTEGER NOT NULL DEFAULT 0")):
        if c not in have:
            db.execute(f"ALTER TABLE users ADD COLUMN {c} {typ}")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_sub_token ON users(sub_token)")
    # устройства, забиравшие подписку (по HWID из заголовков клиента)
    db.execute("""CREATE TABLE IF NOT EXISTS sub_devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, hwid TEXT, os TEXT, model TEXT,
        app TEXT, first_seen TEXT, last_seen TEXT, UNIQUE(chat_id, hwid))""")
    # когда пользователю последний раз писали о превышении лимита устройств
    db.execute("""CREATE TABLE IF NOT EXISTS limit_notices (chat_id INTEGER, hwid TEXT,
                  sent_at REAL, PRIMARY KEY(chat_id, hwid))""")
    # трафик Xray/Hysteria2 — по пользователю (у AWG — по устройствам, в devices);
    # owner_kind: "user" (owner_id = chat_id)
    db.execute("""CREATE TABLE IF NOT EXISTS traffic (owner_kind TEXT, owner_id INTEGER,
                  proto TEXT, rx_total INTEGER NOT NULL DEFAULT 0,
                  tx_total INTEGER NOT NULL DEFAULT 0, rx_last INTEGER NOT NULL DEFAULT 0,
                  tx_last INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(owner_kind, owner_id, proto))""")
    # last_seen — когда человек последний раз был в сети именно в этом протоколе
    if "last_seen" not in [r[1] for r in db.execute("PRAGMA table_info(traffic)")]:
        db.execute("ALTER TABLE traffic ADD COLUMN last_seen TEXT")
    for sql in (*ROUTE_SCHEMAS, *LEGACY_SCHEMAS, *BOT_SCHEMAS):
        db.execute(sql)
    if "bc_id" not in [row[1] for row in db.execute("PRAGMA table_info(conversations)")]:
        db.execute("ALTER TABLE conversations ADD COLUMN bc_id INTEGER")
    from .inventory import migrate
    migrate(db)
    from .jobs import migrate as migrate_jobs
    migrate_jobs(db)
    from .ssh import migrate as migrate_ssh
    migrate_ssh(db)
    from .node_setup import migrate as migrate_setup
    migrate_setup(db)
    from .node_reports import migrate as migrate_reports
    migrate_reports(db)
    from .node_agent_setup import migrate as migrate_agent
    migrate_agent(db)
    from .link_setup import migrate as migrate_links
    migrate_links(db)
    from .bot_egress import migrate as migrate_egress
    migrate_egress(db)
    from .link_checks import migrate as migrate_checks
    migrate_checks(db)
    from .server_routes import migrate as migrate_server_routes
    migrate_server_routes(db)
    from .migration_jobs import migrate as migrate_transfer_jobs
    migrate_transfer_jobs(db)
    from .site_requests import migrate as migrate_site_requests
    migrate_site_requests(db)
    from .cascade_bootstrap import migrate as migrate_cascade
    migrate_cascade(db)
    from .foreign_replacement import migrate as migrate_replacement
    migrate_replacement(db)
    db.commit()


def protocol_row(pid: str):
    return db.execute("SELECT * FROM protocols WHERE id=?", (pid,)).fetchone()


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def get_user(chat_id: int):
    return db.execute("SELECT * FROM users WHERE chat_id=?", (chat_id,)).fetchone()


def set_user(chat_id: int, **fields):
    if get_user(chat_id) is None:
        db.execute("INSERT INTO users (chat_id, created) VALUES (?, ?)", (chat_id, now()))
    for k, v in fields.items():
        db.execute(f"UPDATE users SET {k}=? WHERE chat_id=?", (v, chat_id))
    db.commit()


def user_devices(chat_id: int):
    return db.execute("SELECT * FROM devices WHERE chat_id=? ORDER BY id", (chat_id,)).fetchall()


def get_device(dev_id: int):
    return db.execute("SELECT * FROM devices WHERE id=?", (dev_id,)).fetchone()


def sub_devices(chat_id: int):
    return db.execute("SELECT * FROM sub_devices WHERE chat_id=? ORDER BY last_seen DESC",
                      (chat_id,)).fetchall()


def devices_count(chat_id: int) -> int:
    """Все устройства человека для лимита: AWG-устройства + устройства подписки."""
    return (db.execute("SELECT COUNT(*) FROM devices WHERE chat_id=?", (chat_id,)).fetchone()[0]
            + db.execute("SELECT COUNT(*) FROM sub_devices WHERE chat_id=?",
                         (chat_id,)).fetchone()[0])


def new_token() -> str:
    return secrets.token_urlsafe(32)


def ensure_creds(chat_id: int) -> sqlite3.Row:
    """Сгенерировать UUID (VLESS), пароль Hysteria2 и токен подписки, если их ещё нет."""
    u = get_user(chat_id)
    fields = {}
    if not u["uuid"]:
        fields["uuid"] = str(uuid.uuid4())
    if not u["hy2_pass"]:
        fields["hy2_pass"] = secrets.token_urlsafe(18)
    if not u["sub_token"]:
        fields["sub_token"] = new_token()
    if fields:
        set_user(chat_id, **fields)
    return get_user(chat_id)


def active_user_ids() -> list[int]:
    """Люди с доступом (одобренные; админы одобряются при первом /start)."""
    return [r[0] for r in db.execute("SELECT chat_id FROM users WHERE status='approved'")]


def touch_bot(chat_id: int) -> None:
    db.execute("UPDATE users SET last_seen_bot=?, blocked_bot=0 WHERE chat_id=?", (now(), chat_id))
    db.commit()


def bot_pubs() -> set[str]:
    return {r["pub"] for r in db.execute("SELECT pub FROM devices")}


init_db()

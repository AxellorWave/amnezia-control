"""Authenticated node reports and durable address events, independent of Telegram."""
import hashlib
import ipaddress
import json
import contextlib
import secrets
import sqlite3
import time
import uuid

from aiohttp import web
from cryptography import x509

from .inventory import _transaction
from .node_pki import migrate as migrate_pki


def migrate(conn):
    migrate_pki(conn)
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS node_report_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
        versions = {row[0] for row in conn.execute("SELECT version FROM node_report_migrations")}
        if versions - {1, 2}:
            raise RuntimeError("node reporting schema is newer than this application")
        if 1 not in versions:
            conn.execute("""CREATE TABLE IF NOT EXISTS node_reports (
                node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id), sequence INTEGER NOT NULL,
                payload_hash TEXT NOT NULL, addresses TEXT NOT NULL, condition TEXT NOT NULL, seen_at REAL NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS node_report_events (
                id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
                kind TEXT NOT NULL, details TEXT NOT NULL, created_at REAL NOT NULL,
                delivered INTEGER NOT NULL DEFAULT 0)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS node_address_candidates (
                node_id TEXT NOT NULL REFERENCES nodes(id), role TEXT NOT NULL CHECK(role IN ('link_a','link_b')),
                address TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','verified','rejected')),
                detected_at REAL NOT NULL, PRIMARY KEY(node_id,role,address))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS node_event_deliveries (
                event_id TEXT NOT NULL REFERENCES node_report_events(id), admin_id INTEGER NOT NULL,
                delivered_at REAL NOT NULL, PRIMARY KEY(event_id,admin_id))""")
            conn.execute("INSERT INTO node_report_migrations VALUES (1, ?)", (time.time(),))
        if 2 in versions:
            return
        # Candidates may now name EXIT; only an administrator decision uses them.
        conn.execute("ALTER TABLE node_address_candidates RENAME TO node_address_candidates_v1")
        conn.execute("""CREATE TABLE node_address_candidates (
            node_id TEXT NOT NULL REFERENCES nodes(id), role TEXT NOT NULL CHECK(role IN ('exit','link_a','link_b')),
            address TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','verified','rejected')),
            detected_at REAL NOT NULL, PRIMARY KEY(node_id,role,address))""")
        conn.execute("INSERT INTO node_address_candidates SELECT * FROM node_address_candidates_v1")
        conn.execute("DROP TABLE node_address_candidates_v1")
        conn.execute("""CREATE TABLE node_address_prompts (
            id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
            address TEXT NOT NULL, condition TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','queued','dismissed','stale')),
            role TEXT CHECK(role IS NULL OR role IN ('exit','link_a','link_b')),
            job_id TEXT, decided_by INTEGER, decided_at REAL, created_at REAL NOT NULL,
            UNIQUE(node_id,address,condition))""")
        conn.execute("INSERT INTO node_report_migrations VALUES (2, ?)", (time.time(),))


@contextlib.contextmanager
def _write_lock(conn):
    """Take the database write lock before the first read.

    A deferred transaction that reads first cannot wait for another writer when
    it upgrades to a write: SQLite answers "database is locked" at once. Taking
    the lock up front lets the busy timeout do its work.
    """
    if conn.in_transaction:
        with _transaction(conn):
            yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.rollback()
        raise
    conn.commit()


def _database_busy(error):
    return isinstance(error, sqlite3.OperationalError) and ("locked" in str(error) or "busy" in str(error))


def accept_report(conn, certificate_der, payload, *, now=None):
    now = time.time() if now is None else now
    if (not isinstance(payload, dict) or set(payload) != {"version", "node_id", "sequence", "addresses", "source"}
            or type(payload["version"]) is not int or payload["version"] != 1 or type(payload["sequence"]) is not int
            or not 1 <= payload["sequence"] < 2 ** 62 or payload["source"] != "interfaces"):
        raise web.HTTPBadRequest(text="unsupported report format")
    if not isinstance(payload["addresses"], list) or len(payload["addresses"]) > 32:
        raise web.HTTPBadRequest(text="invalid address inventory")
    addresses = set()
    try:
        node_id = str(uuid.UUID(payload["node_id"]))
        for value in payload["addresses"]:
            if not isinstance(value, str):
                raise ValueError()
            address = ipaddress.IPv4Address(value)
            if not address.is_global or address.is_multicast:
                raise ValueError()
            addresses.add(str(address))
        cert = x509.load_der_x509_certificate(certificate_der)
        expected_uri = "urn:amnezia-control:node:" + node_id
        if expected_uri not in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier):
            raise ValueError()
    except (ValueError, TypeError, x509.ExtensionNotFound):
        raise web.HTTPForbidden(text="node identity mismatch") from None
    fingerprint = hashlib.sha256(certificate_der).hexdigest()
    normalized = dict(payload, addresses=sorted(addresses))
    payload_hash = hashlib.sha256(json.dumps(normalized, sort_keys=True).encode()).hexdigest()
    with _write_lock(conn):
        row = conn.execute("""SELECT node_id,state,expires_at FROM node_certificates WHERE fingerprint=?""", (fingerprint,)).fetchone()
        if not row or row[0] != node_id or row[1] == "revoked" or row[2] <= now:
            raise web.HTTPForbidden(text="node credential is inactive")
        previous = conn.execute("SELECT sequence,payload_hash,condition FROM node_reports WHERE node_id=?", (node_id,)).fetchone()
        if previous and payload["sequence"] <= previous[0]:
            if payload["sequence"] == previous[0] and payload_hash == previous[1]:
                return {"accepted": True, "sequence": payload["sequence"], "duplicate": True}
            raise web.HTTPConflict(text=json.dumps({"next_sequence": previous[0] + 1}), content_type="application/json")
        if row[1] == "pending":
            conn.execute("UPDATE node_certificates SET state='revoked' WHERE node_id=? AND state='active'", (node_id,))
            conn.execute("UPDATE node_certificates SET state='active' WHERE fingerprint=?", (fingerprint,))
        if row[2] - now < 7 * 86400:
            event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "node-certificate-expiring:" + fingerprint))
            conn.execute("INSERT OR IGNORE INTO node_report_events VALUES (?, ?, 'certificate_expiring', ?, ?, 0)",
                         (event_id, node_id, json.dumps({"expires_at": row[2]}), now))
        roles = dict(conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (node_id,)).fetchall())
        missing = sorted(role for role, address in roles.items() if address not in addresses)
        new = sorted(addresses - set(roles.values()))
        condition = json.dumps({"missing": missing, "new": new}, sort_keys=True)
        if not previous or previous[2] != condition:
            kind = "agent_online" if not previous else "addresses_changed"
            if "exit" in missing:
                kind = "exit_missing"
            elif len(missing) == 1 and missing[0] in ("link_a", "link_b") and len(new) == 1 and "exit" in roles:
                kind = "replacement_candidate"
            elif missing:
                kind = "ambiguous_address_change"
            # Earlier questions no longer describe the reported address set.
            conn.execute("UPDATE node_address_prompts SET state='stale' WHERE node_id=? AND state='pending' AND condition<>?",
                         (node_id, condition))
            if missing and new:
                # Every new address may take any missing role; an administrator decides.
                for address in new:
                    for role in missing:
                        conn.execute("""INSERT OR IGNORE INTO node_address_candidates VALUES (?, ?, ?, 'pending', ?)""",
                                     (node_id, role, address, now))
                    conn.execute("""INSERT INTO node_address_prompts (id,node_id,address,condition,state,created_at)
                        VALUES (?, ?, ?, ?, 'pending', ?) ON CONFLICT(node_id,address,condition)
                        DO UPDATE SET state='pending' WHERE state='stale'""",
                                 (secrets.token_hex(6), node_id, address, condition, now))
            conn.execute("INSERT INTO node_report_events VALUES (?, ?, ?, ?, ?, 0)",
                         (str(uuid.uuid4()), node_id, kind, condition, now))
        conn.execute("""INSERT INTO node_reports VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET sequence=excluded.sequence,payload_hash=excluded.payload_hash,
            addresses=excluded.addresses,condition=excluded.condition,seen_at=excluded.seen_at""",
                     (node_id, payload["sequence"], payload_hash, json.dumps(sorted(addresses)), condition, now))
    return {"accepted": True, "sequence": payload["sequence"], "duplicate": False}


def create_app(conn):
    migrate(conn)
    async def report(request):
        peer = request.transport.get_extra_info("ssl_object") if request.transport else None
        if peer is None or not peer.getpeercert(binary_form=True):
            raise web.HTTPForbidden(text="mutual TLS required")
        try:
            payload = await request.json()
        except (ValueError, TypeError):
            raise web.HTTPBadRequest(text="invalid JSON") from None
        try:
            return web.json_response(accept_report(conn, peer.getpeercert(binary_form=True), payload))
        except sqlite3.OperationalError as error:
            if not _database_busy(error):
                raise
            # The agent sends the same frame again on its next round.
            return web.json_response({"accepted": False, "error": "busy"}, status=503, headers={"Retry-After": "15"})
    app = web.Application(client_max_size=16384)
    app.router.add_post("/node/report", report)
    return app


LINK_EVENTS = {"link_unavailable", "link_recovered", "link_switched", "link_switch_failed",
               "all_links_unavailable", "link_path_recovered", "udp_fallback", "udp_restored"}
LINK_NAMES = {"link_a": "LINK-A", "link_b": "LINK-B"}


def ingest_link_events(conn, path):
    """Copy link monitor events written on this host into the durable event queue.

    The file is written by the root-owned routing watchdog; ids make repeated
    reads harmless. Malformed entries are skipped, never trusted.
    """
    try:
        with open(path, encoding="utf-8") as file:
            entries = json.load(file)
    except (OSError, ValueError):
        return 0
    added = 0
    if not isinstance(entries, list):
        return 0
    with _transaction(conn):
        for entry in entries[-100:]:
            try:
                identifier = str(uuid.UUID(entry["id"]))
                kind, created, details = entry["kind"], float(entry["created_at"]), entry["details"]
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if kind not in LINK_EVENTS or not isinstance(details, dict):
                continue
            cursor = conn.execute("INSERT OR IGNORE INTO node_report_events VALUES (?, 'local', ?, ?, ?, 0)",
                                  (identifier, kind, json.dumps(details, sort_keys=True), created))
            added += cursor.rowcount
    return added


def link_event_text(kind, details):
    role = LINK_NAMES.get(details.get("role"), "")
    active = LINK_NAMES.get(details.get("active"), "")
    previous = LINK_NAMES.get(details.get("previous"), "")
    exit_address = details.get("exit") or "прежний"
    if kind == "link_unavailable":
        return f"{role} не отвечает три проверки подряд."
    if kind == "link_recovered":
        return f"{role} снова проходит проверки. Обратно автоматически не переключаю."
    if kind == "link_switched":
        return (f"{previous} не отвечал, трафик переведён на {active}. EXIT не менялся: {exit_address}. "
                "Обратно автоматически не переключаю.")
    if kind == "udp_fallback":
        return (f"Hysteria2 через {role} не отвечает три проверки подряд: UDP (звонки, игры, QUIC) "
                "временно идёт внутри VLESS. Сайты работают как прежде.")
    if kind == "udp_restored":
        return f"Hysteria2 через {role} снова работает, UDP вернулся на него."
    if kind == "link_switch_failed":
        return f"Переключиться не удалось, остаётся {active}. Проверь каналы в админке."
    if kind == "all_links_unavailable":
        links = ("Единственный канал до зарубежного сервера не работает" if details.get("links") == 1
                 else "Оба канала до зарубежного сервера не работают")
        return (links + ". Зарубежные сайты заблокированы, "
                "российские открываются напрямую. Проверь зарубежный сервер у хостера.")
    return f"Связь с зарубежным сервером восстановлена, активен {active}."


ADDRESS_EVENTS = ("addresses_changed", "exit_missing", "replacement_candidate", "ambiguous_address_change")


async def deliver_notifications(conn, bot, admin_ids, *, send=None):
    from .ui import notify, esc
    send = send or notify
    admin_ids = sorted(set(admin_ids))
    if not admin_ids:
        return
    titles = {"resource_high": "Высокая нагрузка на сервер: три последовательных замера выше 90%",
              "resource_recovered": "Нагрузка сервера вернулась ниже 80%",
              "agent_online": "Узел установил защищённую служебную связь",
              "addresses_changed": "Назначение адресов узла изменилось",
              "exit_missing": "Настроенный EXIT не обнаружен на интерфейсах узла. Автоматическая замена EXIT запрещена",
              "replacement_candidate": "Обнаружен кандидат на замену LINK. Он ещё не проверен и не принят в резерв",
              "ambiguous_address_change": "Изменение IP неоднозначно: требуется проверка ролей",
              "certificate_expiring": "Срок служебного сертификата истекает: требуется ротация",
              "agent_revoked": "Служебные сертификаты узла отозваны",
              "controller_address_changed": "IP российского сервера изменился",
              "link_unavailable": "Канал до зарубежного сервера не отвечает",
              "link_recovered": "Канал до зарубежного сервера восстановился",
              "link_switched": "Трафик переключён на резервный канал",
              "link_switch_failed": "Не удалось переключиться на резервный канал",
              "all_links_unavailable": "Каналы до зарубежного сервера недоступны",
              "link_path_recovered": "Связь с зарубежным сервером восстановлена",
              "udp_fallback": "UDP переведён внутрь VLESS",
              "udp_restored": "UDP снова идёт через Hysteria2",
              "link_cert_renewed": "Сертификат каналов до зарубежного сервера продлён",
              "link_ca_expiring": "Служебный CA каналов скоро истечёт"}
    events = conn.execute("SELECT * FROM node_report_events WHERE delivered=0 ORDER BY created_at LIMIT 50").fetchall()
    for event in events:
        for admin_id in admin_ids:
            if conn.execute("SELECT 1 FROM node_event_deliveries WHERE event_id=? AND admin_id=?", (event["id"], admin_id)).fetchone():
                continue
            details = event['details']
            if event['kind'] in ('resource_high', 'resource_recovered'):
                data = json.loads(details)
                metric = {'cpu': 'Процессор', 'memory': 'Память', 'disk': 'Диск'}.get(data['metric'], 'Ресурс')
                node = conn.execute('SELECT name FROM nodes WHERE id=?', (event['node_id'],)).fetchone()
                details = (node[0] if node else 'Сервер') + ' · ' + metric + f": {data['percent']:.1f}%"
            elif event['kind'] in LINK_EVENTS:
                data = json.loads(details)
                details = (link_event_text(event['kind'], data) + " Замечено: "
                           + time.strftime("%d.%m %H:%M:%S UTC", time.gmtime(event['created_at'])) + ".")
            elif event['kind'] in ('link_cert_renewed', 'link_ca_expiring'):
                until = time.strftime("%d.%m.%Y", time.gmtime(json.loads(details)['expires_at']))
                details = (f"Новый сертификат действует до {until}; каналы перезапускались на несколько секунд."
                           if event['kind'] == 'link_cert_renewed' else
                           f"CA каналов действует до {until}; после этого сертификат продлить нельзя. "
                           "Перед сроком замени зарубежный сервер через deploy.sh: каналы получат новый CA.")
            elif event['kind'] == 'controller_address_changed':
                data = json.loads(details)
                details = (f"{data['old']} → {data['new']}. Управление переключено само. "
                           "Если A-записи доменов VPN и подписок ещё указывают на старый IP, поменяй их у DNS-провайдера.")
            text = (f"<h3>{esc(titles.get(event['kind'], 'Событие управляемого узла'))}</h3>"
                    f"<p>Узел: <code>{esc(event['node_id'])}</code></p>"
                    f"<p>{esc(details)}</p>")
            markup = None
            if event['kind'] in ADDRESS_EVENTS:
                from .address_changes import prompt_view
                text, markup = prompt_view(conn, event['node_id'], event['details'], text)
            try:
                sent = await (send(bot, admin_id, text, markup) if markup else send(bot, admin_id, text))
            except Exception:
                sent = False
            if sent:
                with _transaction(conn):
                    conn.execute("INSERT OR IGNORE INTO node_event_deliveries VALUES (?, ?, ?)", (event["id"], admin_id, time.time()))
        count = conn.execute("SELECT COUNT(*) FROM node_event_deliveries WHERE event_id=? AND admin_id IN (" +
                             ",".join("?" for _ in admin_ids) + ")", (event["id"], *admin_ids)).fetchone()[0]
        if count == len(admin_ids):
            with _transaction(conn):
                conn.execute("UPDATE node_report_events SET delivered=1 WHERE id=?", (event["id"],))


async def notifications_loop(bot, *, poll_interval=15):
    import asyncio
    import sqlite3
    from .config import ADMIN_IDS, DB_PATH
    conn = sqlite3.connect(DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    migrate(conn)
    try:
        import os
        events_file = os.getenv("LINK_EVENTS_FILE", "/egress/link-events.json")
        while True:
            try:
                ingest_link_events(conn, events_file)
            except Exception:
                pass
            try:
                await deliver_notifications(conn, bot, ADMIN_IDS)
            except Exception:
                pass  # Events remain durable; no raw network/credential exceptions are logged.
            await asyncio.sleep(poll_interval)
    finally:
        conn.close()

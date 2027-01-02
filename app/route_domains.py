"""Domains the administrator sends abroad by hand, and groups kept in Russia.

They reach the controller host's DNS steering (`set_dns_domains`) together
with the selected groups' domains: a change is applied at once by a small
job, and every policy apply sends the full list again.
"""
import re
from urllib.parse import urlsplit

from .inventory import _transaction
from .remote_node import DNS_NAME

MAX_DOMAINS = 2000


def migrate(conn):
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS server_route_domains (domain TEXT PRIMARY KEY, added_at REAL NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS server_route_direct (service TEXT PRIMARY KEY)")


def direct_services(conn):
    """Service groups whose domains leave through Russia, whatever the IP lists say."""
    migrate(conn)
    return [row[0] for row in conn.execute("SELECT service FROM server_route_direct ORDER BY service")]


def set_direct(conn, service, enabled):
    migrate(conn)
    with _transaction(conn):
        if enabled:
            conn.execute("INSERT OR IGNORE INTO server_route_direct VALUES (?)", (service,))
        else:
            conn.execute("DELETE FROM server_route_direct WHERE service=?", (service,))


def load(conn):
    migrate(conn)
    return [row[0] for row in conn.execute("SELECT domain FROM server_route_domains ORDER BY domain")]


def normalize(value):
    """A link, `www.site.com/path` or a bare name → `site.com`-style name, or None."""
    value = value.strip().strip(",;").lower()
    if not value or value.startswith("#"):
        return None
    if "://" not in value:
        value = "//" + value
    try:
        host = urlsplit(value).hostname or ""
        host = host.strip(".").encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return None
    if host.startswith("www."):
        host = host[4:]  # subdomains are included anyway
    return host if len(host) <= 253 and DNS_NAME.fullmatch(host) else None


def parse(raw):
    """(valid names, rejected entries) from text: one per line, or separated by spaces/commas."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    names, rejected = [], []
    for item in re.split(r"[\s,;]+", text):
        if not item or item.startswith("#"):
            continue
        name = normalize(item)
        if name:
            names.append(name)
        else:
            rejected.append(item)
    return list(dict.fromkeys(names)), rejected


def update(conn, *, add=(), remove=(), clear=False, clock):
    migrate(conn)
    with _transaction(conn):
        if clear:
            conn.execute("DELETE FROM server_route_domains")
        conn.executemany("DELETE FROM server_route_domains WHERE domain=?", [(name,) for name in remove])
        conn.executemany("INSERT OR IGNORE INTO server_route_domains VALUES (?,?)", [(name, clock()) for name in add])
        if conn.execute("SELECT COUNT(*) FROM server_route_domains").fetchone()[0] > MAX_DOMAINS:
            raise ValueError("too_many_domains")
    return load(conn)

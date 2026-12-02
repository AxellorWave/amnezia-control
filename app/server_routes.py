"""Versioned IPv4 policy inputs; failed sources retain their last valid data."""
import hashlib
import ipaddress
import json
import time
import uuid

from .inventory import _transaction


MAX_NETWORKS = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024
NONPUBLIC_V4 = tuple(map(ipaddress.IPv4Network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")))


class PolicyError(ValueError):
    pass


def normalize_networks(values):
    values = list(values)
    if len(values) > MAX_NETWORKS:
        raise PolicyError("too_many_networks")
    networks = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except (ValueError, TypeError):
            raise PolicyError("invalid_network") from None
        if network.version != 4:
            raise PolicyError("ipv6_not_enabled")
        if (not network.network_address.is_global or not network.broadcast_address.is_global
                or any(network.overlaps(reserved) for reserved in NONPUBLIC_V4)):
            raise PolicyError("nonpublic_network")
        networks.append(network)
    return [str(network) for network in ipaddress.collapse_addresses(networks)]


def parse_ip_file(raw):
    return normalize_networks(_file_entries(raw))


def _file_entries(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_FILE_BYTES:
        raise PolicyError("file_too_large")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise PolicyError("invalid_encoding") from None
    entries = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.extend(line.replace(",", " ").replace(";", " ").split())
    if not entries:
        raise PolicyError("empty_source")
    if len(entries) > MAX_NETWORKS:
        raise PolicyError("too_many_networks")
    return entries


def parse_source_file(raw):
    """Keep public IPv4 portions of mixed upstream lists; manual files stay strict."""
    networks, ignored_v6 = [], 0
    for entry in _file_entries(raw):
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise PolicyError("invalid_network") from None
        if network.version == 6:
            ignored_v6 += 1
        elif network.prefixlen == 0:
            raise PolicyError("nonpublic_network")
        else:
            networks.append(network)
    collapsed = [str(value) for value in ipaddress.collapse_addresses(networks)]
    public = normalize_networks(_subtract(collapsed, [str(value) for value in NONPUBLIC_V4]))
    if not public:
        raise PolicyError("empty_source")
    filtered = [str(value) for value in NONPUBLIC_V4 if any(value.overlaps(network) for network in networks)]
    return public, ignored_v6, filtered


def migrate(conn):
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_sources (
            service TEXT NOT NULL, url TEXT NOT NULL, networks TEXT NOT NULL DEFAULT '[]',
            checked_at REAL NOT NULL, succeeded_at REAL, error_code TEXT,
            PRIMARY KEY(service,url))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_versions (
            id TEXT PRIMARY KEY, parent_id TEXT REFERENCES server_route_versions(id),
            policy TEXT NOT NULL, digest TEXT NOT NULL, origins TEXT NOT NULL, selection TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('draft','applied','failed')),
            created_at REAL NOT NULL, applied_at REAL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_settings (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            services TEXT NOT NULL, manual_foreign TEXT NOT NULL, manual_direct TEXT NOT NULL,
            current_version TEXT REFERENCES server_route_versions(id))""")
        conn.execute("INSERT OR IGNORE INTO server_route_settings VALUES (1,'[]','[]','[]',NULL)")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_apply_plans (
            id TEXT PRIMARY KEY REFERENCES server_route_versions(id), node_id TEXT NOT NULL,
            host_revision INTEGER NOT NULL, expected_exit TEXT NOT NULL, expected_previous TEXT)""")
        conn.execute("CREATE TABLE IF NOT EXISTS server_route_refresh_plans (id TEXT PRIMARY KEY, services TEXT NOT NULL)")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_refresh_results (
            job_id TEXT PRIMARY KEY REFERENCES server_jobs(id), total INTEGER NOT NULL,
            succeeded INTEGER NOT NULL, failed INTEGER NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_source_filters (
            service TEXT NOT NULL, url TEXT NOT NULL, ignored_ipv6 INTEGER NOT NULL,
            excluded TEXT NOT NULL, PRIMARY KEY(service,url))""")
        conn.execute("""CREATE TABLE IF NOT EXISTS server_route_group_plans (
            revision INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
            services TEXT NOT NULL, request TEXT NOT NULL, unavailable TEXT NOT NULL DEFAULT '[]',
            applied_version TEXT REFERENCES server_route_versions(id))""")


def record_source(conn, service, url, *, raw=None, error=None, clock=time.time):
    """A failure changes health metadata, never the active source networks."""
    migrate(conn)
    networks = None
    if error is None:
        try:
            networks, ignored_v6, excluded = parse_source_file(raw)
        except PolicyError as problem:
            error = str(problem)
    allowed_errors = {"fetch_failed", "empty_source", "file_too_large", "invalid_encoding",
                      "invalid_network", "ipv6_not_enabled", "nonpublic_network", "too_many_networks"}
    if error is not None and error not in allowed_errors:
        raise PolicyError("invalid_source_status")
    stamp = clock()
    with _transaction(conn):
        conn.execute("""INSERT OR IGNORE INTO server_route_sources
            (service,url,checked_at) VALUES (?,?,?)""", (service, url, stamp))
        if error is None:
            conn.execute("INSERT OR REPLACE INTO server_route_source_filters VALUES (?,?,?,?)",
                         (service, url, ignored_v6, json.dumps(excluded)))
            conn.execute("""UPDATE server_route_sources SET networks=?,checked_at=?,succeeded_at=?,error_code=NULL
                WHERE service=? AND url=?""", (json.dumps(networks), stamp, stamp, service, url))
        else:
            conn.execute("UPDATE server_route_sources SET checked_at=?,error_code=? WHERE service=? AND url=?",
                         (stamp, error, service, url))
    return error is None


def _subtract(networks, excluded):
    result, index = [], 0
    exclusions = list(map(ipaddress.IPv4Network, excluded))
    for network in map(ipaddress.IPv4Network, networks):
        cursor, end = int(network.network_address), int(network.broadcast_address)
        while index < len(exclusions) and int(exclusions[index].broadcast_address) < cursor:
            index += 1
        current = index
        while current < len(exclusions) and int(exclusions[current].network_address) <= end:
            first, last = int(exclusions[current].network_address), int(exclusions[current].broadcast_address)
            if first > cursor:
                result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(first - 1)))
            cursor = max(cursor, last + 1)
            if cursor > end:
                break
            current += 1
        if cursor <= end:
            result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(cursor), ipaddress.IPv4Address(end)))
        if len(result) > MAX_NETWORKS:
            raise PolicyError("too_many_networks")
    return list(map(str, result))


def _conflicts(foreign, direct):
    conflicts, index = [], 0
    direct = list(map(ipaddress.IPv4Network, direct))
    for network in map(ipaddress.IPv4Network, foreign):
        while index < len(direct) and direct[index].broadcast_address < network.network_address:
            index += 1
        if index < len(direct) and direct[index].network_address <= network.broadcast_address:
            conflicts.append(str(network))
    return conflicts


def build_preview(conn, catalog, services, *, manual_foreign=(), manual_direct=()):
    """Use explicit CIDRs only; domain resolution is a separate capability."""
    migrate(conn)
    services = sorted(set(services))
    if any(service not in catalog for service in services):
        raise PolicyError("unknown_service")
    origins, warnings, foreign = [], [], []
    manual_foreign, manual_direct = normalize_networks(manual_foreign), normalize_networks(manual_direct)
    for service in services:
        item = catalog[service]
        networks = list(item.get("cidrs", [])) + list(item.get("extra_cidrs", []))
        origins.append({"service": service, "source": "catalog", "networks": normalize_networks(item.get("cidrs", []))})
        origins.append({"service": service, "source": "manual", "networks": normalize_networks(item.get("extra_cidrs", []))})
        for kind, url in item.get("sources", []):
            if kind != "cidr":
                continue
            row = conn.execute("""SELECT networks,succeeded_at,error_code FROM server_route_sources
                WHERE service=? AND url=?""", (service, url)).fetchone()
            if row and row[1] is not None:
                values = normalize_networks(json.loads(row[0]))
                networks.extend(values)
                origins.append({"service": service, "source": url, "networks": values, "succeeded_at": row[1]})
            if not row or row[2]:
                warnings.append({"service": service, "source": url, "state": "stale" if row and row[1] is not None else "unavailable"})
        networks = _subtract(normalize_networks(networks), normalize_networks(item.get("excluded_cidrs", [])))
        if not networks:
            raise PolicyError("service_has_no_ipv4")
        foreign.extend(networks)
    foreign = normalize_networks(foreign + manual_foreign)
    current = conn.execute("""SELECT v.policy FROM server_route_settings s
        LEFT JOIN server_route_versions v ON v.id=s.current_version WHERE s.singleton=1""").fetchone()
    previous = json.loads(current[0]) if current and current[0] else {"foreign": [], "direct": []}
    conflicts = _conflicts(foreign, manual_direct)
    origins += [{"service": None, "source": "manual_foreign", "networks": manual_foreign},
                {"service": None, "source": "manual_direct", "networks": manual_direct}]
    policy = {"foreign": foreign, "direct": manual_direct, "ipv6": "blocked", "mode": "selected_foreign"}
    return {"policy": policy, "services": services, "manual_foreign": manual_foreign,
            "origins": origins, "warnings": warnings, "conflicts": conflicts,
            "wide_networks": [value for value in foreign + manual_direct if ipaddress.IPv4Network(value).prefixlen < 16],
            "added": sorted(set(foreign) - set(previous["foreign"])),
            "removed": sorted(set(previous["foreign"]) - set(foreign))}


def save_draft(conn, preview, *, clock=time.time):
    migrate(conn)
    policy = preview["policy"]
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    identifier = str(uuid.uuid4())
    with _transaction(conn):
        parent = conn.execute("SELECT current_version FROM server_route_settings WHERE singleton=1").fetchone()[0]
        selection = {"services": preview["services"], "manual_foreign": preview["manual_foreign"], "manual_direct": policy["direct"]}
        conn.execute("INSERT INTO server_route_versions VALUES (?,?,?,?,?,?,'draft',?,NULL)",
                     (identifier, parent, canonical, digest, json.dumps(preview["origins"]), json.dumps(selection), clock()))
    return identifier, digest

"""Apply reviewed policy snapshots through the restricted ingress executor."""
import asyncio
import ipaddress
import json
import uuid

from . import server_routes
from .bot_egress import egress_handler
from .node_setup import remote_call, SetupError
from .remote_node import DNS_CAPABILITY, DNS_DIRECT_CAPABILITY, DNS_NAME, VERSION, SERVICE_USER, USER_POLICY_CAPABILITY
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .vault import SecretUnavailable


def enqueue_refresh(store, services, *, request_id):
    from . import routes
    server_routes.migrate(store.conn)
    services = sorted(set(services))
    if not services or any(service not in routes.SERVICES for service in services):
        raise ValueError("choose service groups")
    identifier = str(uuid.uuid5(uuid.UUID(request_id), "refresh-route-sources"))
    with store._write():
        store.conn.execute("INSERT OR IGNORE INTO server_route_refresh_plans VALUES (?,?)", (identifier, json.dumps(services)))
    return store.enqueue("local", "inventory", request_id=request_id, parameters={"plan_ref": identifier})


def inventory_dispatch(vault_factory=configured_vault):
    from .link_checks import inventory_dispatch as original
    legacy = original(vault_factory)
    def handle(store, job):
        from . import routes
        from .route_sources import fetch_ips
        server_routes.migrate(store.conn)
        identifier = json.loads(job["parameters"]).get("plan_ref")
        plan = store.conn.execute("SELECT services FROM server_route_refresh_plans WHERE id=?", (identifier,)).fetchone()
        if not plan:
            return legacy(store, job)
        sources = [(service, url) for service in json.loads(plan[0])
                   for kind, url in routes.SERVICES.get(service, {}).get("sources", []) if kind == "cidr"]
        succeeded = failed = 0
        def checkpoint():
            store.checkpoint(job["id"], job["lease_token"], step="refresh_route_sources",
                             progress=5 + int(90 * (succeeded + failed) / max(1, len(sources))))
            with store._write():
                store._owned(job["id"], job["lease_token"], store.clock())
                store.conn.execute("INSERT OR REPLACE INTO server_route_refresh_results VALUES (?,?,?,?)",
                                   (job["id"], len(sources), succeeded, failed))
        checkpoint()
        for service, url in sources:
            try:
                raw = fetch_ips(url)
            except Exception:
                success = server_routes.record_source(store.conn, service, url, error="fetch_failed")
            else:
                success = server_routes.record_source(store.conn, service, url, raw=raw)
            succeeded += int(success)
            failed += int(not success)
            checkpoint()
    return handle


def enqueue_policy(store, identifier, confirmation, *, request_id, accept_wide=False):
    identifier = prepare_policy(store, identifier, confirmation, accept_wide=accept_wide)
    return store.enqueue("local", "apply_routes", request_id=request_id, parameters={"plan_ref": identifier})


def prepare_policy(store, identifier, confirmation, *, accept_wide=False):
    server_routes.migrate(store.conn)
    identifier = str(uuid.UUID(identifier))
    with store._write():
        version = store.conn.execute("SELECT * FROM server_route_versions WHERE id=? AND state='draft'", (identifier,)).fetchone()
        if not version or version["digest"][:16] != confirmation:
            raise ValueError("policy confirmation changed")
        policy = json.loads(version["policy"])
        import ipaddress
        if not accept_wide and any(ipaddress.IPv4Network(value).prefixlen < 16 for value in policy["foreign"] + policy["direct"]):
            raise ValueError("wide networks require explicit approval")
        current = store.conn.execute("SELECT current_version FROM server_route_settings WHERE singleton=1").fetchone()[0]
        if current != version["parent_id"]:
            raise ValueError("policy version changed")
        host = HostTrust(store.conn).get("local")
        gateway = store.conn.execute("""SELECT e.address FROM gateway_state g JOIN node_endpoints e
            ON e.node_id=g.node_id AND e.role='exit' WHERE g.singleton=1""").fetchone()
        if store.conn.execute("SELECT 1 FROM sqlite_master WHERE name='vless_gateways'").fetchone():
            vless = store.conn.execute("""SELECT e.address FROM vless_gateways g JOIN node_endpoints e
                ON e.node_id=g.node_id AND e.role='exit' WHERE g.state='active'""").fetchall()
            if len(vless) == 1:
                gateway = vless[0]
        if not host or not host["trusted_key"] or not gateway:
            raise ValueError("gateway is not configured")
        previous = store.conn.execute("SELECT digest FROM server_route_versions WHERE id=?", (current,)).fetchone()
        store.conn.execute("INSERT OR IGNORE INTO server_route_apply_plans VALUES (?,'local',?,?,?)",
                           (identifier, host["revision"], gateway[0], previous[0] if previous else None))
    return identifier


def current_dns_payload(conn):
    """DNS steering list now: every chosen group (even one without IPv4 yet) plus manual domains."""
    from . import route_domains
    from .service_groups import requested
    return dns_payload(requested(conn), route_domains.load(conn), direct=route_domains.direct_services(conn))


def supported_dns_payload(payload, capabilities):
    """The payload as an older executor accepts it: without `direct` the IP lists decide for those domains."""
    if DNS_DIRECT_CAPABILITY in capabilities:
        return payload
    return {key: value for key, value in payload.items() if key != "direct"}


def dns_payload(services, manual=(), direct=()):
    """Domains of the selected groups and manual domains, with the bot's upstream resolvers.

    Domains of the `direct` groups leave through Russia, even when another list has them too.
    """
    from . import routes
    from .config import DNS1, DNS2
    def clean(names):
        return {name.lower().strip(".") for name in names if DNS_NAME.fullmatch(name.lower().strip("."))}
    direct = [service for service in direct if service in routes.SERVICES]
    local = clean(routes.collect(direct)["domains"]) if direct else set()
    names = routes.collect([service for service in services if service in routes.SERVICES and service not in direct])["domains"]
    domains = sorted(clean(names + list(manual)) - local)
    upstream = []
    for value in (DNS1, DNS2):
        try:
            address = ipaddress.IPv4Address(value.strip())
        except ValueError:
            continue
        if address.is_global and str(address) not in upstream:
            upstream.append(str(address))
    payload = {"domains": routes.compact_domains(domains) if upstream else [], "upstream": upstream or ["1.1.1.1"]}
    if local and upstream:
        payload["direct"] = routes.compact_domains(sorted(local))
    return payload


async def _perform(store, job, vault_factory):
    identifier = json.loads(job["parameters"])["plan_ref"]
    version = store.conn.execute("SELECT * FROM server_route_versions WHERE id=?", (identifier,)).fetchone()
    plan = store.conn.execute("SELECT * FROM server_route_apply_plans WHERE id=?", (identifier,)).fetchone()
    host = HostTrust(store.conn).get("local")
    current = store.conn.execute("SELECT current_version FROM server_route_settings WHERE singleton=1").fetchone()[0]
    if not version or not plan or job["node_id"] != "local" or host["revision"] != plan["host_revision"] or current not in (version["parent_id"], identifier):
        raise ValueError("policy or SSH target changed")
    vault = vault_factory()
    reference = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id='local' AND state='ready'").fetchone()
    if not reference:
        raise ValueError("ingress executor is not ready")
    secret = vault.get(reference[0], node_id="local", purpose="ssh_service")
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step="apply_user_routes", progress=50)
    tick()
    request = {"version": VERSION, "node_id": "local", "operation_id": str(uuid.uuid5(uuid.UUID(job["id"]), "apply-user-policy:" + str(job["attempts"]))),
               "fence": max(1, job["fence"]), "operation": "status", "payload": {}}
    async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
        status = await remote_call(connection, request, tick=tick)
        if status.get("node_id") != "local" or status.get("version") != VERSION or USER_POLICY_CAPABILITY not in status.get("capabilities", []):
            raise SetupError("node_update_required")
        with store._write():
            store._owned(job["id"], job["lease_token"], store.clock())
            saved = store.conn.execute("SELECT value FROM node_fences WHERE node_id='local'").fetchone()
            fence = max(status["fence"], saved[0] if saved else 0) + 1
            store.conn.execute("INSERT INTO node_fences VALUES ('local',?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value", (fence,))
        payload = {"policy": json.loads(version["policy"]), "digest": version["digest"],
                   "expected_previous": plan["expected_previous"], "expected_exit": plan["expected_exit"]}
        result = await remote_call(connection, dict(request, operation="apply_user_policy", fence=fence, payload=payload), tick=tick)
        if result.get("state") != "applied" or result.get("digest") != version["digest"]:
            raise SetupError("verification_failed")
        if DNS_CAPABILITY in status.get("capabilities", []):
            try:
                await remote_call(connection, dict(request, operation="set_dns_domains",
                                                   payload=supported_dns_payload(current_dns_payload(store.conn), status["capabilities"])), tick=tick)
            except (SetupError, ValueError, KeyError):
                pass  # IP lists are applied; domains follow on the next change or daily refresh.
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        selection = json.loads(version["selection"])
        store.conn.execute("UPDATE server_route_versions SET state='applied',applied_at=? WHERE id=?", (store.clock(), identifier))
        store.conn.execute("""UPDATE server_route_settings SET current_version=?,services=?,manual_foreign=?,manual_direct=? WHERE singleton=1""",
                           (identifier, json.dumps(selection["services"]), json.dumps(selection["manual_foreign"]), json.dumps(selection["manual_direct"])))


def routes_dispatch(vault_factory=configured_vault):
    legacy = egress_handler(vault_factory)
    def handle(store, job):
        server_routes.migrate(store.conn)
        identifier = json.loads(job["parameters"]).get("plan_ref")
        grouped = store.conn.execute("SELECT 1 FROM server_route_group_plans WHERE id=?", (identifier,)).fetchone()
        if not grouped and not store.conn.execute("SELECT 1 FROM server_route_apply_plans WHERE id=?", (identifier,)).fetchone():
            return legacy(store, job)
        try:
            if grouped:
                from .service_groups import perform
                asyncio.run(perform(store, job, vault_factory))
            else:
                asyncio.run(_perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable", retry=True)
        except SetupError as error:
            store.finish(job["id"], job["lease_token"], error_code="node_update_required" if str(error) == "node_update_required" else "verification_failed")
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

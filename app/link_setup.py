"""Approved two-link AWG provisioning; transport verification is not egress proof."""
import asyncio
import hashlib
import ipaddress
import json
import time
import uuid

from .inventory import MODE_ROLES, _transaction, address_mode, endpoint_rows, link_roles, not_retired
from .node_setup import remote_call, SetupError
from .remote_node import VERSION, SERVICE_USER, LINK_SETUP_CAPABILITY, canonical
from .server_inventory import configured_vault
from .ssh import HostTrust, Target, connect, HostKeyChanged, SSHUnavailable
from .tunnels import create_pair
from .vault import SecretUnavailable


def migrate(conn):
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS link_setup_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
        versions = {row[0] for row in conn.execute("SELECT version FROM link_setup_migrations")}
        if versions - {1}:
            raise RuntimeError("link setup schema is newer than this application")
        if 1 in versions:
            return
        conn.execute("""CREATE TABLE gateway_state (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), node_id TEXT NOT NULL REFERENCES nodes(id),
            identity_ref TEXT NOT NULL, parameters TEXT NOT NULL, created_at REAL NOT NULL)""")
        conn.execute("""CREATE TABLE link_setup_plans (
            id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
            desired TEXT NOT NULL, approved_hash TEXT, created_at REAL NOT NULL)""")
        conn.execute("""CREATE TABLE gateway_links (
            role TEXT PRIMARY KEY CHECK(role IN ('link_a','link_b')), node_id TEXT NOT NULL REFERENCES nodes(id),
            subnet TEXT NOT NULL, port INTEGER NOT NULL, state TEXT NOT NULL
            CHECK(state IN ('pending','configured','transport_verified')), checked_at REAL)""")
        conn.execute("INSERT INTO link_setup_migrations VALUES (1, ?)", (time.time(),))


def _desired(conn, node_id, parameters):
    node = conn.execute("SELECT kind FROM nodes WHERE id=? AND " + not_retired(conn, "id"), (node_id,)).fetchone()
    if not node or node[0] != "foreign":
        raise ValueError("a current (not replaced) foreign node is required")
    hosts = {}
    for logical in ("local", node_id):
        host = HostTrust(conn).get(logical)
        service = conn.execute("SELECT state FROM node_services WHERE node_id=?", (logical,)).fetchone()
        if not host or not host["trusted_key"] or not service or service[0] != "ready":
            raise ValueError("both executors require verified service SSH access")
        hosts[logical] = host["revision"]
    mode = address_mode(conn, node_id)
    endpoints = endpoint_rows(conn, node_id)
    expected = set(MODE_ROLES[mode]) | set(link_roles(mode))
    if set(endpoints) != expected:
        raise ValueError("all endpoint roles of the address mode are required")
    desired = {"node_id": node_id, "hosts": hosts, "endpoints": endpoints, "parameters": parameters}
    if mode != "three":
        # Absent for three addresses, so plans stored before modes existed still match.
        desired["address_mode"] = mode
    return desired


def desired_links(desired):
    """LINK roles of a stored plan, in order."""
    return link_roles(desired.get("address_mode", "three"))


def enqueue_links(store, vault, node_id, *, request_id, subnet_a="10.252.0.0/30", subnet_b="10.252.0.4/30", port_a=51821, port_b=51822):
    migrate(store.conn)
    request_id, node_id = str(uuid.UUID(request_id)), str(uuid.UUID(node_id))
    subnets = [ipaddress.IPv4Network(value) for value in (subnet_a, subnet_b)]
    if any(not net.is_private or net.prefixlen != 30 for net in subnets) or subnets[0].overlaps(subnets[1]):
        raise ValueError("two nonoverlapping private /30 networks are required")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in (port_a, port_b)) or port_a == port_b:
        raise ValueError("two distinct service ports are required")
    parameters = {"link_a": {"subnet": str(subnets[0]), "port": port_a, "mark": 44001},
                  "link_b": {"subnet": str(subnets[1]), "port": port_b, "mark": 44002}}
    desired = _desired(store.conn, node_id, parameters)
    if "address_mode" in desired:
        raise ValueError("legacy AWG links require three addresses; use VLESS links")
    plan_id = str(uuid.uuid5(uuid.UUID(request_id), "awg-links"))
    with store._write():
        gateway = store.conn.execute("SELECT * FROM gateway_state WHERE singleton=1").fetchone()
        if gateway:
            previous = json.loads(gateway["parameters"])
            if gateway["node_id"] != node_id or any(previous[key] != desired[key] for key in ("endpoints", "parameters")):
                raise ValueError("an existing gateway owns different identities or parameters; use a migration plan")
        else:
            credentials = {}
            for role, settings in parameters.items():
                pair = create_pair(desired["endpoints"][role]["address"], **settings)
                for side in ("ru", "foreign"):
                    credentials[role + "_" + side] = pair[side]
            reference = vault.put(node_id, "awg_links", credentials, ttl=None)
            store.conn.execute("INSERT INTO gateway_state VALUES (1,?,?,?,?)",
                               (node_id, reference, json.dumps(desired, sort_keys=True), store.clock()))
        store.conn.execute("INSERT OR IGNORE INTO link_setup_plans VALUES (?,?,?,NULL,?)",
                           (plan_id, node_id, json.dumps(desired, sort_keys=True), store.clock()))
        existing = store.conn.execute("SELECT desired FROM link_setup_plans WHERE id=?", (plan_id,)).fetchone()
        if json.loads(existing[0]) != desired:
            raise ValueError("link plan changed")
        for role, settings in parameters.items():
            store.conn.execute("INSERT OR IGNORE INTO gateway_links VALUES (?,?,?,?,'pending',NULL)",
                               (role, node_id, settings["subnet"], settings["port"]))
    return store.enqueue(node_id, "configure_links", request_id=request_id, parameters={"plan_ref": plan_id}, max_attempts=3)


def _plan(store, job):
    plan = store.conn.execute("SELECT * FROM link_setup_plans WHERE id=?", (json.loads(job["parameters"])["plan_ref"],)).fetchone()
    if not plan or plan["node_id"] != job["node_id"]:
        raise ValueError("unknown link plan")
    desired = json.loads(plan["desired"])
    if desired != _desired(store.conn, job["node_id"], desired["parameters"]):
        raise ValueError("SSH target or endpoint roles changed")
    return plan, desired


def preview_details(store, job_id):
    job = store.get(job_id)
    if not job or job["operation"] != "configure_links" or job["state"] != "waiting" or job["step"] != "approve_links":
        raise ValueError("link setup is not awaiting approval")
    _, desired = _plan(store, job)
    return dict(desired, confirmation=hashlib.sha256(canonical(desired)).hexdigest()[:16])


def approve_links(store, job_id, confirmation):
    with store._write():
        details = preview_details(store, job_id)
        if confirmation != details["confirmation"]:
            raise ValueError("link preview changed")
        job = store.get(job_id)
        plan, _ = _plan(store, job)
        store.conn.execute("UPDATE link_setup_plans SET approved_hash=? WHERE id=?", (confirmation, plan["id"]))
        store.conn.execute("UPDATE server_jobs SET state='queued',available_at=?,updated_at=? WHERE id=?", (store.clock(), store.clock(), job_id))
        store._event(job_id, "links_approved", store.clock())


def validate_network(report, desired, logical):
    public = set()
    for interface in report["addresses"]:
        for entry in interface.get("addr_info", []):
            if entry.get("family") != "inet":
                continue
            address = ipaddress.IPv4Interface(f"{entry['local']}/{entry['prefixlen']}")
            if address.ip.is_global:
                public.add(str(address.ip))
            if interface["ifname"] not in ("ac-link-a", "ac-link-b"):
                if any(address.network.overlaps(ipaddress.IPv4Network(settings["subnet"])) for settings in desired["parameters"].values()):
                    raise ValueError("service subnet conflicts with an existing interface")
    if logical != "local" and any(endpoint["address"] not in public for endpoint in desired["endpoints"].values()):
        raise ValueError("endpoint addresses must be assigned locally; NAT requires a separate deployment plan")
    for route in report["routes"]:
        if route.get("dst", "default") == "default" or route.get("dev") in ("ac-link-a", "ac-link-b"):
            continue
        network = ipaddress.IPv4Network(route["dst"], strict=False)
        if any(network.overlaps(ipaddress.IPv4Network(settings["subnet"])) for settings in desired["parameters"].values()):
            raise ValueError("service subnet conflicts with an existing route")


async def _perform(store, job, vault_factory):
    plan, desired = _plan(store, job)
    vault = vault_factory()
    gateway = store.conn.execute("SELECT * FROM gateway_state WHERE singleton=1").fetchone()
    credentials = vault.get(gateway["identity_ref"], node_id=job["node_id"], purpose="awg_links")
    stage = ["inspect_link_networks", 10]
    def tick():
        store.checkpoint(job["id"], job["lease_token"], step=stage[0], progress=max(job["progress"], stage[1]))
    async def call(logical, operation, payload, step, *, mutation=False):
        tick()
        host = HostTrust(store.conn).get(logical)
        service = store.conn.execute("SELECT credential_ref FROM node_services WHERE node_id=? AND state='ready'", (logical,)).fetchone()
        if not service or host["revision"] != desired["hosts"][logical]:
            raise ValueError("executor changed")
        secret = vault.get(service[0], node_id=logical, purpose="ssh_service")
        operation_id = str(uuid.uuid5(uuid.UUID(job["id"]), step + ":" + str(job["attempts"])))
        request = {"version": VERSION, "node_id": logical, "operation_id": operation_id,
                   "fence": max(1, job["fence"]), "operation": "status", "payload": {}}
        async with connect(Target(host["address"], host["port"], SERVICE_USER), host["trusted_key"], secret) as connection:
            status = await remote_call(connection, request, tick=tick)
            capabilities = status.get("capabilities", [])
            if status.get("node_id") != logical or status.get("version") != VERSION:
                raise SetupError("node_identity_mismatch")
            if not isinstance(capabilities, list) or LINK_SETUP_CAPABILITY not in capabilities:
                raise SetupError("node_update_required")
            if mutation:
                with store._write():
                    store._owned(job["id"], job["lease_token"], store.clock())
                    previous = store.conn.execute("SELECT value FROM node_fences WHERE node_id=?", (logical,)).fetchone()
                    fence = max(status["fence"], previous[0] if previous else 0) + 1
                    store.conn.execute("INSERT INTO node_fences VALUES (?,?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value", (logical, fence))
                    request["fence"] = fence
            return await remote_call(connection, dict(request, operation=operation, payload=payload), tick=tick)
    for logical in ("local", job["node_id"]):
        validate_network(await call(logical, "network_status", {}, "inspect-" + logical), desired, logical)
    expected_hash = hashlib.sha256(canonical(desired)).hexdigest()[:16]
    if plan["approved_hash"] != expected_hash:
        store.checkpoint(job["id"], job["lease_token"], step="approve_links", progress=20)
        store.wait_for_approval(job["id"], job["lease_token"])
        return
    stage[:] = ["configure_service_links", 40]
    for logical, side in ((job["node_id"], "foreign"), ("local", "ru")):
        for role in ("link_a", "link_b"):
            await call(logical, "configure_awg", {"role": role, "config": credentials[role + "_" + side]}, logical + ":" + role, mutation=True)
    with store._write():
        store._owned(job["id"], job["lease_token"], store.clock())
        store.conn.execute("UPDATE gateway_links SET state='configured',checked_at=NULL WHERE node_id=?", (job["node_id"],))
    stage[:] = ["verify_service_links", 80]
    for role in ("link_a", "link_b"):
        for attempt in range(5):
            result = await call("local", "probe_link", {"role": role}, "probe:" + role)
            if result.get("healthy") is True:
                break
            await asyncio.sleep(1)
        else:
            raise SetupError("link_verification_failed")
        with store._write():
            store._owned(job["id"], job["lease_token"], store.clock())
            store.conn.execute("UPDATE gateway_links SET state='transport_verified',checked_at=? WHERE role=?", (store.clock(), role))


def links_handler(vault_factory=configured_vault):
    def handle(store, job):
        try:
            asyncio.run(_perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SetupError as error:
            code = str(error) if str(error) in ("node_update_required", "link_verification_failed") else "link_setup_failed"
            store.finish(job["id"], job["lease_token"], error_code=code, retry=code == "link_verification_failed")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable", retry=True)
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
    return handle

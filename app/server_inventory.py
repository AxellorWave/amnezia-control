"""Read-only SSH inventory as a durable server job."""
import asyncio
import ipaddress
import json
import re
import uuid
import hashlib
import hmac

from .jobs import LeaseLost
from .inventory import Inventory
from .ssh import (HostKeyChanged, HostTrust, SSHUnavailable, Target, connect,
                  discover_host_key, inspect, migrate)
from .vault import SecretUnavailable, SecretVault


def configured_vault():
    import os
    from pathlib import Path

    directory = os.getenv("SERVER_VAULT_DIR")
    key_file = os.getenv("SERVER_VAULT_KEY_FILE")
    if not directory or not key_file:
        raise SecretUnavailable("server credential storage is not configured")
    data_dir = Path(os.getenv("DB_PATH", "bot.db")).absolute().parent
    return SecretVault(directory, key_file, forbidden_roots=[data_dir])


def enqueue_inventory(store, node_id, credential_ref, *, request_id):
    """Freeze the SSH target revision, so queued credentials cannot follow a new target."""
    request_id = str(uuid.UUID(request_id))
    credential_ref = str(uuid.UUID(credential_ref))
    plan_id = str(uuid.uuid5(uuid.UUID(request_id), "ssh-inventory"))
    migrate(store.conn)
    with store._write():
        host = HostTrust(store.conn).get(node_id)
        if not host:
            raise ValueError("SSH target is not configured")
        old = store.conn.execute("SELECT node_id, target_revision FROM ssh_inventory_plans WHERE id=?",
                                 (plan_id,)).fetchone()
        if old:
            if tuple(old) != (node_id, host["revision"]):
                raise ValueError("inventory request belongs to a different target revision")
        else:
            store.conn.execute("INSERT INTO ssh_inventory_plans VALUES (?, ?, ?, ?)",
                              (plan_id, node_id, host["revision"], store.clock()))
    return store.enqueue(node_id, "inventory", request_id=request_id,
                         parameters={"credential_ref": credential_ref, "plan_ref": plan_id})


def register_target(store, node_id, target):
    """Repeated onboarding of the same host reuses its node and host-key history."""
    with store._write():
        old = store.conn.execute("SELECT node_id, username FROM ssh_hosts WHERE address=? AND port=?",
                                 (target.address, target.port)).fetchone()
        if old:
            if old["node_id"] == "local":
                raise ValueError("this SSH target is the controller host")
            if old["username"] != target.username:
                raise ValueError("this SSH target is registered with a different username")
            return old["node_id"]
        Inventory(store.conn).add_foreign_node("Германия", node_id=node_id)
        HostTrust(store.conn).configure(node_id, target)
        return node_id


def approval_details(store, job_id):
    job = store.get(job_id)
    if not job or job["operation"] not in ("inventory", "bootstrap", "adopt") or job["state"] != "waiting" or job["step"] == "approve_setup":
        raise ValueError("inventory is not awaiting host-key confirmation")
    plan_id = json.loads(job["parameters"]).get("plan_ref")
    table = "ssh_inventory_plans" if job["operation"] == "inventory" else "node_setup_plans"
    plan = store.conn.execute(f"SELECT * FROM {table} WHERE id=?", (plan_id,)).fetchone()
    host = HostTrust(store.conn, clock=store.clock).get(job["node_id"])
    if (not plan or plan["node_id"] != job["node_id"] or not host
            or host["revision"] != plan["target_revision"] or not host["candidate_key"]
            or host["candidate_until"] <= store.clock()):
        raise ValueError("host-key candidate expired or SSH target changed")
    import asyncssh
    key = asyncssh.import_public_key(host["candidate_key"])
    return {"address": host["address"], "port": host["port"], "username": host["username"],
            "revision": host["revision"], "fingerprint": key.get_fingerprint("sha256"),
            "confirmation": hashlib.sha256(host["candidate_key"].encode()).hexdigest()[:16]}


def approve_inventory(store, job_id, confirmation):
    """Internal API: callers must authorize the administrator before calling."""
    with store._write():
        details = approval_details(store, job_id)
        if not hmac.compare_digest(details["confirmation"], confirmation):
            raise ValueError("displayed host key no longer matches the candidate")
        job = store.get(job_id)
        HostTrust(store.conn, clock=store.clock).approve(
            job["node_id"], details["fingerprint"], expected_revision=details["revision"])
        timestamp = store.clock()
        store.conn.execute("""UPDATE server_jobs SET state='queued', available_at=?, updated_at=?
            WHERE id=?""", (timestamp, timestamp, job_id))
        store._event(job_id, "resumed", timestamp)


def _text(value, maximum=200):
    return str(value).replace("\x00", "")[:maximum]


def summarize(results):
    """Whitelist metadata; never persist raw command output, environment or stderr."""
    os_info = {}
    if results["os"]["exit_status"] == 0:
        for line in results["os"]["stdout"].splitlines():
            name, sep, value = line.partition("=")
            if sep and name in ("ID", "VERSION_ID", "PRETTY_NAME"):
                os_info[name] = _text(value.strip().strip('"'), 100)
    uid = results["identity"]["stdout"].strip()
    uid = int(uid) if results["identity"]["exit_status"] == 0 and re.fullmatch(r"\d{1,10}", uid) else None
    available_kib = None
    if results["disk"]["exit_status"] == 0:
        lines = results["disk"]["stdout"].splitlines()
        fields = lines[-1].split() if len(lines) > 1 else []
        if len(fields) >= 6 and fields[3].isdigit():
            available_kib = int(fields[3])
    containers = []
    if results["containers"]["exit_status"] == 0:
        for line in results["containers"]["stdout"].splitlines():
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("invalid container inventory")
            containers.append({name.lower(): _text(item.get(name, ""))
                               for name in ("Names", "Image", "State", "Ports")})
    public_ipv4 = []
    if results["addresses"]["exit_status"] == 0:
        for interface in json.loads(results["addresses"]["stdout"]):
            for entry in interface.get("addr_info", []):
                address = ipaddress.ip_address(entry["local"])
                if address.version == 4 and address.is_global and not address.is_multicast:
                    public_ipv4.append(str(address))
    ports = []
    if results["ports"]["exit_status"] == 0:
        for line in results["ports"]["stdout"].splitlines():
            fields = line.split()
            if len(fields) >= 5 and fields[0] in ("tcp", "udp"):
                ports.append({"transport": fields[0], "local": _text(fields[4])})
    sudo_with_password = results.get("sudo_with_password")
    sudo_verified = (sudo_with_password["exit_status"] == 0 and sudo_with_password["stdout"].strip() == "0"
                     if sudo_with_password else None)
    passwordless_sudo = results["sudo"]["exit_status"] == 0
    return {"os": os_info, "uid": uid, "passwordless_sudo": passwordless_sudo,
            "sudo_with_password": sudo_verified,
            "privileged": uid == 0 or passwordless_sudo or sudo_verified is True,
            "available_kib": available_kib,
            "docker_available": results["docker"]["exit_status"] == 0,
            "containers": containers, "public_ipv4": sorted(set(public_ipv4)),
            "listening_ports": ports,
            "checks": {name: result["exit_status"] == 0 for name, result in results.items()},
            "provider_firewall_verified": False}


async def _perform(store, job, vault_factory):
    parameters = json.loads(job["parameters"])
    plan = store.conn.execute("SELECT * FROM ssh_inventory_plans WHERE id=?",
                              (parameters.get("plan_ref"),)).fetchone()
    host = HostTrust(store.conn, clock=store.clock)
    target_record = host.get(job["node_id"])
    if (not plan or plan["node_id"] != job["node_id"] or not target_record
            or plan["target_revision"] != target_record["revision"]):
        raise ValueError("inventory target revision changed")
    target = Target(target_record["address"], target_record["port"], target_record["username"])
    if not target_record["trusted_key"]:
        key = await discover_host_key(target)
        store.checkpoint(job["id"], job["lease_token"], step="verify_host_key", progress=5)
        host.observe(job["node_id"], key, expected_revision=plan["target_revision"])
        store.wait_for_approval(job["id"], job["lease_token"])
        return
    vault = vault_factory()
    credentials = vault.get(parameters["credential_ref"], node_id=job["node_id"], purpose="ssh_bootstrap")
    target, key = host.approved(job["node_id"], expected_revision=plan["target_revision"])
    results = {}
    operations = ("os", "identity", "sudo", "disk", "docker", "containers", "addresses", "routes", "ports", "firewall")
    async with connect(target, key, credentials) as connection:
        for index, operation in enumerate(operations):
            store.checkpoint(job["id"], job["lease_token"], step="inspect_" + operation,
                             progress=10 + index * 8)
            results[operation] = await inspect(connection, operation)
        if results["identity"]["stdout"].strip() != "0" and credentials.get("sudo_password"):
            store.checkpoint(job["id"], job["lease_token"], step="inspect_sudo_password", progress=92)
            results["sudo_with_password"] = await inspect(connection, "sudo_with_password",
                                                          password=credentials["sudo_password"])
            if (results["sudo_with_password"]["exit_status"] == 0
                    and results["sudo_with_password"]["stdout"].strip() == "0"):
                results["firewall_with_password"] = await inspect(connection, "firewall_with_password",
                                                                  password=credentials["sudo_password"])
    report = summarize(results)
    # Recheck ownership and target revision before accepting the observation.
    with store._write():
        timestamp = store.clock()
        store._owned(job["id"], job["lease_token"], timestamp)
        current = host.get(job["node_id"])
        if current["revision"] != plan["target_revision"]:
            raise ValueError("SSH target changed during inventory")
        store.conn.execute("""INSERT INTO node_inventory_reports VALUES (?, ?, ?, ?)
            ON CONFLICT(job_id) DO UPDATE SET data=excluded.data, created_at=excluded.created_at""",
            (job["id"], job["node_id"], json.dumps(report), timestamp))


def inventory_handler(vault_factory=configured_vault):
    def handle(store, job):
        try:
            asyncio.run(_perform(store, job, vault_factory))
        except HostKeyChanged:
            store.finish(job["id"], job["lease_token"], error_code="host_key_changed")
        except SecretUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="credential_unavailable")
        except SSHUnavailable:
            store.finish(job["id"], job["lease_token"], error_code="ssh_unavailable")
        except (ValueError, KeyError, TypeError):
            store.finish(job["id"], job["lease_token"], error_code="validation_failed")
        except LeaseLost:
            raise

    return handle


def cleanup_credentials(store, vault):
    """Remove temporary references only after terminal jobs; retain waiting/retry data."""
    active_references = {
        json.loads(row[0]).get("credential_ref")
        for row in store.conn.execute("""SELECT parameters FROM server_jobs
            WHERE state IN ('queued', 'running', 'waiting')""")
    }
    for row in store.conn.execute("""SELECT node_id, parameters FROM server_jobs
        WHERE operation IN ('inventory', 'bootstrap', 'adopt') AND state IN ('succeeded', 'failed', 'cancelled')"""):
        reference = json.loads(row["parameters"]).get("credential_ref")
        if reference and reference not in active_references:
            # Confirm ownership before deleting: another node's reference is never trusted.
            try:
                vault.get(reference, node_id=row["node_id"], purpose="ssh_bootstrap")
                vault.delete(reference)
            except SecretUnavailable:
                pass
    vault.purge_expired()

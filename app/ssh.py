"""Explicit SSH targets and administrator-confirmed host keys.

No local SSH config, agent, implicit keys or unverified host-key acceptance.
Only fixed, read-only inspection commands are exposed here.
"""
import asyncio
import hmac
import ipaddress
import json
import os
import re
import socket
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass

import asyncssh


def local_public_ipv4(probe=("1.1.1.1", 53)):
    """Source address of the default route in this network namespace, if public.

    A UDP connect sends nothing; the kernel only selects the route and source.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe_socket:
            probe_socket.connect(probe)
            address = probe_socket.getsockname()[0]
    except OSError:
        return None
    return address if ipaddress.IPv4Address(address).is_global else None


class SSHUnavailable(RuntimeError):
    pass


class HostKeyChanged(SSHUnavailable):
    pass


class HostKeyUnconfirmed(SSHUnavailable):
    pass


@dataclass(frozen=True)
class Target:
    address: str
    port: int
    username: str

    def __post_init__(self):
        ip = ipaddress.ip_address(self.address)
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast:
            raise ValueError("SSH target must be an IPv4 unicast address")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("invalid SSH port")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", self.username):
            raise ValueError("invalid SSH username")


def migrate(conn):
    from .inventory import _transaction

    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS ssh_migrations (
            version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)""")
        versions = {row[0] for row in conn.execute("SELECT version FROM ssh_migrations")}
        if versions - {1, 2, 3}:
            raise RuntimeError("SSH schema is newer than this application")
        if 1 not in versions:
            conn.execute("""CREATE TABLE ssh_hosts (
                node_id TEXT PRIMARY KEY NOT NULL REFERENCES nodes(id),
                address TEXT NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
                username TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
                trusted_key TEXT, candidate_key TEXT, candidate_until REAL)""")
            conn.execute("INSERT INTO ssh_migrations VALUES (1, ?)", (time.time(),))
        if 2 not in versions:
            conn.execute("""CREATE TABLE ssh_inventory_plans (
                id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
                target_revision INTEGER NOT NULL, created_at REAL NOT NULL)""")
            conn.execute("""CREATE TABLE node_inventory_reports (
                job_id TEXT PRIMARY KEY NOT NULL REFERENCES server_jobs(id),
                node_id TEXT NOT NULL REFERENCES nodes(id),
                data TEXT NOT NULL, created_at REAL NOT NULL)""")
            conn.execute("INSERT INTO ssh_migrations VALUES (2, ?)", (time.time(),))
        if 3 not in versions:
            conn.execute("CREATE UNIQUE INDEX one_ssh_target ON ssh_hosts(address, port)")
            conn.execute("INSERT INTO ssh_migrations VALUES (3, ?)", (time.time(),))


def public_key_text(key):
    return " ".join(key.export_public_key().decode().split()[:2])


class HostTrust:
    def __init__(self, conn: sqlite3.Connection, *, clock=time.time):
        self.conn = conn
        self.clock = clock

    def get(self, node_id):
        cursor = self.conn.execute("SELECT * FROM ssh_hosts WHERE node_id=?", (node_id,))
        row = cursor.fetchone()
        return dict(zip((c[0] for c in cursor.description), row)) if row else None

    def configure(self, node_id, target: Target, *, expected_revision=0):
        from .inventory import _transaction

        with _transaction(self.conn):
            node = self.conn.execute("SELECT kind,is_local FROM nodes WHERE id=?", (node_id,)).fetchone()
            if not node or not (node[0] == "foreign" or node_id == "local" and node[1] == 1):
                raise ValueError("SSH onboarding requires an inventoried foreign or local node")
            old = self.get(node_id)
            if old and (old["address"], old["port"], old["username"]) == (
                    target.address, target.port, target.username):
                return old
            revision = old["revision"] if old else 0
            if revision != expected_revision:
                raise ValueError("SSH target changed; refresh before retrying")
            if old:
                self.conn.execute("""UPDATE ssh_hosts SET address=?, port=?, username=?, revision=?,
                    trusted_key=NULL, candidate_key=NULL, candidate_until=NULL WHERE node_id=?""",
                    (target.address, target.port, target.username, revision + 1, node_id))
            else:
                self.conn.execute("""INSERT INTO ssh_hosts
                    (node_id, address, port, username, revision) VALUES (?, ?, ?, ?, 1)""",
                    (node_id, target.address, target.port, target.username))
        return self.get(node_id)

    def observe(self, node_id, key, *, expected_revision):
        from .inventory import _transaction

        text = public_key_text(key)
        with _transaction(self.conn):
            old = self.get(node_id)
            if not old or old["revision"] != expected_revision:
                raise ValueError("SSH target changed during host-key discovery")
            if old["trusted_key"] and not hmac.compare_digest(old["trusted_key"], text):
                raise HostKeyChanged("SSH host key changed; independent verification is required")
            self.conn.execute("UPDATE ssh_hosts SET candidate_key=?, candidate_until=? WHERE node_id=?",
                              (text, self.clock() + 900, node_id))
        return key.get_fingerprint("sha256")

    def approve(self, node_id, fingerprint, *, expected_revision):
        """Internal API; the Telegram handler must check admin authorization."""
        from .inventory import _transaction

        with _transaction(self.conn):
            old = self.get(node_id)
            if (not old or old["revision"] != expected_revision or not old["candidate_key"]
                    or old["candidate_until"] <= self.clock()):
                raise HostKeyUnconfirmed("host-key confirmation expired or target changed")
            key = asyncssh.import_public_key(old["candidate_key"])
            if not hmac.compare_digest(key.get_fingerprint("sha256"), fingerprint):
                raise HostKeyUnconfirmed("fingerprint does not match the discovered key")
            if old["trusted_key"] and old["trusted_key"] != old["candidate_key"]:
                raise HostKeyChanged("SSH host key changed")
            self.conn.execute("""UPDATE ssh_hosts SET trusted_key=candidate_key,
                candidate_key=NULL, candidate_until=NULL WHERE node_id=?""", (node_id,))

    def follow_local_address(self, address):
        """Track a changed public IPv4 of this controller host.

        Only the address moves: the confirmed host key stays and is still
        enforced on every connection, so the revision (and approved plans) keep.
        """
        from .inventory import _transaction

        Target(address, 22, "root")  # validates a unicast IPv4
        with _transaction(self.conn):
            row = self.get("local")
            if not row or not row["trusted_key"] or row["address"] == address:
                return None
            self.conn.execute("UPDATE ssh_hosts SET address=? WHERE node_id='local'", (address,))
            if self.conn.execute("SELECT 1 FROM sqlite_master WHERE name='node_report_events'").fetchone():
                self.conn.execute("INSERT INTO node_report_events VALUES (?, 'local', 'controller_address_changed', ?, ?, 0)",
                                  (str(uuid.uuid4()), json.dumps({"old": row["address"], "new": address}), time.time()))
        return row["address"]

    def approved(self, node_id, *, expected_revision):
        row = self.get(node_id)
        if not row or row["revision"] != expected_revision or not row["trusted_key"]:
            raise HostKeyUnconfirmed("SSH host key needs administrator confirmation")
        return Target(row["address"], row["port"], row["username"]), row["trusted_key"]


def _options(target):
    return dict(host=target.address, port=target.port, username=target.username,
                config=None, agent_path=None, client_keys=[], known_hosts=b"",
                kbdint_auth=False, gss_auth=False, gss_kex=False,
                connect_timeout=10, login_timeout=15)


async def management_socket(target):
    """Keep controller SSH independent of destination-based user routes."""
    mark = os.getenv("SERVER_MANAGEMENT_MARK", "0")
    if mark == "0":
        return None
    if mark != "44060":
        raise SSHUnavailable("invalid management socket mark")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 44060)
        sock.setblocking(False)
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (target.address, target.port)), 10)
        return sock
    except (OSError, asyncio.TimeoutError):
        sock.close()
        raise SSHUnavailable("marked management connection failed") from None
    except BaseException:
        sock.close()
        raise


async def discover_host_key(target: Target):
    """Read an UNTRUSTED key without offering any credentials or accepting it."""
    found = []

    class DiscoveryClient(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, key):
            found.append(key)
            return False

    sock = None
    try:
        sock = await management_socket(target)
        options = _options(target)
        if sock is not None:
            options["sock"] = sock
        async with asyncssh.connect(**options, client_factory=DiscoveryClient,
                                    password_auth=False, public_key_auth=False):
            pass
    except asyncssh.HostKeyNotVerifiable:
        if found:
            return found[0]
    except (asyncssh.Error, OSError, asyncio.TimeoutError):
        pass
    finally:
        if sock is not None:
            sock.close()
    raise SSHUnavailable("unable to discover SSH host key")


@asynccontextmanager
async def connect(target: Target, trusted_key: str, credentials: dict):
    if not trusted_key:
        raise HostKeyUnconfirmed("SSH host key needs administrator confirmation")
    expected_key = asyncssh.import_public_key(trusted_key)
    expected = public_key_text(expected_key)

    class PinnedClient(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, key):
            return hmac.compare_digest(expected, public_key_text(key))

    options = _options(target)
    # Also constrain algorithm negotiation. A server may legitimately have RSA,
    # ECDSA and Ed25519 keys; a pinned Ed25519 key must not select another one.
    options["known_hosts"] = ([expected_key], [], [])
    if bool(credentials.get("password")) == bool(credentials.get("private_key")):
        raise SSHUnavailable("provide either password or private key")
    sock = None
    try:
        if credentials.get("private_key"):
            options["client_keys"] = [asyncssh.import_private_key(
                credentials["private_key"], passphrase=credentials.get("passphrase"))]
        options["password"] = credentials.get("password")
        sock = await management_socket(target)
        if sock is not None:
            options["sock"] = sock
        connection = await asyncssh.connect(**options, client_factory=PinnedClient)
    except asyncssh.HostKeyNotVerifiable:
        if sock is not None:
            sock.close()
        raise HostKeyChanged("SSH host key changed; connection refused") from None
    except (asyncssh.Error, OSError, asyncio.TimeoutError, ValueError):
        if sock is not None:
            sock.close()
        raise SSHUnavailable("SSH authentication or connection failed") from None
    except BaseException:
        if sock is not None:
            sock.close()
        raise
    try:
        yield connection
    finally:
        connection.close()
        try:
            await connection.wait_closed()
        finally:
            if sock is not None:
                sock.close()


# No substitutions from Telegram or archived files are used in these commands.
INSPECTIONS = {
    "os": "cat /etc/os-release",
    "identity": "id -u",
    "sudo": "sudo -n true",
    "sudo_with_password": "sudo -S -p '' -- id -u",
    "disk": "df -Pk /",
    "docker": "docker version --format '{{json .}}'",
    "containers": "docker ps -a --format '{{json .}}'",
    "addresses": "ip -j address show",
    "routes": "ip -j route show table all",
    "ports": "ss -H -lntu",
    "firewall": 'if [ "$(id -u)" -eq 0 ]; then nft -j list ruleset; else sudo -n nft -j list ruleset; fi',
    "firewall_with_password": "sudo -S -p '' -- nft -j list ruleset",
}


async def inspect(connection, operation, *, password=None):
    """Bounded read-only command output. Raw results are never logged here."""
    if operation not in INSPECTIONS:
        raise ValueError("unsupported inspection")
    if operation.endswith("_with_password"):
        if not isinstance(password, str) or not password or len(password) > 4096 or any(c in password for c in "\r\n\x00"):
            raise ValueError("sudo password must be a nonempty single line")
    elif password is not None:
        raise ValueError("this operation does not accept a password")
    process = None

    async def bounded_read(reader):
        chunks, total = [], 0
        while True:
            chunk = await reader.read(8192)
            if not chunk:
                return "".join(chunks)
            total += len(chunk.encode("utf-8"))
            if total > 65536:
                raise SSHUnavailable("inspection output exceeded the limit")
            chunks.append(chunk)

    try:
        async with asyncio.timeout(20):
            process = await connection.create_process(INSPECTIONS[operation], encoding="utf-8", errors="replace")
            if password is not None:
                process.stdin.write(password + "\n")
                await process.stdin.drain()
            process.stdin.write_eof()
            async with asyncio.TaskGroup() as tasks:
                stdout_task = tasks.create_task(bounded_read(process.stdout))
                stderr_task = tasks.create_task(bounded_read(process.stderr))
            stdout, stderr = stdout_task.result(), stderr_task.result()
            await process.wait_closed()
            return {"exit_status": process.exit_status, "stdout": stdout, "stderr": stderr}
    except ExceptionGroup as errors:
        if any(isinstance(error, SSHUnavailable) for error in errors.exceptions):
            raise SSHUnavailable("inspection output exceeded the limit") from None
        raise SSHUnavailable("SSH inspection failed") from None
    except (asyncssh.Error, OSError, asyncio.TimeoutError):
        raise SSHUnavailable("SSH inspection failed or timed out") from None
    finally:
        if process:
            process.close()

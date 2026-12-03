import asyncio
import base64
import contextlib
import json
import os
import sqlite3
import uuid

import pytest

from app.inventory import Inventory, migrate as migrate_inventory
from app.jobs import JobStore
from app.node_setup import SetupError, migrate as migrate_setup
from app.remote_node import (BOT_MARK, HELPER, IMAGE, PURGE_CAPABILITY, SERVICE_USER, STATE, SUDOERS, SUDOERS_RULE,
                             VLESS_IMAGE, Node, NodeError, purge_final_script, write_private)
from app import server_purge
from app.server_purge import PurgeError, mark_removed
from app.ssh import migrate as migrate_ssh

SOURCE = b'"""Standalone managed-node executor (test copy)."""\n'
PASSWD = SERVICE_USER + ":x:998:998::/var/lib/amnezia-control/service:/bin/sh\n"
MUTATING = ("rm", "del", "delete", "-D", "-F", "-X", "flush", "disable", "systemd-run", "userdel", "setsid")


class FakeHost:
    """In-memory docker/systemctl/iptables/nft/ip; mutations fail loudly if unknown."""

    def __init__(self):
        self.calls = []
        self.containers, self.images, self.active = {}, set(), set()
        self.chains, self.jumps, self.nft, self.rules, self.routes = {}, set(), {}, [], {}
        self.passwd = None
        self.fail = set()
        self.scheduled = 0

    def run(self, argv, *, data=None, timeout=60, optional=False):
        self.calls.append(list(argv))
        result = self._dispatch(list(argv))
        if result is None:
            if optional:
                return None
            raise NodeError("command_failed")
        return result

    def _dispatch(self, a):
        if any(a[:len(prefix)] == list(prefix) for prefix in self.fail):
            return None
        if a[:4] == ["docker", "inspect", "--type", "container"]:
            return json.dumps([self.containers[a[4]]]) if a[4] in self.containers else None
        if a[:3] == ["docker", "image", "inspect"]:
            return "[]" if a[3] in self.images else None
        if a[:3] == ["docker", "image", "rm"]:
            if a[3] not in self.images or any(c["Config"].get("Image") == a[3] for c in self.containers.values()):
                return None
            self.images.discard(a[3])
            return ""
        if a[:3] == ["docker", "rm", "-f"]:
            return "" if self.containers.pop(a[3], None) is not None else None
        if a[:2] == ["docker", "info"]:
            return '"27.0"'
        if a[:3] == ["iptables", "-w", "5"]:
            table, op, chain, rule = a[4], a[5], a[6], tuple(a[7:])
            if op == "-S":
                return "\n".join(["-N " + chain] + self.chains[(table, chain)]) if (table, chain) in self.chains else None
            if op == "-C":
                return "" if (table, chain, rule) in self.jumps else None
            if op == "-D":
                if (table, chain, rule) not in self.jumps:
                    return None
                self.jumps.discard((table, chain, rule))
                return ""
            if op == "-F":
                if (table, chain) not in self.chains:
                    return None
                self.chains[(table, chain)] = []
                return ""
            if op == "-X":
                if (table, chain) not in self.chains or any(rule[-1:] == (chain,) for _, _, rule in self.jumps):
                    return None
                del self.chains[(table, chain)]
                return ""
        if a[:5] == ["nft", "-j", "list", "table", "inet"]:
            if a[5] not in self.nft:
                return None
            table = {"family": "inet", "name": a[5]}
            if self.nft[a[5]]:
                table["comment"] = self.nft[a[5]]
            return json.dumps({"nftables": [{"metainfo": {}}, {"table": table}]})
        if a[:4] == ["nft", "delete", "table", "inet"]:
            if a[4] not in self.nft:
                return None
            del self.nft[a[4]]
            return ""
        if a == ["ip", "-j", "rule", "show"]:
            return json.dumps(self.rules)
        if a[:3] == ["ip", "rule", "del"]:
            priority, mark, table = int(a[4]), int(a[6]), a[8]
            for rule in self.rules:
                if rule.get("priority") == priority and int(rule.get("fwmark", "0"), 0) == mark and rule["table"] == table:
                    self.rules.remove(rule)
                    return ""
            return None
        if a[:5] == ["ip", "-j", "route", "show", "table"]:
            return json.dumps(self.routes.get(a[5], []))
        if a[:4] == ["ip", "route", "flush", "table"]:
            self.routes.pop(a[4], None)
            return ""
        if a[:3] == ["systemctl", "disable", "--now"]:
            self.active.discard(a[3])
            return ""
        if a[:3] == ["systemctl", "is-active", "--quiet"]:
            return "" if a[3] in self.active else None
        if a[0] == "systemd-run":
            self.scheduled += 1
            if self.scheduled > 1:  # The transient unit from the first run still exists.
                self.active.add("amnezia-control-purge-final.timer")
                return None
            return ""
        if a[:3] == ["getent", "passwd", SERVICE_USER]:
            return self.passwd
        if a[0] == "useradd":
            self.passwd = PASSWD
            return ""
        return "ok"


def unrelated(host, prefix):
    """Another project on the same host: must never be listed or touched."""
    host.containers["gosha-db-1"] = {"Config": {"Image": "postgres:16", "Labels": {"com.docker.compose.project": "gosha"}}}
    host.images.add("postgres:16")
    host.chains[("filter", "DOCKER")] = ["-A DOCKER -j RETURN"]
    host.jumps.add(("filter", "FORWARD", ("-j", "DOCKER")))
    host.nft["filter"] = None
    host.rules.append({"priority": 100, "src": "all", "table": "100"})
    host.routes["100"] = [{"dst": "default", "dev": "eth0"}]
    write_private(prefix / "etc/systemd/system/gosha-web.service", b"[Unit]\n", 0o644)


def installed_foreign(host, prefix, node_id):
    for name, header in (("amnezia-control-agent", "node agent"), ("amnezia-control-link-health", "link health"),
                         ("amnezia-control-egress-guard", "egress"), ("amnezia-control-egress-routes", "egress")):
        write_private(prefix / ("etc/systemd/system/" + name + ".service"),
                      ("# managed amnezia-control " + header + "\n[Unit]\n").encode(), 0o644)
        host.active.add(name + ".service")
    for name, role in (("ac-vless-a", "link_a"), ("ac-vless-b", "link_b"), ("ac-link-a", "link_a"), ("ac-link-b", "link_b")):
        host.containers[name] = {"Config": {"Image": VLESS_IMAGE if "vless" in name else IMAGE,
                                            "Labels": {"amnezia-control.node": node_id, "amnezia-control.role": role}}}
    host.images |= {VLESS_IMAGE, IMAGE}
    for table, chain in (("filter", "AC_DE_FWD"), ("nat", "AC_DE_NAT"), ("mangle", "AC_DE_TAG")):
        host.chains[(table, chain)] = ["-A " + chain + " -i ac-link-a -j ACCEPT -m comment --comment amnezia-control-egress"]
    host.jumps |= {("filter", "FORWARD", ("-j", "AC_DE_FWD")), ("nat", "POSTROUTING", ("-j", "AC_DE_NAT")),
                   ("mangle", "PREROUTING", ("-j", "AC_DE_TAG"))}
    host.rules += [{"priority": 1041, "src": "all", "fwmark": "0xabe1", "table": "44001"},
                   {"priority": 1042, "src": "all", "fwmark": "0xabe2", "table": "44002"}]
    host.routes["44001"] = [{"dst": "default", "dev": "eth0"}]
    host.routes["44002"] = [{"dst": "default", "dev": "eth0"}]
    state = prefix / STATE.lstrip("/")
    for name in ("transport-routing.json", "bot-egress.json", "agent-installation.json"):
        write_private(state / name, b"{}")
    write_private(prefix / "usr/lib/amnezia-control/node.py", SOURCE, 0o644)
    write_private(prefix / "usr/lib/amnezia-control/link-health.py", SOURCE, 0o644)
    write_private(prefix / "var/lib/amnezia-control/agent/config.json", b"{}")
    write_private(prefix / "etc/amnezia-control/agent-key-password", b"secret")
    write_private(prefix / "etc/systemd/networkd.conf.d/70-amnezia-routing.conf",
                  b"# managed amnezia-control routing\n[Network]\n", 0o644)


def request(node_id, operation, payload, fence):
    return {"version": 1, "node_id": node_id, "operation_id": str(uuid.uuid4()), "fence": fence,
            "operation": operation, "payload": payload}


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr("app.remote_node.shutil.which", lambda command: "/usr/bin/" + command)
    runner = FakeHost()
    node = Node(prefix=tmp_path, runner=runner, source=SOURCE)
    node.probe = lambda: {"machine": "machine", "architecture": "x86_64", "os": {"ID": "debian", "VERSION_ID": "12"},
                          "free_bytes": 2 * 1024 ** 3}
    return node, runner, tmp_path


def bootstrap(node, node_id):
    key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + os.urandom(32)).decode()
    node.execute(request(node_id, "bootstrap", {"public_key": key, "machine": "machine", "install_packages": False}, 1))


def names(items, kind=None):
    return {item["name"] for item in items if kind is None or item["kind"] == kind}


def test_preview_lists_only_owned_objects_and_changes_nothing(host):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    unrelated(runner, prefix)
    installed_foreign(runner, prefix, node_id)
    # Same fixed names, but not ours: reported as skipped, never removed.
    runner.containers["ac-link-b"]["Config"]["Labels"]["amnezia-control.node"] = str(uuid.uuid4())
    runner.nft["ac_user_routes"] = "someone else"
    runner.calls.clear()
    plan = node.execute(request(node_id, "purge_preview", {}, 1))
    assert not any(part in MUTATING for call in runner.calls for part in call)
    assert names(plan["items"], "unit") == {"amnezia-control-agent", "amnezia-control-link-health",
                                            "amnezia-control-egress-guard", "amnezia-control-egress-routes"}
    assert names(plan["items"], "container") == {"ac-vless-a", "ac-vless-b", "ac-link-a"}
    assert names(plan["items"], "image") == {VLESS_IMAGE, IMAGE}
    assert names(plan["items"], "ip_rule") == {"priority 1041 fwmark 44001 lookup 44001", "priority 1042 fwmark 44002 lookup 44002"}
    assert names(plan["items"], "route_table") == {"44001", "44002"}
    assert names(plan["items"], "iptables_chain") == {"filter AC_DE_FWD", "nat AC_DE_NAT", "mangle AC_DE_TAG"}
    assert names(plan["items"], "final") == {"helper", "state", "service_home", "sudoers", "service_user"}
    assert {"kind": "container", "name": "ac-link-b"} in plan["skipped"]
    assert {"kind": "nft_table", "name": "inet ac_user_routes"} in plan["skipped"]
    listed = json.dumps(plan)
    for foreign in ("gosha", "postgres", "DOCKER", '"100"', "inet filter"):
        assert foreign not in listed
    assert plan["token"] == node.purge_plan(node_id)["token"]


def test_purge_removes_owned_objects_keeps_unrelated_and_schedules_self_removal(host):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    unrelated(runner, prefix)
    installed_foreign(runner, prefix, node_id)
    token = node.execute(request(node_id, "purge_preview", {}, 1))["token"]
    result = node.execute(request(node_id, "purge", {"token": token}, 2))
    assert result["complete"] is True
    assert all(entry["result"] == "removed" for entry in result["results"]), result["results"]
    assert set(runner.containers) == {"gosha-db-1"} and runner.images == {"postgres:16"}
    assert set(runner.chains) == {("filter", "DOCKER")} and runner.jumps == {("filter", "FORWARD", ("-j", "DOCKER"))}
    assert runner.rules == [{"priority": 100, "src": "all", "table": "100"}] and set(runner.routes) == {"100"}
    assert runner.nft == {"filter": None}
    assert not runner.active
    assert sorted(path.name for path in (prefix / "etc/systemd/system").iterdir()) == ["gosha-web.service"]
    for gone in ("usr/lib/amnezia-control", "etc/amnezia-control", "var/lib/amnezia-control/agent",
                 "etc/systemd/networkd.conf.d/70-amnezia-routing.conf"):
        assert not (prefix / gone).exists()
    for call in runner.calls:
        assert not any("gosha" in part or "postgres" in part or part in ("DOCKER", "100", "prune") for part in call)
    # Access path survives the call; a detached timer removes it afterwards.
    assert (prefix / HELPER.lstrip("/")).exists() and (prefix / SUDOERS.lstrip("/")).exists()
    assert (prefix / STATE.lstrip("/") / "journal.db").exists()
    scheduled = [call for call in runner.calls if call[0] == "systemd-run"]
    assert len(scheduled) == 1 and "--on-active=10" in scheduled[0] and scheduled[0][-3:-1] == ["/bin/sh", "-c"]
    assert result["final"]["state"] == "scheduled"
    script = scheduled[0][-1]
    assert script == purge_final_script(result["final"]["items"])
    lines = script.splitlines()
    order = [next(i for i, line in enumerate(lines) if marker in line)
             for marker in ("rm -f " + SUDOERS, "pgrep", "userdel", "rm -rf /opt/amnezia-control/node", "rm -rf " + STATE)]
    assert order == sorted(order)
    assert "rm -rf /var/lib/amnezia-control\n" not in script and "rmdir /var/lib/amnezia-control" in script


def test_second_run_is_idempotent(host):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    installed_foreign(runner, prefix, node_id)
    first = node.purge(node_id, {"token": node.purge_plan(node_id)["token"]})
    assert first["complete"]
    plan = node.purge_plan(node_id)
    assert {item["kind"] for item in plan["items"]} == {"final"}
    second = node.purge(node_id, {"token": plan["token"]})
    assert second["results"] == [] and second["complete"] is True
    assert second["final"]["state"] == "already_scheduled"


def test_partial_state_and_individual_failures_are_reported(host):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    # Interrupted install: one unit file, one container, a rule without its table.
    write_private(prefix / "etc/systemd/system/amnezia-control-egress-guard.service",
                  b"# managed amnezia-control egress\n", 0o644)
    runner.containers["ac-link-a"] = {"Config": {"Image": IMAGE, "Labels": {"amnezia-control.node": node_id,
                                                                            "amnezia-control.role": "link_a"}}}
    runner.containers["ac-link-b"] = {"Config": {"Image": IMAGE, "Labels": {"amnezia-control.node": node_id,
                                                                            "amnezia-control.role": "link_b"}}}
    runner.rules.append({"priority": 1041, "fwmark": "0xabe1", "table": "44001"})
    runner.fail.add(("docker", "rm", "-f", "ac-link-a"))
    result = node.purge(node_id, {"token": node.purge_plan(node_id)["token"]})
    outcome = {entry["name"]: entry["result"] for entry in result["results"]}
    assert outcome["ac-link-a"] == "failed" and outcome["ac-link-b"] == "removed"
    assert outcome["priority 1041 fwmark 44001 lookup 44001"] == "removed"
    assert outcome["amnezia-control-egress-guard"] == "removed"
    # A failure keeps the access path so the controller can retry.
    assert result["complete"] is False and result["final"]["state"] == "deferred"
    assert not any(call[0] == "systemd-run" for call in runner.calls)
    runner.fail.clear()
    retry = node.purge(node_id, {"token": node.purge_plan(node_id)["token"]})
    assert retry["complete"] and [entry["name"] for entry in retry["results"]] == ["ac-link-a"]


def test_confirmation_token_must_match_current_preview(host):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    installed_foreign(runner, prefix, node_id)
    token = node.execute(request(node_id, "purge_preview", {}, 1))["token"]
    runner.containers.pop("ac-vless-b")  # The host changed after the preview.
    with pytest.raises(NodeError, match="purge_preview_changed"):
        node.execute(request(node_id, "purge", {"token": token}, 2))
    with pytest.raises(NodeError, match="invalid_purge"):
        node.execute(request(node_id, "purge", {"token": token, "extra": "x"}, 3))
    assert "ac-vless-a" in runner.containers
    assert not any(call[:3] == ["docker", "rm", "-f"] for call in runner.calls)


def test_controller_host_lists_vpn_containers_and_bot_routing_but_keeps_private_root(host):
    node, runner, prefix = host
    bootstrap(node, "local")
    write_private(prefix / "etc/systemd/system/amnezia-control-routing-watchdog.service",
                  b"# managed amnezia-control routing watchdog\n", 0o644)
    runner.containers["vpnbot-xray"] = {"Config": {"Image": "ghcr.io/xtls/xray-core:26.11.9", "Labels": {"vpnbot.proto": "xray"}}}
    runner.containers["vpnbot-hysteria"] = {"Config": {"Image": "tobyxdd/hysteria", "Labels": {}}}  # not ours
    runner.containers["amnezia-awg2"] = {"Config": {"Image": "amnezia-awg2", "Labels": {}}}
    runner.containers["amnezia-bot"] = {"Config": {"Image": "amnezia-control:local", "Labels": {}}}
    runner.rules += [{"priority": 1050, "fwmark": "0xac12", "table": "44050"},
                     {"priority": 1051, "fwmark": "0xac13", "table": "44050"}]
    runner.routes["44050"] = [{"dst": "default", "dev": "ac-vless-a"}]
    runner.nft["ac_user_routes"] = "amnezia-control-user-policy"
    runner.chains[("filter", "AC_BOT_GUARD")] = ["-A AC_BOT_GUARD -j DROP -m comment --comment amnezia-control-egress"]
    runner.jumps.add(("filter", "OUTPUT", ("-m", "mark", "--mark", str(BOT_MARK), "-j", "AC_BOT_GUARD")))
    write_private(prefix / "var/lib/amnezia-control/controller/vault/key", b"private")
    plan = node.purge_plan("local")
    assert names(plan["items"], "container") == {"vpnbot-xray", "amnezia-awg2"}
    assert {"kind": "container", "name": "vpnbot-hysteria"} in plan["skipped"]
    assert names(plan["items"], "ip_rule") == {"priority 1050 fwmark 44050 lookup 44050", "priority 1051 fwmark 44051 lookup 44050"}
    assert names(plan["items"], "route_table") == {"44050"}
    assert names(plan["items"], "nft_table") == {"inet ac_user_routes"}
    kinds = [item["kind"] for item in plan["items"]]
    # Watchdog stops before routing is removed; routing goes before the links.
    assert kinds.index("unit") < kinds.index("nft_table") < kinds.index("ip_rule") < kinds.index("container")
    result = node.purge("local", {"token": plan["token"]})
    assert result["complete"]
    assert set(runner.containers) == {"vpnbot-hysteria", "amnezia-bot"}
    assert (prefix / "var/lib/amnezia-control/controller/vault/key").read_bytes() == b"private"
    assert "controller" not in result["final"]["items"]


class FakeVault:
    def get(self, reference, *, node_id, purpose):
        assert purpose == "ssh_service"
        return {"private_key": "unused"}


@contextlib.asynccontextmanager
async def no_connection(target, trusted_key, secret):
    assert target.username == SERVICE_USER
    yield object()


def controller_db(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        db.execute("INSERT INTO users VALUES (1, 'kept')")
        migrate_inventory(db)
        node_id = Inventory(db).add_foreign_node("Foreign")
    store = JobStore(path)
    migrate_ssh(store.conn)
    migrate_setup(store.conn)
    from app.node_agent_setup import migrate as migrate_agent
    from app.vless_links import migrate as migrate_vless
    migrate_agent(store.conn)
    migrate_vless(store.conn)
    for logical in (node_id, "local"):
        store.conn.execute("INSERT INTO ssh_hosts VALUES (?, '192.0.2.1', ?, 'root', 1, 'ssh-ed25519 AAAA', NULL, NULL)",
                           (logical, 22 if logical == "local" else 2222))
        store.conn.execute("INSERT INTO node_services VALUES (?, ?, 'ready', 'hash', 0)", (logical, str(uuid.uuid4())))
    store.conn.execute("INSERT INTO node_certificates VALUES ('cert', ?, 'fp', 'pem', 'active', 9e9, 0)", (node_id,))
    store.conn.execute("INSERT INTO node_agent_deployments VALUES (?, 'https://c', 'cert', 1.0)", (node_id,))
    store.conn.execute("INSERT INTO gateway_links VALUES ('link_a', ?, '10.252.0.0/30', 51821, 'transport_verified', 1.0)", (node_id,))
    store.conn.execute("INSERT INTO vless_gateways VALUES (?, 'ref', '{}', 'active', 0, 1)", (node_id,))
    store.conn.commit()
    job = store.enqueue(node_id, "configure_links", request_id=str(uuid.uuid4()), parameters={"plan_ref": str(uuid.uuid4())})
    return store, node_id, job


def test_foreign_purge_over_service_channel_updates_controller_state(host, tmp_path):
    node, runner, prefix = host
    store, node_id, job = controller_db(tmp_path / "controller")
    bootstrap(node, node_id)
    installed_foreign(runner, prefix, node_id)
    unrelated(runner, prefix)
    seen = []

    async def rpc(connection, request, **kwargs):
        seen.append(request)
        return node.execute(request)

    assert server_purge.foreign_node(store.conn) == node_id
    plan = server_purge.preview(store, FakeVault(), node_id, rpc=rpc, connector=no_connection)
    assert plan["node_id"] == node_id and "handled_by_menu" not in plan
    with pytest.raises(PurgeError, match="invalid_token"):
        server_purge.purge(store, FakeVault(), node_id, "not-a-token", rpc=rpc, connector=no_connection)
    assert store.conn.execute("SELECT state FROM node_services WHERE node_id=?", (node_id,)).fetchone()[0] == "ready"
    result = server_purge.purge(store, FakeVault(), node_id, plan["token"], rpc=rpc, connector=no_connection)
    assert result["complete"] and seen[-1]["operation"] == "purge" and seen[-1]["fence"] > 1
    assert set(runner.containers) == {"gosha-db-1"}
    conn = store.conn
    assert tuple(conn.execute("SELECT state, helper_hash FROM node_services WHERE node_id=?", (node_id,)).fetchone()) == ("pending", None)
    assert conn.execute("SELECT state FROM node_services WHERE node_id='local'").fetchone()[0] == "ready"
    assert conn.execute("SELECT state FROM node_certificates WHERE id='cert'").fetchone()[0] == "revoked"
    assert conn.execute("SELECT verified_at FROM node_agent_deployments").fetchone()[0] is None
    assert conn.execute("SELECT state FROM gateway_links").fetchone()[0] == "pending"
    assert conn.execute("SELECT state FROM vless_gateways").fetchone()[0] == "rolled_back"
    assert store.get(job)["state"] == "cancelled"
    assert [tuple(row) for row in conn.execute("SELECT name FROM users")] == [("kept",)]
    assert conn.execute("SELECT 1 FROM nodes WHERE id=?", (node_id,)).fetchone()
    # Nothing left to manage: the bot no longer has service access to it.
    with pytest.raises(PurgeError, match="service_access_unavailable"):
        server_purge.preview(store, FakeVault(), node_id, rpc=rpc, connector=no_connection)
    with pytest.raises(PurgeError, match="no_managed_foreign_node"):
        server_purge.foreign_node(store.conn)
    store.close()


def test_controller_rejects_changed_preview_incomplete_purge_and_old_helpers(tmp_path):
    store, node_id, _ = controller_db(tmp_path)
    capabilities = [PURGE_CAPABILITY]
    answer = {}

    async def rpc(connection, request, **kwargs):
        if request["operation"] == "status":
            return {"node_id": node_id, "version": 1, "fence": 3, "capabilities": capabilities}
        if answer.get("error"):
            raise SetupError(answer["error"])
        return dict(answer, node_id=node_id)

    answer.update(error="purge_preview_changed")
    with pytest.raises(PurgeError, match="purge_preview_changed"):
        server_purge.purge(store, FakeVault(), node_id, "0" * 16, rpc=rpc, connector=no_connection)
    answer.clear()
    answer.update(complete=False, results=[{"kind": "container", "name": "ac-link-a", "result": "failed"}])
    assert server_purge.purge(store, FakeVault(), node_id, "0" * 16, rpc=rpc, connector=no_connection)["complete"] is False
    assert store.conn.execute("SELECT state FROM node_services WHERE node_id=?", (node_id,)).fetchone()[0] == "ready"
    capabilities.clear()
    with pytest.raises(PurgeError, match="node_update_required"):
        server_purge.preview(store, FakeVault(), node_id, rpc=rpc, connector=no_connection)
    store.close()


def test_local_purge_marks_both_link_ends_without_dropping_data(tmp_path):
    store, node_id, _ = controller_db(tmp_path)
    mark_removed(store.conn, "local", 5.0)
    store.conn.commit()
    assert store.conn.execute("SELECT state FROM node_services WHERE node_id='local'").fetchone()[0] == "pending"
    assert store.conn.execute("SELECT state FROM node_services WHERE node_id=?", (node_id,)).fetchone()[0] == "ready"
    assert store.conn.execute("SELECT state FROM gateway_links").fetchone()[0] == "pending"
    assert store.conn.execute("SELECT state FROM vless_gateways").fetchone()[0] == "rolled_back"
    assert store.conn.execute("SELECT count(*) FROM users").fetchone()[0] == 1
    store.close()


def test_cli_requires_preview_token_for_purge(tmp_path, monkeypatch, capsys):
    from app import manage
    store, node_id, _ = controller_db(tmp_path)
    store.close()
    monkeypatch.setenv("DB_PATH", str(tmp_path / "bot.db"))
    monkeypatch.setattr(manage, "configured_vault", lambda: FakeVault())
    calls = []
    monkeypatch.setattr(server_purge, "preview", lambda store, vault, logical: calls.append(("preview", logical)) or {"token": "a" * 16})
    monkeypatch.setattr(server_purge, "purge", lambda store, vault, logical, token: calls.append(("purge", logical, token)) or {"complete": True})
    for argv in (["purge-foreign", "--preview"], ["purge-local", "--confirm", "b" * 16]):
        monkeypatch.setattr("sys.argv", ["manage"] + argv)
        manage.main()
    assert calls == [("preview", node_id), ("purge", "local", "b" * 16)]
    monkeypatch.setattr("sys.argv", ["manage", "purge-local"])
    with pytest.raises(SystemExit):
        manage.main()  # Neither --preview nor --confirm.

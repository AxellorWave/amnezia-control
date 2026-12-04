"""Foreign nodes with one, two or three (and more) public IPv4 addresses."""
import json
import sqlite3
import uuid

import pytest

from test_cascade_bootstrap import fresh  # noqa: F401  (fixture used by console)
from test_cascade_wizard import console, report  # noqa: F401
from app import cascade_wizard as wizard
from app import remote_node
from app import node_reports
from app.inventory import (Inventory, address_mode, endpoint_rows, link_roles, migrate, mode_for, node_roles)
from app.remote_node import (STATE, VLESS_IMAGE, LinkHealth, Node, NodeError, canonical, validate_endpoints,
                             validate_vless_payload, vless_config, write_private)
from app.vless_links import create_identity, role_payload

EXIT, LINK_A, LINK_B, EXTRA = "9.9.9.1", "9.9.9.2", "9.9.9.3", "9.9.9.4"
THREE = {"exit": EXIT, "link_a": LINK_A, "link_b": LINK_B}
TWO = {"exit": EXIT, "link_a": LINK_A}
ONE = {"exit": EXIT, "link_a": EXIT}
MODES = {"three": THREE, "two": TWO, "one": ONE}


# ------------------------------------------------------------------ inventory

def inventory():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE protocols (id TEXT PRIMARY KEY, origin TEXT, container TEXT, settings TEXT, installed_at TEXT)")
    migrate(conn)
    return conn


def test_role_assignments_map_to_exactly_one_mode_and_refuse_reuse():
    assert mode_for(THREE) == "three" and mode_for(TWO) == "two" and mode_for(ONE) == "one"
    for bad in ({"exit": EXIT, "link_a": EXIT, "link_b": LINK_B}, {"exit": EXIT, "link_a": LINK_A, "link_b": LINK_A},
                {"exit": EXIT, "link_a": LINK_A, "link_b": EXIT}, {"exit": EXIT}, {"link_a": LINK_A},
                {"exit": EXIT, "link_b": LINK_B}):
        with pytest.raises(ValueError):
            mode_for(bad)
    assert link_roles("three") == ("link_a", "link_b") and link_roles("two") == link_roles("one") == ("link_a",)


@pytest.mark.parametrize("mode", ["three", "two", "one"])
def test_assigned_roles_store_the_mode_and_readers_see_a_shared_link(mode):
    conn = inventory()
    node = Inventory(conn).add_foreign_node("Foreign")
    assert Inventory(conn).assign_roles(node, MODES[mode], reason="test") == mode
    assert address_mode(conn, node) == mode
    assert node_roles(conn, node) == MODES[mode]
    stored = dict(conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (node,)))
    assert stored == ({"exit": EXIT} if mode == "one" else MODES[mode])
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE node_address_modes SET mode='three' WHERE node_id=?", (node,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM node_address_modes WHERE node_id=?", (node,))
    with pytest.raises(ValueError):
        Inventory(conn).assign_roles(node, THREE, reason="again")


def test_single_link_modes_refuse_extra_roles_and_exit_stays_protected():
    conn = inventory()
    two = Inventory(conn).add_foreign_node("Two")
    Inventory(conn).assign_roles(two, TWO, reason="test")
    with pytest.raises(sqlite3.IntegrityError, match="address mode"):
        Inventory(conn).assign_endpoint(two, "link_b", LINK_B, reason="reserve")
    with pytest.raises((ValueError, sqlite3.IntegrityError)):
        Inventory(conn).assign_endpoint(two, "exit", EXTRA, reason="move exit")
    # LINK-A alone can still be replaced, never onto the EXIT address.
    assert Inventory(conn).assign_endpoint(two, "link_a", EXTRA, reason="moved", expected_revision=1)["address"] == EXTRA
    with pytest.raises(sqlite3.IntegrityError):
        Inventory(conn).assign_endpoint(two, "link_a", EXIT, reason="onto exit", expected_revision=2)
    one = Inventory(conn).add_foreign_node("One")
    Inventory(conn).assign_roles(one, {"exit": "149.112.112.10", "link_a": "149.112.112.10"}, reason="test")
    for role, address in (("link_a", "149.112.112.11"), ("link_b", "149.112.112.12")):
        with pytest.raises(sqlite3.IntegrityError, match="address mode"):
            Inventory(conn).assign_endpoint(one, role, address, reason="extra")


def test_existing_three_role_inventory_is_unchanged_by_the_additive_migration():
    conn = inventory()
    # Recreate the schema as it was before address modes existed.
    for name in ("address_mode_first", "address_mode_immutable", "address_mode_delete", "address_mode_roles"):
        conn.execute("DROP TRIGGER " + name)
    conn.execute("DROP TABLE node_address_modes")
    node = Inventory(conn).add_foreign_node("Production")
    for role, address in (("exit", "150.241.106.214"), ("link_a", "150.241.97.252"), ("link_b", "150.241.99.147")):
        Inventory(conn).assign_endpoint(node, role, address, reason="initial cascade setup")
    tables = ("nodes", "node_endpoints", "endpoint_events", "inventory_migrations")
    before = {table: conn.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall() for table in tables}
    assert address_mode(conn, node) == "three"  # Readers work before the migration too.
    migrate(conn)
    migrate(conn)
    assert {table: conn.execute(f"SELECT * FROM {table} ORDER BY 1,2").fetchall() for table in tables} == before
    assert conn.execute("SELECT COUNT(*) FROM node_address_modes").fetchone()[0] == 0
    assert address_mode(conn, node) == "three"
    assert node_roles(conn, node) == {"exit": "150.241.106.214", "link_a": "150.241.97.252", "link_b": "150.241.99.147"}
    # An existing node can never gain a different mode afterwards.
    with pytest.raises(sqlite3.IntegrityError, match="address mode is fixed"):
        conn.execute("INSERT INTO node_address_modes VALUES (?, 'one', 'now')", (node,))
    # The protected EXIT and the LINK replacement rules are as before.
    with pytest.raises((ValueError, sqlite3.IntegrityError)):
        Inventory(conn).assign_endpoint(node, "exit", "150.241.1.1", reason="move exit")
    with pytest.raises(sqlite3.IntegrityError):
        Inventory(conn).assign_endpoint(node, "link_b", "150.241.106.214", reason="exit as reserve", expected_revision=1)
    assert Inventory(conn).assign_endpoint(node, "link_b", "150.241.1.2", reason="replace", expected_revision=1)["revision"] == 2


def test_desired_plans_of_three_address_nodes_keep_their_stored_shape():
    from app.link_setup import _desired, desired_links
    conn = inventory()
    conn.row_factory = sqlite3.Row
    from app.ssh import migrate as migrate_ssh
    from app.node_setup import migrate as migrate_setup
    migrate_ssh(conn)
    migrate_setup(conn)
    nodes = {}
    for mode, roles in MODES.items():
        node = Inventory(conn).add_foreign_node(mode)
        Inventory(conn).assign_roles(node, roles, reason="test")
        nodes[mode] = node
    import app.link_setup as link_setup
    original = link_setup.HostTrust

    class Trust:
        def __init__(self, conn):
            pass

        def get(self, logical):
            return {"trusted_key": "key", "revision": 1}
    link_setup.HostTrust = Trust
    for node in list(nodes.values()) + ["local"]:
        conn.execute("INSERT INTO node_services (node_id, credential_ref, state, updated_at) VALUES (?, 'ref', 'ready', 0)", (node,))
    try:
        three = _desired(conn, nodes["three"], {"link_a": {"port": 443}, "link_b": {"port": 443}})
        assert "address_mode" not in three and set(three["endpoints"]) == {"exit", "link_a", "link_b"}
        two = _desired(conn, nodes["two"], {"link_a": {"port": 443}})
        assert two["address_mode"] == "two" and set(two["endpoints"]) == {"exit", "link_a"}
        one = _desired(conn, nodes["one"], {"link_a": {"port": 443}})
        assert one["endpoints"]["link_a"] == one["endpoints"]["exit"] and one["address_mode"] == "one"
        assert desired_links(three) == ("link_a", "link_b") and desired_links(one) == ("link_a",)
        identity = create_identity(nodes["one"])
        payload = role_payload(one, identity, "link_a", local=True)
        assert payload["address_mode"] == "one" and payload["endpoints"] == ONE
        assert "address_mode" not in role_payload(three, create_identity(nodes["three"]), "link_b", local=True)
    finally:
        link_setup.HostTrust = original


# ------------------------------------------------------------------ executor validation

ACCEPT = [("three", None, THREE), ("two", "two", TWO), ("one", "one", ONE)]
REJECT = [
    (None, {"exit": EXIT, "link_a": EXIT, "link_b": LINK_B}),   # shared EXIT without declaring it
    (None, TWO),                                                  # missing LINK-B in three-address mode
    (None, ONE),
    ("two", THREE),                                               # LINK-B in a single-link mode
    ("two", ONE),                                                 # shared EXIT declared as two
    ("one", TWO),                                                 # distinct addresses declared as shared
    ("one", THREE),
    ("three", THREE),                                             # "three" is never declared explicitly
    ("four", THREE),
    ("two", {"exit": EXIT, "link_a": "10.0.0.1"}),
    ("one", {"exit": "10.0.0.1", "link_a": "10.0.0.1"}),
]


def vless_payload(endpoints, declared, role="link_a", local=True):
    node = str(uuid.uuid4())
    identity = create_identity(node)
    desired = {"node_id": node, "endpoints": {key: {"address": value} for key, value in endpoints.items()},
               "parameters": {key: {"port": 443} for key in endpoints if key != "exit"}}
    if declared:
        desired["address_mode"] = declared
    return role_payload(desired, identity, role, local=local)


@pytest.mark.parametrize("mode,declared,endpoints", ACCEPT)
def test_executor_accepts_each_declared_mode(mode, declared, endpoints):
    assert validate_endpoints(dict(endpoints), mode, "bad") == endpoints
    for local in (True, False):
        assert validate_vless_payload(vless_payload(endpoints, declared, local=local), local)


@pytest.mark.parametrize("declared,endpoints", REJECT)
def test_executor_rejects_undeclared_or_mismatched_address_reuse(declared, endpoints):
    payload = vless_payload(THREE, None)
    payload["endpoints"] = dict(endpoints)
    if declared:
        payload["address_mode"] = declared
    with pytest.raises(NodeError):
        validate_vless_payload(payload, True)


@pytest.mark.parametrize("declared,endpoints", [("two", TWO), ("one", ONE)])
def test_single_link_modes_refuse_the_reserve_role(declared, endpoints):
    payload = vless_payload(endpoints, declared)
    with pytest.raises(NodeError):
        validate_vless_payload(dict(payload, role="link_b"), True)


def test_shared_exit_listens_on_the_exit_address_and_leaves_from_it():
    payload = vless_payload(ONE, "one", local=False)
    server = vless_config(payload, local=False)
    assert server["inbounds"][0]["listen"] == EXIT
    assert server["outbounds"][0]["inet4_bind_address"] == EXIT
    client = vless_config(vless_payload(ONE, "one"), local=True)
    assert client["outbounds"][0]["server"] == EXIT


def test_unbind_endpoints_follow_the_declared_mode():
    assert Node._unbind_endpoints(dict(THREE)) == (THREE, "three")
    assert Node._unbind_endpoints(dict(TWO), "two") == (TWO, "two")
    assert Node._unbind_endpoints(dict(ONE), "one") == (ONE, "one")
    for endpoints, declared in ((TWO, None), (ONE, "two"), (THREE, "two"), (TWO, "one"), (THREE, "three")):
        with pytest.raises(NodeError, match="invalid_unbind"):
            Node._unbind_endpoints(dict(endpoints), declared)


# ------------------------------------------------------------------ executor configure / activate

class Runner:
    """Fake host: one sing-box container per role and a default route."""

    def __init__(self, tmp_path):
        self.tmp_path, self.containers, self.calls = tmp_path, {}, []

    def run(self, args, **kwargs):
        self.calls.append(args)
        if args[:3] == ["docker", "inspect", "--type"]:
            container = self.containers.get(args[-1])
            return json.dumps([container]) if container else None
        if args[:3] == ["ip", "link", "show"]:
            return "present" if any(name.endswith(args[-1][-1]) for name in self.containers) else None
        if args[0] == "ss":
            return ""
        if args[:4] == ["ip", "-j", "route", "show"]:
            return json.dumps([{"dst": "default", "dev": "eth0", "metric": 0}])
        if args[:3] == ["docker", "run", "-d"]:
            labels = dict(args[index + 1].split("=", 1) for index, value in enumerate(args) if value == "--label")
            name = args[args.index("--name") + 1]
            role = labels["amnezia-control.role"]
            self.containers[name] = {
                "Config": {"Labels": labels, "Image": VLESS_IMAGE, "Cmd": ["run", "-c", "/etc/sing-box/config.json"]},
                "State": {"Running": True}, "HostConfig": {"NetworkMode": "host"},
                "Mounts": [{"Source": str(self.tmp_path / "var/lib/amnezia-control/node/vless" / role),
                            "Destination": "/etc/sing-box", "RW": False}]}
        return "ok"


def configured(tmp_path, endpoints, declared):
    runner = Runner(tmp_path)
    node = Node(prefix=tmp_path, runner=runner, source=b"x")
    node.state.mkdir(parents=True)
    identity = create_identity(str(uuid.uuid4()))
    desired = {"node_id": "n", "endpoints": {key: {"address": value} for key, value in endpoints.items()},
               "parameters": {key: {"port": 443} for key in endpoints if key != "exit"}}
    if declared:
        desired["address_mode"] = declared
    roles = ("link_a", "link_b") if declared is None else ("link_a",)
    for role in roles:
        node.configure_vless_link("local", role_payload(desired, identity, role, local=True))
    node.probe_vless_link = lambda role: {"role": role, "healthy": True}
    applied = []
    node.configure_bot_egress = lambda node_id, policy: applied.append(policy)
    return node, runner, applied, identity, desired


@pytest.mark.parametrize("declared,endpoints", [("two", TWO), ("one", ONE)])
def test_single_link_is_configured_and_activated_with_its_declared_mode(tmp_path, declared, endpoints):
    node, runner, applied, identity, desired = configured(tmp_path, endpoints, declared)
    metadata = json.loads((node.state / "vless/link_a.json").read_text())
    assert metadata["address_mode"] == declared and metadata["endpoints"] == endpoints
    assert not (node.state / "vless/link_b.json").exists()
    assert sum(args[:3] == ["docker", "run", "-d"] for args in runner.calls) == 1
    with pytest.raises(NodeError, match="invalid_vless_activation"):
        node.activate_vless_links("local", {"enabled": True, "active": "link_b", "expected_exit": EXIT})
    result = node.activate_vless_links("local", {"enabled": True, "active": "link_a", "expected_exit": EXIT})
    assert result == {"transport": "vless", "active": "link_a", "exit": EXIT}
    assert applied == [dict(endpoints, active="link_a", address_mode=declared)]
    # A changed mode is a different identity, not a silent reconfiguration.
    other = dict(desired, address_mode="two" if declared == "one" else "one",
                 endpoints={"exit": {"address": EXIT}, "link_a": {"address": EXIT if declared == "two" else LINK_A}})
    with pytest.raises(NodeError, match="protected_service_identity"):
        node.configure_vless_link("local", role_payload(other, identity, "link_a", local=True))


def test_three_address_activation_is_unchanged_and_needs_both_links(tmp_path):
    node, runner, applied, identity, desired = configured(tmp_path, THREE, None)
    assert "address_mode" not in json.loads((node.state / "vless/link_a.json").read_text())
    node.activate_vless_links("local", {"enabled": True, "active": "link_b", "expected_exit": EXIT})
    assert applied == [dict(THREE, active="link_b")]
    (node.state / "vless/link_b.json").unlink()
    with pytest.raises(FileNotFoundError):
        node.activate_vless_links("local", {"enabled": True, "active": "link_a", "expected_exit": EXIT})


@pytest.mark.parametrize("declared,endpoints", [("two", TWO), ("one", ONE)])
def test_egress_routing_uses_the_single_link_only(tmp_path, declared, endpoints):
    node, runner, applied, identity, desired = configured(tmp_path, endpoints, declared)
    write_private(node.state / "vless-gateway.json", canonical({"enabled": True}))
    policy = dict(endpoints, active="link_a", address_mode=declared)
    mode, links, public = node._egress_context("local", policy)
    assert mode == "local" and set(links) == {"link_a"} and public == "eth0"
    for bad in (dict(policy, active="link_b"), dict(policy, link_b=LINK_B), {k: v for k, v in policy.items() if k != "address_mode"},
                dict(policy, address_mode="three"), dict(policy, address_mode="two" if declared == "one" else "one")):
        with pytest.raises(NodeError):
            node._egress_context("local", bad)
    write_private(node.state / "vless-gateway.json", canonical({"enabled": False}))
    with pytest.raises(NodeError, match="single_link_requires_vless"):
        node._egress_context("local", policy)
    with pytest.raises(NodeError, match="single_link_requires_vless"):
        node._egress_context(str(uuid.uuid4()), policy)


def test_user_policy_translates_only_present_links(tmp_path):
    node = Node(prefix=tmp_path, runner=type("R", (), {"run": lambda self, args, **kw: json.dumps(
        [{"addr_info": [{"family": "inet", "local": "192.0.2.10"}]}])})(), source=b"x")
    node._nft_owned = lambda name: False
    policy = {"foreign": [], "direct": [], "mode": "selected_foreign", "ipv6": "blocked"}
    single = node._user_policy_script(policy, {"link_a": {"local": "10.253.240.1"}})
    assert 'oifname "ac-link-a" snat ip to 10.253.240.1' in single and 'oifname "ac-link-b" snat' not in single
    both = node._user_policy_script(policy, {"link_a": {"local": "10.253.240.1"}, "link_b": {"local": "10.253.240.5"}})
    assert ('  meta mark 44051 oifname "ac-link-a" snat ip to 10.253.240.1\n'
            '  meta mark 44051 oifname "ac-link-b" snat ip to 10.253.240.5\n }\n}\n') in both


# ------------------------------------------------------------------ monitor

def test_single_link_health_never_switches_and_reports_all_links_unavailable():
    health = LinkHealth("link_a", roles=("link_a",))
    assert health.observe({"link_a": True}, 0) == []
    health.observe({"link_a": False}, 10)
    health.observe({"link_a": False}, 20)
    events = health.observe({"link_a": False}, 30)
    assert events == [{"kind": "link_unavailable", "role": "link_a"},
                      {"kind": "all_links_unavailable", "active": "link_a", "links": 1}]
    assert health.active == "link_a" and health.last_switch is None
    assert health.observe({"link_a": False}, 200) == []
    health.observe({"link_a": True}, 210)
    assert [event["kind"] for event in health.observe({"link_a": True}, 220)] == ["link_recovered", "link_path_recovered"]
    with pytest.raises(ValueError):
        health.observe({"link_a": True, "link_b": True}, 230)


@pytest.mark.parametrize("declared,endpoints", [("two", TWO), ("one", ONE)])
def test_monitor_with_one_link_never_attempts_failover(tmp_path, monkeypatch, declared, endpoints):
    monkeypatch.setattr(remote_node, "LINK_RETRY_PAUSE", 0)
    node = Node(prefix=tmp_path, source=b"x")
    state = tmp_path / STATE.lstrip("/")
    write_private(state / "vless-gateway.json", canonical({"enabled": True}))
    policy = dict(endpoints, active="link_a", address_mode=declared)
    write_private(state / "bot-egress.json", canonical({"version": 1, "node_id": "local", "policy": policy}))
    switched = []
    node._switch_link = lambda role: switched.append(role)
    probed = []
    node.probe_vless_link = lambda role: probed.append(role) or {"healthy": False}
    events = []
    for index in range(5):
        events += node.monitor_links(index * 10, node.probe_links())
    assert set(probed) == {"link_a"} and switched == []
    assert [event["kind"] for event in events] == ["link_unavailable", "all_links_unavailable"]
    stored = json.loads((state / "link-events.json").read_text())
    assert stored[-1]["details"] == {"active": "link_a", "links": 1, "exit": EXIT}
    assert json.loads((state / "bot-egress.json").read_text())["policy"] == policy
    text = node_reports.link_event_text("all_links_unavailable", stored[-1]["details"])
    assert text.startswith("Единственный канал до зарубежного сервера не работает.")
    assert node_reports.link_event_text("all_links_unavailable", {"active": "link_a"}).startswith("Оба канала")


# ------------------------------------------------------------------ wizard

def assigned(store, node):
    return node_roles(store.conn, node), address_mode(store.conn, node)


@pytest.mark.parametrize("addresses,answers,roles,mode", [
    (["8.8.8.8"], ["да"], {"exit": "8.8.8.8", "link_a": "8.8.8.8"}, "one"),
    (["8.8.8.8", "8.8.4.4"], ["8.8.4.4", "да"], {"exit": "8.8.4.4", "link_a": "8.8.8.8"}, "two"),
    (["8.8.8.8", "8.8.4.4", "1.1.1.1"], ["8.8.8.8", "8.8.4.4", "1.1.1.1", "да"],
     {"exit": "8.8.8.8", "link_a": "8.8.4.4", "link_b": "1.1.1.1"}, "three"),
    (["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"], ["9.9.9.9", "1.1.1.1", "8.8.8.8", "да"],
     {"exit": "9.9.9.9", "link_a": "1.1.1.1", "link_b": "8.8.8.8"}, "three"),
])
def test_wizard_offers_the_mode_matching_the_address_count(console, monkeypatch, capsys, addresses, answers, roles, mode):
    store, node, _ = console
    identifier = report(store, node, addresses=addresses)
    prompts = []
    values = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or next(values))
    wizard._roles(store, node, identifier)
    assert assigned(store, node) == (roles, mode)
    printed = capsys.readouterr().out
    assert wizard.MODE_TEXT[mode] in printed
    if mode == "three":
        assert [prompt.split(":")[0] for prompt in prompts[:3]] == ["Постоянный EXIT", "LINK-A", "LINK-B"]
        if len(addresses) > 3:
            assert "лишние" in printed and "8.8.4.4" not in roles.values()
    elif mode == "two":
        assert len(prompts) == 2 and "Постоянный EXIT" in prompts[0]
    else:
        assert len(prompts) == 1 and "один адрес" in prompts[0]
        assert "EXIT не отделён" in printed and "Резервного канала нет" in printed
    # Re-entry keeps the established roles.
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("must not ask again"))
    wizard._roles(store, node, identifier)
    assert assigned(store, node) == (roles, mode)


@pytest.mark.parametrize("addresses,answers", [
    (["8.8.8.8"], ["нет"]),
    (["8.8.8.8", "8.8.4.4"], ["1.1.1.1"]),
    (["8.8.8.8", "8.8.4.4"], ["8.8.8.8", "нет"]),
])
def test_wizard_single_link_modes_assign_nothing_without_confirmation(console, monkeypatch, addresses, answers):
    store, node, _ = console
    identifier = report(store, node, addresses=addresses)
    values = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt: next(values))
    with pytest.raises(wizard.WizardError):
        wizard._roles(store, node, identifier)
    assert store.conn.execute("SELECT COUNT(*) FROM node_endpoints").fetchone()[0] == 0
    assert store.conn.execute("SELECT COUNT(*) FROM node_address_modes").fetchone()[0] == 0


def test_replacement_endpoints_and_unbind_payload_carry_the_mode():
    from app import foreign_replacement as replacement
    conn = inventory()
    for roles, declared in ((THREE, None), (TWO, "two"), (ONE, "one")):
        node = Inventory(conn).add_foreign_node("n" + str(declared))
        Inventory(conn).assign_roles(node, roles, reason="test")
        values = replacement.endpoints(conn, node)
        assert values == roles
        payload = replacement._unbind_payload(values, token="0" * 16)
        assert payload.get("address_mode") == declared and payload["endpoints"] == roles
        assert wizard.roles_text(values).count("LINK-B") == (1 if declared is None else 0)


def test_unbind_to_a_single_link_node_removes_the_reserve_and_rebinds(tmp_path):
    runner = Runner(tmp_path)
    node = Node(prefix=tmp_path, runner=runner, source=b"x")
    node.state.mkdir(parents=True)
    old = {"exit": "149.112.112.1", "link_a": "149.112.112.2", "link_b": "149.112.112.3"}
    for role in ("link_a", "link_b"):
        write_private(node.state / "vless" / (role + ".json"), canonical({"endpoints": old}))
    write_private(node.state / "bot-egress.json", canonical({"version": 1, "node_id": "local",
                                                             "policy": dict(old, active="link_b")}))
    node._purge_container_owned = lambda node_id, name, rule: None
    with pytest.raises(NodeError, match="invalid_unbind"):
        node.unbind_plan("local", dict(TWO))
    plan = node.unbind_plan("local", dict(TWO), "two")
    assert plan["address_mode"] == "two" and plan["previous"] == old
    names = {item["name"] for item in plan["items"]}
    assert STATE + "/vless/link_b.json" in names and STATE + "/vless/link_a.json" in names
    result = node.unbind_foreign("local", {"token": plan["token"], "endpoints": dict(TWO), "address_mode": "two"})
    assert result["complete"]
    policy = json.loads((node.state / "bot-egress.json").read_text())["policy"]
    assert policy == dict(TWO, active="link_a", address_mode="two")  # LINK-B is gone: back to LINK-A.


# ------------------------------------------------------------------ readers and screens

@pytest.fixture
def screens(tmp_path, monkeypatch):
    from app.db import init_db
    from app.handlers import servers_admin as servers
    path = tmp_path / "bot.db"
    nodes = {}
    with sqlite3.connect(path) as conn:
        init_db(conn)
        for mode, roles in MODES.items():
            nodes[mode] = Inventory(conn).add_foreign_node("Foreign " + mode)
            Inventory(conn).assign_roles(nodes[mode], roles, reason="fixture")
            from app.bot_egress import migrate as migrate_egress
            migrate_egress(conn)
            conn.execute("INSERT INTO bot_egress_plans VALUES (?,?,?,NULL,1.0)",
                         (str(uuid.uuid4()), nodes[mode], json.dumps({"active": "link_a"})))
    monkeypatch.setattr(servers, "DB_PATH", str(path))
    return servers, nodes, path


def buttons(markup):
    return " ".join(button.text for row in markup.inline_keyboard for button in row)


def test_server_screens_hide_reserve_and_switching_without_link_b(screens):
    from app.ui import rich_to_plain
    servers, nodes, _ = screens
    for mode, node in nodes.items():
        text, markup = servers.node_view(node)
        plain = rich_to_plain(text)
        if mode == "three":
            assert "Резервный канал" in plain and "Каналы A / B и UDP" in buttons(markup)
        else:
            assert "Резервный канал" not in plain and "Резервного канала нет" in plain
            assert "Каналы A / B" not in buttons(markup) and "Путь UDP" in buttons(markup)
            text, markup = servers.channels_view(node)
            assert "выбирать канал нечего" in rich_to_plain(text) and "Через" not in buttons(markup)
        text, _ = servers.technical_node_view(node)
        plain = rich_to_plain(text)
        assert ("LINK-B" in plain) == (mode == "three")
        assert ("тот же адрес, что EXIT" in plain) == (mode == "one")


def test_cli_status_names_the_mode(screens, monkeypatch):
    from app import control_cli
    _, nodes, path = screens
    monkeypatch.setenv("DB_PATH", str(path))
    text = "\n".join(control_cli.status())
    assert "один адрес: EXIT и LINK-A совпадают" in text and "два адреса, без резервного канала" in text
    assert text.count("LINK-B") == 1


def test_egress_snapshot_refuses_reserve_in_single_link_modes(screens):
    from app.bot_egress import _snapshot
    from app.jobs import JobStore
    _, nodes, path = screens
    store = JobStore(path)
    try:
        for mode in ("two", "one"):
            with pytest.raises(ValueError):
                _snapshot(store.conn, nodes[mode], "link_b")
    finally:
        store.close()


@pytest.mark.parametrize("mode,missing,role,blocked", [
    ("two", "link_a", "link_a", None), ("one", "exit", "link_a", "shared_exit"), ("one", "exit", "exit", "exit_protected")])
def test_address_change_prompts_respect_single_link_modes(tmp_path, monkeypatch, mode, missing, role, blocked):
    from app import address_changes as changes, vless_links
    from app.db import init_db
    from app.handlers import servers_admin as servers
    from app.jobs import JobStore
    from app.ui import rich_to_plain
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node_reports.migrate(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
        Inventory(conn).assign_roles(node, MODES[mode], reason="fixture")
        reported = sorted((set(MODES[mode].values()) - {MODES[mode][missing]}) | {EXTRA})
        condition = json.dumps({"missing": [missing], "new": [EXTRA]}, sort_keys=True)
        conn.execute("INSERT INTO node_reports VALUES (?, 1, 'h', ?, ?, 0)", (node, json.dumps(reported), condition))
        conn.execute("INSERT INTO node_address_prompts (id,node_id,address,condition,state,created_at) "
                     "VALUES ('0123456789ab', ?, ?, ?, 'pending', 0)", (node, EXTRA, condition))
    store = JobStore(path)
    try:
        vless_links.migrate(store.conn)
        with store.conn:
            store.conn.execute("INSERT INTO vless_gateways VALUES (?, 'ref', '{}', 'active', 0, 0)", (node,))
        details = changes.plan(store, "0123456789ab", role)
        assert details["mode"] == mode and details["blocked"] == blocked
        assert "link_b" not in details["endpoints"]
        text, markup = changes.prompt_view(store.conn, node, condition, "")
        assert ("Сменить его из бота нельзя" in text) == (mode == "one")
    finally:
        store.close()
    monkeypatch.setattr(servers, "DB_PATH", str(path))
    text, markup = servers.address_plan_view("0123456789ab", role)
    plain = rich_to_plain(text)
    assert "LINK-B" not in plain
    assert ("Подтвердить" in buttons(markup)) == (blocked is None)
    if mode == "two":
        assert "резервного канала нет" in plain

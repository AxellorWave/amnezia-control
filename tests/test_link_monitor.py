import json
import sqlite3
import uuid

import pytest

from app import node_reports
from app.remote_node import STATE, LinkHealth, Node, NodeError, canonical, write_private


def test_failure_threshold_fresh_reserve_and_no_automatic_failback():
    state = LinkHealth("link_a")
    assert state.observe({"link_a": True, "link_b": True}, 0) == []
    assert state.observe({"link_a": False, "link_b": True}, 10) == []
    assert state.observe({"link_a": False, "link_b": True}, 20) == []
    events = state.observe({"link_a": False, "link_b": True}, 30)
    assert state.active == "link_b"
    assert {event["kind"] for event in events} == {"link_unavailable", "link_switched"}
    state.observe({"link_a": True, "link_b": True}, 40)
    assert state.observe({"link_a": True, "link_b": True}, 50) == [{"kind": "link_recovered", "role": "link_a"}]
    assert state.active == "link_b"


def test_unverified_reserve_is_never_used_and_repeated_events_are_coalesced():
    state = LinkHealth("link_a")
    for now in (0, 10):
        state.observe({"link_a": None, "link_b": False}, now)
    events = state.observe({"link_a": None, "link_b": False}, 20)
    assert state.active == "link_a" and state.unavailable
    assert any(event["kind"] == "all_links_unavailable" for event in events)
    assert state.observe({"link_a": None, "link_b": False}, 30) == []
    state.observe({"link_a": False, "link_b": True}, 40)
    assert state.active == "link_a" and state.unavailable
    state.observe({"link_a": False, "link_b": True}, 50)
    assert state.active == "link_b" and not state.unavailable


def test_cooldown_and_state_survives_restart():
    state = LinkHealth("link_a")
    for now in (0, 10, 20):
        state.observe({"link_a": False, "link_b": True}, now)
    assert state.active == "link_b"
    restored = LinkHealth("link_b", json.loads(canonical(state.state())))
    for now in (30, 40, 50, 60):
        restored.observe({"link_a": True, "link_b": False}, now)
    assert restored.active == "link_b"
    restored.observe({"link_a": True, "link_b": False}, 80)
    assert restored.active == "link_a"


@pytest.fixture
def node(tmp_path, monkeypatch):
    node = Node(prefix=tmp_path, source=b"x")
    state = tmp_path / STATE.lstrip("/")
    write_private(state / "vless-gateway.json", canonical({"enabled": True}))
    policy = {"exit": "203.0.113.1", "link_a": "203.0.113.2", "link_b": "203.0.113.3", "active": "link_a"}
    write_private(state / "bot-egress.json", canonical({"version": 1, "node_id": "local", "policy": policy}))
    applied = []
    node.restore_egress = lambda mode, activate: applied.append(
        json.loads((state / "bot-egress.json").read_text())["policy"]["active"])
    node.routing_intact = lambda: True
    return node, state, applied


def rounds(node, results, start=0):
    events = []
    for index, value in enumerate(results):
        events += node.monitor_links(start + index * 10, value)
    return events


def test_monitor_switches_routing_and_records_events(node):
    node, state, applied = node
    down = {"link_a": False, "link_b": True}
    events = rounds(node, [{"link_a": True, "link_b": True}] * 2 + [down] * 3)
    assert [event["kind"] for event in events] == ["link_unavailable", "link_switched"]
    assert applied == ["link_b"]
    assert json.loads((state / "bot-egress.json").read_text())["policy"]["active"] == "link_b"
    stored = json.loads((state / "link-events.json").read_text())
    assert [entry["kind"] for entry in stored] == ["link_unavailable", "link_switched"]
    assert all(entry["details"]["exit"] == "203.0.113.1" for entry in stored)
    assert stored[1]["details"]["previous"] == "link_a" and stored[1]["details"]["active"] == "link_b"
    # Recovery of link_a is reported, traffic stays on link_b.
    assert [event["kind"] for event in rounds(node, [{"link_a": True, "link_b": True}] * 2, 100)] == ["link_recovered"]
    assert applied == ["link_b"]


def test_failed_switch_restores_previous_routing_and_reports(node):
    node, state, applied = node
    calls = []

    def flaky(mode, activate):
        active = json.loads((state / "bot-egress.json").read_text())["policy"]["active"]
        calls.append(active)
        if active == "link_b":
            raise NodeError("command_failed")
    node.restore_egress = flaky
    events = rounds(node, [{"link_a": True, "link_b": True}] * 2 + [{"link_a": False, "link_b": True}] * 3)
    assert calls == ["link_b", "link_a"]
    assert json.loads((state / "bot-egress.json").read_text())["policy"]["active"] == "link_a"
    assert events[-1] == {"kind": "link_switch_failed", "active": "link_a", "error": "command_failed"}
    assert json.loads((state / "link-monitor.json").read_text())["active"] == "link_a"


def test_monitor_idle_without_vless_or_results(node):
    node, state, applied = node
    assert node.monitor_links(0, None) == []
    (state / "vless-gateway.json").write_text(canonical({"enabled": False}).decode())
    assert node.monitor_links(0, {"link_a": False, "link_b": False}) == []
    assert not (state / "link-monitor.json").exists()


def test_events_file_is_bounded(node):
    node, state, applied = node
    for index in range(120):
        node._record_link_events([{"kind": "link_recovered", "role": "link_a"}], index, "203.0.113.1")
    stored = json.loads((state / "link-events.json").read_text())
    assert len(stored) == 100 and stored[-1]["created_at"] == 119


def test_bot_ingests_events_once_and_skips_malformed(tmp_path):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY)")
    conn.execute("INSERT INTO nodes VALUES ('local')")
    node_reports.migrate(conn)
    good = {"id": str(uuid.uuid4()), "kind": "link_switched", "created_at": 5.0,
            "details": {"previous": "link_a", "active": "link_b", "exit": "203.0.113.1"}}
    path = tmp_path / "link-events.json"
    path.write_text(json.dumps([good, {"id": "x", "kind": "link_switched"}, dict(good, id=str(uuid.uuid4()), kind="rm -rf")]))
    assert node_reports.ingest_link_events(conn, str(path)) == 1
    assert node_reports.ingest_link_events(conn, str(path)) == 0
    assert node_reports.ingest_link_events(conn, str(tmp_path / "missing.json")) == 0
    row = conn.execute("SELECT * FROM node_report_events").fetchone()
    assert (row["node_id"], row["kind"], row["delivered"]) == ("local", "link_switched", 0)
    text = node_reports.link_event_text("link_switched", json.loads(row["details"]))
    assert "LINK-A" in text and "LINK-B" in text and "203.0.113.1" in text




def test_delivery_names_links_and_observation_time(tmp_path):
    import asyncio
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE nodes (id TEXT PRIMARY KEY, name TEXT)")
    conn.execute("INSERT INTO nodes VALUES ('local', 'Россия')")
    node_reports.migrate(conn)
    path = tmp_path / "events.json"
    path.write_text(json.dumps([{"id": str(uuid.uuid4()), "kind": "all_links_unavailable", "created_at": 0,
                                 "details": {"active": "link_a", "exit": "203.0.113.1"}}]))
    node_reports.ingest_link_events(conn, str(path))
    sent = []

    async def send(bot, admin_id, text):
        sent.append(text)
        return True
    asyncio.run(node_reports.deliver_notifications(conn, None, [1], send=send))
    assert len(sent) == 1
    assert "Оба канала" in sent[0] and "Замечено: 01.01 00:00:00 UTC" in sent[0]
    assert conn.execute("SELECT delivered FROM node_report_events").fetchone()[0] == 1




def test_one_lost_attempt_does_not_fail_a_round(tmp_path, monkeypatch):
    from app import remote_node
    monkeypatch.setattr(remote_node, "LINK_RETRY_PAUSE", 0)
    node = Node(prefix=tmp_path, source=b"x")
    state = tmp_path / STATE.lstrip("/")
    write_private(state / "vless-gateway.json", canonical({"enabled": True}))
    policy = {"exit": "198.51.100.10", "link_a": "198.51.100.11", "link_b": "198.51.100.12", "active": "link_a"}
    write_private(state / "bot-egress.json", canonical({"version": 1, "node_id": "local", "policy": policy}))
    calls = {"link_a": 0, "link_b": 0}

    def probe(role):
        calls[role] += 1
        if role == "link_b":
            raise OSError("timeout")
        return {"healthy": calls[role] >= 2}  # the first attempt is lost, the second answers
    node.probe_vless_link = probe
    assert node.probe_links() == {"link_a": True, "link_b": False}
    assert calls == {"link_a": 2, "link_b": remote_node.LINK_CHECK_ATTEMPTS}


def test_check_timing_tolerates_short_outages():
    from app import remote_node
    # A link is declared down only after about three minutes of failed rounds,
    # and the foreign node waits longer than that before writing to Telegram.
    assert remote_node.LINK_CHECK_INTERVAL == 60 and remote_node.LINK_CHECK_ATTEMPTS == 3
    assert remote_node.ALERT_SILENCE > 3 * remote_node.LINK_CHECK_INTERVAL
    assert remote_node.ALERT_STARTUP_GRACE > remote_node.ALERT_SILENCE


@pytest.fixture
def udp_node(node, monkeypatch):
    node, state, applied = node
    selected = {}
    monkeypatch.setattr(node, "_udp_link", lambda role: ({}, {}))
    def select(role, value):
        selected[role] = value
        return True
    monkeypatch.setattr(node, "_select_udp", select)
    return node, state, selected


def test_udp_falls_back_into_vless_after_three_failures_and_returns(udp_node):
    node, state, selected = udp_node
    good, bad = {"link_a": True, "link_b": True}, {"link_a": False, "link_b": True}
    assert node.monitor_udp(0, good) == [] and selected == {"link_a": "vless", "link_b": "vless"}  # not proven yet
    assert node.monitor_udp(30, good) == [] and selected == {"link_a": "hysteria2", "link_b": "hysteria2"}
    assert node.monitor_udp(60, bad) == [] and node.monitor_udp(120, bad) == []
    assert selected["link_a"] == "hysteria2"  # two lost rounds are not enough
    assert node.monitor_udp(180, bad) == [{"kind": "udp_fallback", "role": "link_a"}]
    assert selected == {"link_a": "vless", "link_b": "hysteria2"}
    assert node.monitor_udp(240, good) == [] and selected["link_a"] == "vless"
    assert node.monitor_udp(300, good) == [{"kind": "udp_restored", "role": "link_a"}]
    assert selected["link_a"] == "hysteria2"
    kinds = [entry["kind"] for entry in json.loads((state / "link-events.json").read_text())]
    assert kinds == ["udp_fallback", "udp_restored"]
    saved = json.loads((state / "udp-monitor.json").read_text())
    assert saved["mode"] == "auto" and saved["paths"]["link_a"]["selected"] == "hysteria2"


def test_manual_udp_mode_wins_and_is_silent(udp_node):
    node, state, selected = udp_node
    result = node.set_udp_mode("local", {"mode": "vless"})
    assert result == {"mode": "vless", "paths": {"link_a": "vless", "link_b": "vless"}}
    for now in (0, 60, 120, 180):
        assert node.monitor_udp(now, {"link_a": False, "link_b": True}) == []
    assert selected == {"link_a": "vless", "link_b": "vless"}
    node.set_udp_mode("local", {"mode": "hysteria2"})
    assert selected == {"link_a": "hysteria2", "link_b": "hysteria2"}
    node.set_udp_mode("local", {"mode": "auto"})
    # Checks went on in manual mode: only link_b's Hysteria2 has passed them.
    assert selected == {"link_a": "vless", "link_b": "hysteria2"}
    for payload in ({"mode": "fast"}, {"mode": "auto", "extra": 1}, {}):
        with pytest.raises(NodeError, match="invalid_udp_mode"):
            node.set_udp_mode("local", payload)
    with pytest.raises(NodeError, match="invalid_udp_mode"):
        node.set_udp_mode(str(uuid.uuid4()), {"mode": "auto"})


def test_links_without_hysteria2_are_left_alone(node, monkeypatch):
    node, state, applied = node
    monkeypatch.setattr(node, "_select_udp", lambda role, value: pytest.fail("no selector to switch"))
    assert node.monitor_udp(0, {"link_a": None, "link_b": None}) == []
    assert json.loads((state / "udp-monitor.json").read_text())["paths"]["link_a"]["selected"] is None


def test_udp_texts_and_status_line(tmp_path):
    from app import control_cli
    assert "внутри VLESS" in node_reports.link_event_text("udp_fallback", {"role": "link_a"})
    assert "LINK-B" in node_reports.link_event_text("udp_restored", {"role": "link_b"})
    path = tmp_path / "udp-monitor.json"
    path.write_text(json.dumps({"mode": "auto", "checked_at": 1, "paths": {
        "link_a": {"selected": "hysteria2"}, "link_b": {"selected": "vless"}}}))
    line = control_cli.udp_line(control_cli.udp_monitor(str(path)))
    assert line == "  UDP (авто): LINK-A — Hysteria2, LINK-B — внутри VLESS"
    assert control_cli.udp_monitor(str(tmp_path / "missing.json")) is None


LINKS = {"link_a": {"name": "ac-vless-a", "local": "10.253.240.1"}, "link_b": {"name": "ac-vless-b", "local": "10.253.240.5"}}


class RouteRunner:
    def __init__(self):
        self.calls, self.routes = [], []

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:3] == ["ip", "-j", "rule"]:
            return json.dumps([{"priority": 1050, "table": "44050", "fwmark": "0xac12"}])
        if argv[:4] == ["ip", "-j", "route", "show"]:
            return json.dumps(self.routes + [{"type": "unreachable", "dst": "default", "metric": 32760}])
        return "ok"


@pytest.fixture
def balanced(node, monkeypatch):
    node, state, applied = node
    runner = RouteRunner()
    node.runner = runner
    monkeypatch.setattr(node, "_egress_context", lambda node_id, payload, **kwargs: ("local", LINKS, "eth0"))
    del node.routing_intact  # the real check
    return node, state, runner


def test_balance_spreads_over_healthy_links_and_drops_a_down_one(balanced):
    node, state, runner = balanced
    policy = {"active": "link_a"}
    assert node._usable_links(policy, LINKS) == ["link_a"]  # off by default
    write_private(state / "link-balance.json", canonical({"enabled": True}))
    assert node._usable_links(policy, LINKS) == ["link_a", "link_b"]
    runner.routes = [{"dst": "default", "metric": 10, "dev": "ac-vless-a"}]
    assert node.routing_intact() is False  # a single path while balancing needs repair
    runner.routes = [{"dst": "default", "metric": 10, "nexthops": [{"dev": "ac-vless-a"}, {"dev": "ac-vless-b"}]}]
    assert node.routing_intact() is True
    write_private(state / "link-monitor.json", canonical({"down": {"link_a": False, "link_b": True}}))
    assert node._usable_links(policy, LINKS) == ["link_a"]
    assert node.routing_intact() is False  # the down link leaves the route on the next pass
    assert node._usable_links(policy, {"link_a": LINKS["link_a"]}) == ["link_a"]


def test_balanced_route_is_one_multipath_entry(balanced, monkeypatch):
    node, state, runner = balanced
    write_private(state / "link-balance.json", canonical({"enabled": True}))
    monkeypatch.setattr(node, "_egress_baseline", lambda mode: None)
    node._apply_egress("local", {"active": "link_b", "exit": "203.0.113.1"}, activate=True)
    assert ["sysctl", "-w", "net.ipv4.fib_multipath_hash_policy=1"] in runner.calls
    assert ["ip", "route", "replace", "default", "metric", "10", "table", "44050",
            "nexthop", "dev", "ac-vless-a", "weight", "1", "nexthop", "dev", "ac-vless-b", "weight", "1"] in runner.calls


def test_balance_switch_is_validated_and_rolled_back(balanced, monkeypatch):
    node, state, runner = balanced
    for payload in ({}, {"enabled": "yes"}, {"enabled": True, "extra": 1}):
        with pytest.raises(NodeError, match="invalid_link_balance"):
            node.set_link_balance("local", payload)
    restored = []
    monkeypatch.setattr(node, "restore_egress", lambda mode, activate: restored.append(node._balance_enabled()))
    monkeypatch.setattr(node, "routing_intact", lambda: False)
    with pytest.raises(NodeError, match="routing_repair_incomplete"):
        node.set_link_balance("local", {"enabled": True})
    assert restored == [True, False] and not (state / "link-balance.json").exists()
    monkeypatch.setattr(node, "routing_intact", lambda: True)
    assert node.set_link_balance("local", {"enabled": True}) == {"enabled": True, "paths": ["link_a", "link_b"]}

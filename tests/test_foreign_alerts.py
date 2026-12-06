import io
import json
import threading
import uuid

import pytest

from app import remote_node
from app.remote_node import (ALERT_CONFIG, STATE, LinkSilenceAlert, NodeError, alert_loop, alert_text,
                             canonical, send_alert, write_private)
from tests.test_server_purge import bootstrap, host, request  # noqa: F401

TOKEN = "123456789:" + "A" * 35


def test_alert_after_silence_once_and_recovery():
    state = LinkSilenceAlert(0, silence=60, grace=120)
    assert state.due(100) is None            # startup grace
    state.probe(110)
    assert state.due(150) is None
    assert state.due(170) == "down"
    state.alerted = True
    assert state.due(500) is None            # no repeats while still down
    state.probe(510)
    assert state.due(511) == "up"


def test_no_alert_while_probes_arrive():
    state = LinkSilenceAlert(0)
    for now in range(0, 1000, 10):
        state.probe(now)
        assert state.due(now + 5) is None


def test_stray_packets_through_a_failing_link_do_not_hide_the_outage():
    state = LinkSilenceAlert(0, silence=240, grace=360)
    state.tcp(400)
    state.udp(400 + remote_node.ALERT_PAIR_WINDOW + 1)   # the UDP half of that check was lost
    for now in range(420, 700, 30):
        state.tcp(now)                                   # TCP alone gets through now and then
    state.udp(650 - 30)                                  # UDP from an earlier, unrelated moment
    assert state.due(700) == "down"


def test_check_with_both_halves_counts_as_working():
    state = LinkSilenceAlert(0, silence=240, grace=360)
    state.tcp(400)
    state.udp(403)
    assert state.last_probe == 403
    assert state.due(600) is None
    state.udp(700)                                       # UDP without a fresh TCP request
    assert state.last_probe == 403


def test_loop_sends_once_and_retries_failed_delivery(tmp_path):
    config = tmp_path / "alerts.json"
    config.write_text(json.dumps({"token": TOKEN, "chat_ids": [1], "name": "Германия"}))
    state, lock = LinkSilenceAlert(0), threading.Lock()
    sent, results = [], iter([False, True, True])

    def sender(cfg, text):
        sent.append(text)
        return next(results)
    run = lambda now: alert_loop(state, lock, config_path=str(config), clock=lambda: now, sender=sender, once=True)
    assert run(500) == "down" and not state.alerted     # Telegram unreachable: try again
    assert run(510) == "down" and state.alerted
    assert run(520) is None and len(sent) == 2
    assert "Германия" in sent[0] and "ни по одному каналу" in sent[0]
    state.probe(600)
    assert run(601) == "up" and not state.alerted
    assert "снова приходят" in sent[-1] and len(sent) == 3


def test_loop_is_idle_without_configuration(tmp_path):
    state = LinkSilenceAlert(0)
    assert alert_loop(state, threading.Lock(), config_path=str(tmp_path / "none.json"), clock=lambda: 999,
                      sender=lambda *a: pytest.fail("sent"), once=True) is None


def test_send_alert_posts_to_every_admin_without_polling():
    calls = []

    def opener(request, timeout):
        calls.append((request.full_url, request.data))
        return io.BytesIO(b'{"ok": true}')
    assert send_alert({"token": TOKEN, "chat_ids": [5, 7]}, "текст", opener=opener)
    assert [url.rsplit("/", 1)[1] for url, _ in calls] == ["sendMessage", "sendMessage"]
    assert all("getUpdates" not in url for url, _ in calls)
    assert b"chat_id=5" in calls[0][1] and b"chat_id=7" in calls[1][1]

    def failing(request, timeout):
        raise OSError("blocked")
    assert send_alert({"token": TOKEN, "chat_ids": [5]}, "x", opener=failing) is False


def test_alert_text_mentions_time_and_source():
    text = alert_text("down", "Германия", 75, 0)
    assert "75 с" in text and "01.01 00:00:00 UTC" in text and "напрямую с зарубежного" in text


def test_configure_alerts_validates_and_stores_restricted(host, monkeypatch):
    node, runner, prefix = host
    node_id = str(uuid.uuid4())
    bootstrap(node, node_id)
    refreshed = []
    monkeypatch.setattr(node, "_vless_health_service", lambda nid: refreshed.append(nid))
    monkeypatch.setattr(remote_node.os, "chown", lambda *args: None)
    monkeypatch.setattr(remote_node.pwd, "getpwnam", lambda name: type("P", (), {"pw_gid": 999})())
    payload = {"token": TOKEN, "chat_ids": [2, 1, 2], "name": "Германия"}
    with pytest.raises(NodeError, match="link_health_missing"):
        node.execute(request(node_id, "configure_alerts", payload, 2))
    write_private(prefix / STATE.lstrip("/") / "vless-health.json", canonical({"node_id": node_id}))
    fence = 3
    for bad in (dict(payload, token="nope"), dict(payload, chat_ids=[]), dict(payload, chat_ids=["1"]),
                dict(payload, name=""), dict(payload, extra=1)):
        with pytest.raises(NodeError, match="invalid_alerts"):
            node.execute(request(node_id, "configure_alerts", bad, fence))
        fence += 1
    result = node.execute(request(node_id, "configure_alerts", payload, fence))
    assert result["chat_ids"] == 2 and refreshed == [node_id]
    stored = prefix / ALERT_CONFIG.lstrip("/")
    assert json.loads(stored.read_text()) == {"token": TOKEN, "chat_ids": [1, 2], "name": "Германия"}
    assert stored.stat().st_mode & 0o777 == 0o640
    assert ["systemctl", "restart", "amnezia-control-link-health.service"] in runner.calls
    assert node.configure_alerts.__func__  # local controller host is refused below
    with pytest.raises(NodeError, match="invalid_alerts"):
        node.configure_alerts("local", payload)


def test_controller_sends_bot_token_admins_and_node_name(monkeypatch):
    import sqlite3
    from types import SimpleNamespace
    from app import server_purge
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE nodes (id TEXT, name TEXT)")
    conn.execute("INSERT INTO nodes VALUES ('n1', 'Германия')")
    seen = []
    monkeypatch.setattr(server_purge, "_run", lambda store, vault, logical, op, payload, **kw: seen.append((logical, op, payload, kw)) or {})
    server_purge.configure_alerts(SimpleNamespace(conn=conn), None, "n1", TOKEN, {7, 3})
    assert seen == [("n1", "configure_alerts", {"token": TOKEN, "chat_ids": [3, 7], "name": "Германия"},
                     {"capability": remote_node.ALERT_CAPABILITY})]
    assert "configure_alerts" in server_purge.FENCED

import json
import sqlite3
import uuid

import pytest

from test_server_purge import FakeHost, FakeVault, MUTATING, bootstrap, controller_db, no_connection, request, unrelated
from app import cascade_wizard as wizard, foreign_replacement as replacement, server_purge
from app.inventory import Inventory
from app.remote_node import (BOT_MARK, IMAGE, STATE, UNBIND_CAPABILITY, UNBIND_MARKER, VLESS_IMAGE, Node, NodeError,
                             canonical, write_private)

_real_rebind = wizard._rebind_local
OLD = {"exit": "45.12.0.10", "link_a": "45.12.0.11", "link_b": "45.12.0.12"}
NEW = {"exit": "8.8.8.8", "link_a": "8.8.4.4", "link_b": "1.1.1.1"}


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr("app.remote_node.shutil.which", lambda command: "/usr/bin/" + command)
    runner = FakeHost()
    node = Node(prefix=tmp_path, runner=runner, source=b"")
    node.probe = lambda: {"machine": "machine", "architecture": "x86_64", "os": {"ID": "debian", "VERSION_ID": "12"},
                          "free_bytes": 2 * 1024 ** 3}
    return node, runner, tmp_path


def controller_host(runner, prefix):
    """A working controller host bound to the OLD foreign node."""
    state = prefix / STATE.lstrip("/")
    for name, role in (("ac-vless-a", "link_a"), ("ac-vless-b", "link_b")):
        runner.containers[name] = {"Config": {"Image": VLESS_IMAGE, "Labels": {
            "amnezia-control.node": "local", "amnezia-control.role": role, "amnezia-control.transport": "vless"}}}
        write_private(state / "vless" / (role + ".json"), canonical({"node_id": "local", "role": role, "endpoints": OLD}))
        write_private(state / "vless" / role / "config.json", b"{}")
    runner.containers["vpnbot-xray"] = {"Config": {"Image": "xray", "Labels": {"vpnbot.proto": "xray"}}}
    runner.containers["amnezia-awg2"] = {"Config": {"Image": "amnezia-awg2", "Labels": {}}}
    runner.images |= {VLESS_IMAGE, IMAGE}
    write_private(state / "vless-gateway.json", canonical({"enabled": True}))
    write_private(state / "bot-egress.json", canonical({"version": 1, "node_id": "local", "policy": dict(OLD, active="link_b")}))
    write_private(state / "user-policy.json", b'{"policy": {}, "digest": "x"}')
    runner.chains[("filter", "AC_BOT_GUARD")] = ["-A AC_BOT_GUARD -o ac-vless-a -j RETURN -m comment --comment amnezia-control-egress"]
    runner.jumps.add(("filter", "OUTPUT", ("-m", "mark", "--mark", str(BOT_MARK), "-j", "AC_BOT_GUARD")))
    runner.rules.append({"priority": 1050, "fwmark": "0xac12", "table": "44050"})
    runner.routes["44050"] = [{"dst": "default", "dev": "ac-vless-a"}]
    return state


def test_unbind_preview_lists_only_local_link_binding_and_changes_nothing(host):
    node, runner, prefix = host
    bootstrap(node, "local")
    controller_host(runner, prefix)
    unrelated(runner, prefix)
    runner.calls.clear()
    plan = node.execute(request("local", "unbind_preview", {"endpoints": NEW}, 1))
    assert not any(part in MUTATING for call in runner.calls for part in call)
    assert [(item["kind"], item["name"]) for item in plan["items"]] == [
        ("container", "ac-vless-a"), ("file", STATE + "/vless/link_a.json"), ("file", STATE + "/vless/link_a"),
        ("container", "ac-vless-b"), ("file", STATE + "/vless/link_b.json"), ("file", STATE + "/vless/link_b"),
        ("file", STATE + "/vless-gateway.json"), ("egress_binding", OLD["exit"] + " -> " + NEW["exit"])]
    assert plan["previous"] == OLD and plan["skipped"] == []
    listed = json.dumps(plan)
    for kept in ("vpnbot", "amnezia-awg2", "gosha", "AC_BOT_GUARD", "user-policy", "44050"):
        assert kept not in listed
    assert plan["token"] == node.unbind_plan("local", NEW)["token"]
    # Only the controller host has this operation; a foreign node refuses it.
    with pytest.raises(NodeError, match="invalid_unbind"):
        node.unbind_plan(str(uuid.uuid4()), NEW)
    for bad in ({"exit": NEW["exit"]}, dict(NEW, link_b=NEW["exit"]), dict(NEW, exit="10.0.0.1"), dict(NEW, exit="8.8.8.08")):
        with pytest.raises(NodeError, match="invalid_unbind"):
            node.execute(request("local", "unbind_preview", {"endpoints": bad}, 1))


def test_unbind_removes_old_links_moves_protected_exit_and_keeps_everything_else(host):
    node, runner, prefix = host
    bootstrap(node, "local")
    state = controller_host(runner, prefix)
    unrelated(runner, prefix)
    chains, jumps, rules, routes = dict(runner.chains), set(runner.jumps), list(runner.rules), dict(runner.routes)
    token = node.execute(request("local", "unbind_preview", {"endpoints": NEW}, 1))["token"]
    result = node.execute(request("local", "unbind_foreign", {"token": token, "endpoints": NEW}, 2))
    assert result["complete"] is True
    assert set(runner.containers) == {"vpnbot-xray", "amnezia-awg2", "gosha-db-1"}
    assert runner.images == {VLESS_IMAGE, IMAGE, "postgres:16"}
    # Guards, policy routing and user lists stay: marked bot traffic is dropped, never leaked.
    assert runner.chains == chains and runner.jumps == jumps and runner.rules == rules and runner.routes == routes
    assert not (state / "vless").exists() or not any((state / "vless").iterdir())
    assert not (state / "vless-gateway.json").exists() and (state / "user-policy.json").exists()
    egress = json.loads((state / "bot-egress.json").read_text())
    assert egress == {"version": 1, "node_id": "local", "policy": dict(NEW, active="link_b")}
    assert json.loads((state / UNBIND_MARKER).read_text()) == {"endpoints": NEW}
    assert (prefix / "etc/systemd/system/gosha-web.service").exists()
    # Repeating it finds nothing left and changes nothing.
    again = node.unbind_plan("local", NEW)
    assert again["items"] == [] and again["previous"] == NEW
    assert "unbind-v1" in UNBIND_CAPABILITY
    status = node.execute(request("local", "status", {}, 1))
    assert UNBIND_CAPABILITY in status["capabilities"]


def test_unbind_requires_current_token_fresh_fence_and_owned_link_names(host):
    node, runner, prefix = host
    bootstrap(node, "local")
    state = controller_host(runner, prefix)
    token = node.execute(request("local", "unbind_preview", {"endpoints": NEW}, 1))["token"]
    other = {"exit": "9.9.9.9", "link_a": "8.8.4.4", "link_b": "1.1.1.1"}
    with pytest.raises(NodeError, match="unbind_preview_changed"):
        node.execute(request("local", "unbind_foreign", {"token": token, "endpoints": other}, 2))
    with pytest.raises(NodeError, match="invalid_unbind"):
        node.execute(request("local", "unbind_foreign", {"token": token, "endpoints": NEW, "extra": 1}, 3))
    with pytest.raises(NodeError, match="stale_operation"):
        node.execute(request("local", "unbind_foreign", {"token": token, "endpoints": NEW}, 1))
    # Same fixed name, but not created by this executor: reported, never removed.
    runner.containers["ac-vless-b"]["Config"]["Labels"]["amnezia-control.node"] = "someone-else"
    plan = node.unbind_plan("local", NEW)
    assert {"kind": "container", "name": "ac-vless-b"} in plan["skipped"]
    with pytest.raises(NodeError, match="foreign_vless_container"):
        node.execute(request("local", "unbind_foreign", {"token": plan["token"], "endpoints": NEW}, 4))
    assert set(runner.containers) >= {"ac-vless-a", "ac-vless-b"}
    assert json.loads((state / "bot-egress.json").read_text())["policy"]["exit"] == OLD["exit"]
    assert not (state / UNBIND_MARKER).exists()


def test_failed_removal_keeps_the_protected_exit_for_a_retry(host):
    node, runner, prefix = host
    bootstrap(node, "local")
    state = controller_host(runner, prefix)
    runner.fail.add(("docker", "rm", "-f", "ac-vless-b"))
    result = node.unbind_foreign("local", {"token": node.unbind_plan("local", NEW)["token"], "endpoints": NEW})
    assert result["complete"] is False
    assert json.loads((state / "bot-egress.json").read_text())["policy"]["exit"] == OLD["exit"]
    runner.fail.clear()
    retry = node.unbind_foreign("local", {"token": node.unbind_plan("local", NEW)["token"], "endpoints": NEW})
    assert retry["complete"] is True
    assert json.loads((state / "bot-egress.json").read_text())["policy"]["exit"] == NEW["exit"]


def test_rebound_host_accepts_new_identity_and_activation_clears_marker(host, monkeypatch):
    node, runner, prefix = host
    bootstrap(node, "local")
    state = controller_host(runner, prefix)
    node.unbind_foreign("local", {"token": node.unbind_plan("local", NEW)["token"], "endpoints": NEW})
    # The configuration step that used to refuse another EXIT now finds no conflict.
    egress = json.loads((state / "bot-egress.json").read_text())
    assert egress["policy"]["exit"] == NEW["exit"] and not (state / "vless/link_a.json").exists()
    monkeypatch.setattr(node, "probe_vless_link", lambda role: {"healthy": True})
    monkeypatch.setattr(node, "configure_bot_egress", lambda node_id, policy: {"state": "configured_unverified"})
    monkeypatch.setattr(node, "restore_user_policy", lambda: None)
    for role in ("link_a", "link_b"):
        write_private(state / "vless" / (role + ".json"), canonical({"endpoints": NEW}))
    with pytest.raises(NodeError, match="protected_exit_conflict"):
        node.activate_vless_links("local", {"enabled": True, "active": "link_a", "expected_exit": OLD["exit"]})
    node.activate_vless_links("local", {"enabled": True, "active": "link_a", "expected_exit": NEW["exit"]})
    assert not (state / UNBIND_MARKER).exists()


# --------------------------------------------------------------- controller DB

def replaced_db(tmp_path):
    """Controller DB with the working OLD node and a prepared NEW node."""
    store, old, job = controller_db(tmp_path)
    conn = store.conn
    replacement.migrate(conn)
    inventory = Inventory(conn)
    for role, address in OLD.items():
        inventory.assign_endpoint(old, role, address, reason="test")
    new = inventory.add_foreign_node("Германия")
    for role, address in NEW.items():
        inventory.assign_endpoint(new, role, address, reason="test")
    conn.execute("INSERT INTO ssh_hosts VALUES (?, '192.0.2.9', 22, 'root', 1, 'ssh-ed25519 AAAA', NULL, NULL)", (new,))
    conn.execute("INSERT INTO node_services VALUES (?, ?, 'ready', 'hash', 0)", (new, str(uuid.uuid4())))
    conn.commit()
    return store, old, new, job


def test_switch_retires_old_node_for_every_reader_and_keeps_its_history(tmp_path, monkeypatch):
    from app import control_cli
    from app.handlers.servers_admin import _current_foreign
    from app.link_setup import _desired
    store, old, new, job = replaced_db(tmp_path)
    conn = store.conn
    assert replacement.current_foreign(conn) == old
    row = replacement.start(store, old)
    with pytest.raises(replacement.ReplacementError):
        replacement.start(store, old)
    with pytest.raises(replacement.ReplacementError, match="текущий"):
        replacement.set_new_node(store, row["id"], old)
    replacement.set_new_node(store, row["id"], new)
    with pytest.raises(replacement.ReplacementError, match="после перепривязки"):
        replacement.switch(store, row["id"])
    # Before the switch the old cascade stays the current one.
    with pytest.raises(server_purge.PurgeError, match="ambiguous"):
        server_purge.foreign_node(conn)
    store.conn.execute("UPDATE foreign_replacements SET state='unbinding'")
    store.conn.commit()
    replacement.switch(store, row["id"])
    replacement.switch(store, row["id"])  # Idempotent on a re-run.
    assert tuple(conn.execute("SELECT reason, replaced_by FROM retired_nodes WHERE node_id=?", (old,)).fetchone()) == ("replaced", new)
    assert conn.execute("SELECT state FROM vless_gateways WHERE node_id=?", (old,)).fetchone()[0] == "rolled_back"
    assert conn.execute("SELECT state FROM gateway_links WHERE node_id=?", (old,)).fetchone()[0] == "pending"
    assert conn.execute("SELECT state FROM node_certificates WHERE node_id=?", (old,)).fetchone()[0] == "revoked"
    assert conn.execute("SELECT verified_at FROM node_agent_deployments WHERE node_id=?", (old,)).fetchone()[0] is None
    assert store.get(job)["state"] == "cancelled"
    # Service access stays only for an explicit purge of the old node.
    assert conn.execute("SELECT state FROM node_services WHERE node_id=?", (old,)).fetchone()[0] == "ready"
    assert server_purge.foreign_node(conn) == new
    assert server_purge.foreign_node(conn, old) == old
    assert not _current_foreign(store, old) and _current_foreign(store, new)
    with pytest.raises(ValueError, match="not replaced"):
        _desired(conn, old, {})
    assert _desired(conn, new, {})["node_id"] == new
    rows = conn.execute("SELECT node_id FROM node_services WHERE state='ready' AND "
                        + replacement.not_retired(conn, "node_id")).fetchall()
    assert {row[0] for row in rows} == {"local", new}
    # Inventory and the protected EXIT of the old node are history, not deleted.
    assert dict(conn.execute("SELECT role,address FROM node_endpoints WHERE node_id=?", (old,))) == OLD
    with pytest.raises(sqlite3.IntegrityError, match="EXIT address is protected"):
        conn.execute("DELETE FROM node_endpoints WHERE node_id=? AND role='exit'", (old,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM nodes WHERE id=?", (old,))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "bot.db"))
    monkeypatch.setattr("app.controller_migration.standby", lambda *a: False)
    text = "\n".join(control_cli.status())
    assert NEW["exit"] in text and OLD["exit"] not in text
    replacement.complete(store, row["id"])
    assert replacement.summary(conn)["old_node"] == old and replacement.open_replacement(conn) is None
    store.close()


def test_cancel_before_rebinding_hides_new_node_and_allows_reuse(tmp_path):
    store, old, new, _ = replaced_db(tmp_path)
    row = replacement.start(store, old)
    replacement.set_new_node(store, row["id"], new)
    replacement.cancel(store, row["id"])
    assert server_purge.foreign_node(store.conn) == old
    again = replacement.start(store, old)
    replacement.set_new_node(store, again["id"], new)
    assert not store.conn.execute("SELECT 1 FROM retired_nodes WHERE node_id=?", (new,)).fetchone()
    store.conn.execute("UPDATE foreign_replacements SET state='unbinding' WHERE id=?", (again["id"],))
    store.conn.commit()
    with pytest.raises(replacement.ReplacementError, match="до перепривязки"):
        replacement.cancel(store, again["id"])
    store.close()


def test_stage_jobs_are_reused_and_bound_to_the_new_node(tmp_path):
    store, old, new, _ = replaced_db(tmp_path)
    row = replacement.start(store, old)
    replacement.set_new_node(store, row["id"], new)
    produced = []
    def producer(node, operation="inventory"):
        def make():
            produced.append(node)
            return store.enqueue(node, operation, request_id=str(uuid.uuid4()))
        return make
    with pytest.raises(replacement.ReplacementError, match="не относится"):
        replacement.enqueue_stage(store, row["id"], "inventory", producer(old))
    first = replacement.enqueue_stage(store, row["id"], "inventory", producer(new))
    assert replacement.enqueue_stage(store, row["id"], "inventory", producer(new)) == first
    store.conn.execute("UPDATE server_jobs SET state='failed' WHERE id=?", (first,))
    store.conn.commit()
    second = replacement.enqueue_stage(store, row["id"], "inventory", producer(new))
    assert second != first and produced == [old, new, new]
    store.close()


def test_local_rebinding_goes_over_service_channel_with_fence_and_capability(host, tmp_path):
    node, runner, prefix = host
    bootstrap(node, "local")
    controller_host(runner, prefix)
    store, old, new, _ = replaced_db(tmp_path / "controller")
    row = replacement.start(store, old)
    replacement.set_new_node(store, row["id"], new)
    seen = []

    async def rpc(connection, request, **kwargs):
        seen.append(request)
        return node.execute(request)

    kwargs = {"rpc": rpc, "connector": no_connection}
    assert replacement.local_ready(store, FakeVault(), **kwargs)
    plan = replacement.unbind_preview(store, FakeVault(), replacement.endpoints(store.conn, new), **kwargs)
    with pytest.raises(replacement.ReplacementError, match="токен"):
        replacement.unbind(store, FakeVault(), row["id"], "bad", NEW, **kwargs)
    assert replacement.open_replacement(store.conn)["state"] == "preparing"
    result = replacement.unbind(store, FakeVault(), row["id"], plan["token"], NEW, **kwargs)
    assert result["complete"] and seen[-1]["operation"] == "unbind_foreign" and seen[-1]["fence"] > 1
    assert replacement.open_replacement(store.conn)["state"] == "unbinding"

    async def old_helper(connection, request, **kwargs):
        return {"node_id": "local", "version": 1, "fence": 1, "capabilities": ["purge-v1"]}
    assert replacement.local_ready(store, FakeVault(), rpc=old_helper, connector=no_connection) is False
    store.close()


# ------------------------------------------------------------------ wizard

@pytest.fixture
def staged(tmp_path, monkeypatch):
    store, old, new, _ = replaced_db(tmp_path)
    calls = []
    monkeypatch.setattr(replacement, "local_ready", lambda *a, **k: calls.append("local_ready") or True)
    monkeypatch.setattr("app.server_inventory.configured_vault", lambda: FakeVault())
    monkeypatch.setattr(wizard, "_new_foreign", lambda store, row: row["new_node"] or calls.append("target") or (
        replacement.set_new_node(store, row["id"], new) or new))
    monkeypatch.setattr(wizard, "_ssh_stage", lambda store, stage, *a, **k: calls.append(stage) or stage + "-job")
    monkeypatch.setattr(wizard, "_take_over", lambda *a: calls.append("take_over") or False)
    monkeypatch.setattr(wizard, "_roles", lambda *a, **k: calls.append("roles"))

    def rebind(store, row, node):
        calls.append("rebind")
        store.conn.execute("UPDATE foreign_replacements SET state='unbinding' WHERE id=?", (row["id"],))
        store.conn.commit()
        replacement.switch(store, row["id"])
    monkeypatch.setattr(wizard, "_rebind_local", rebind)
    monkeypatch.setattr(wizard, "_finish_replacement", lambda store, row, node: calls.append("finish"))
    yield store, old, new, calls
    store.close()


def test_replace_sequences_stages_and_switches_only_after_preparation(staged, monkeypatch, capsys):
    store, old, new, calls = staged
    monkeypatch.setattr("builtins.input", lambda prompt: "да")
    wizard.replace_foreign(store)
    assert calls == ["local_ready", "target", "inventory", "take_over", "roles", "setup", "rebind", "finish"]
    assert replacement.summary(store.conn) | {"age_seconds": 0} == {
        "state": "completed", "old_node": old, "new_node": new, "age_seconds": 0}
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1]) == {"replaced": True, "old_node": old, "new_node": new}


def test_failure_before_rebinding_keeps_old_cascade_and_resumes(staged, monkeypatch):
    store, old, new, calls = staged
    monkeypatch.setattr("builtins.input", lambda prompt: "да")
    monkeypatch.setattr(wizard, "_roles", lambda *a, **k: (_ for _ in ()).throw(wizard.WizardError("Назначение ролей отменено")))
    with pytest.raises(wizard.WizardError):
        wizard.replace_foreign(store)
    assert "rebind" not in calls and replacement.current_foreign(store.conn) == old
    assert replacement.open_replacement(store.conn)["state"] == "preparing"
    calls.clear()
    monkeypatch.setattr(wizard, "_roles", lambda *a, **k: calls.append("roles"))
    wizard.replace_foreign(store)
    # The chosen server is kept; no new target is asked for.
    assert calls == ["inventory", "take_over", "roles", "setup", "rebind", "finish"]


def test_failure_after_switch_tells_how_to_retry_and_resumes_forward(staged, monkeypatch):
    store, old, new, calls = staged
    monkeypatch.setattr("builtins.input", lambda prompt: "да")
    def broken(*args):
        raise ValueError("Канал не прошёл проверку")
    monkeypatch.setattr(wizard, "_finish_replacement", broken)
    with pytest.raises(wizard.WizardError) as error:
        wizard.replace_foreign(store)
    assert "Telegram" in str(error.value) and "Заменить зарубежный сервер" in str(error.value)
    assert replacement.open_replacement(store.conn)["state"] == "switched"
    calls.clear()
    monkeypatch.setattr(wizard, "_finish_replacement", lambda *a: calls.append("finish"))
    wizard.replace_foreign(store)
    assert calls == ["finish"]
    assert replacement.summary(store.conn)["state"] == "completed"


def test_rebind_needs_typed_word_and_shows_only_listed_changes(staged, monkeypatch, capsys):
    store, old, new, _ = staged
    row = replacement.start(store, old)
    replacement.set_new_node(store, row["id"], new)
    row = replacement.open_replacement(store.conn)
    plan = {"node_id": "local", "token": "0" * 16, "skipped": [],
            "items": [{"kind": "container", "name": "ac-vless-a"}, {"kind": "egress_binding", "name": "a -> b"}]}
    done = []
    monkeypatch.setattr(replacement, "unbind_preview", lambda *a, **k: plan)
    monkeypatch.setattr(replacement, "unbind", lambda *a, **k: done.append(a[3]) or {"complete": True, "node_id": "local"})
    monkeypatch.setattr(replacement, "switch", lambda store, identifier: done.append("switch"))
    monkeypatch.setattr("builtins.input", lambda prompt: "да")
    with pytest.raises(wizard.WizardError, match="отменена"):
        _real_rebind(store, row, new)
    assert done == []
    monkeypatch.setattr("builtins.input", lambda prompt: "ЗАМЕНИТЬ")
    _real_rebind(store, row, new)
    assert done == ["0" * 16, "switch"]
    out = capsys.readouterr().out
    assert "контейнер канала: ac-vless-a" in out and "защищённый EXIT бота: a -> b" in out


def test_new_server_must_differ_from_the_cascade_hosts(staged, monkeypatch):
    from app.ssh import Target
    store, old, new, _ = staged
    row = replacement.start(store, old)
    monkeypatch.setattr(wizard, "_target", lambda title: Target("192.0.2.1", 2222, "root"))
    with pytest.raises(wizard.WizardError, match="другой VPS"):
        _real_new_foreign(store, row)
    monkeypatch.setattr(wizard, "_target", lambda title: Target("9.9.9.9", 22, "root"))
    node = _real_new_foreign(store, row)
    assert replacement.open_replacement(store.conn)["new_node"] == node and node not in (old, new)


def test_cli_status_and_cancel(staged, monkeypatch, capsys, tmp_path):
    store, old, new, _ = staged
    monkeypatch.setenv("DB_PATH", str(tmp_path / "bot.db"))
    monkeypatch.setattr("sys.argv", ["wizard", "replace-foreign", "--status"])
    wizard.main()
    assert json.loads(capsys.readouterr().out) == {"state": None}
    row = replacement.start(store, old)
    replacement.set_new_node(store, row["id"], new)
    monkeypatch.setattr("sys.argv", ["wizard", "replace-foreign", "--cancel"])
    wizard.main()
    assert "отменена" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        wizard.main()
    assert "Незавершённой замены нет" in capsys.readouterr().err


_real_new_foreign = wizard._new_foreign


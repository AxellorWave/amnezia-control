import base64
import json
import os
from pathlib import Path
import sqlite3
import uuid
import fcntl
import multiprocessing
import signal
import sys
import time

import pytest

from app.remote_node import Node, NodeError, canonical, digest, validate_config, validate_user_policy, write_private, STATE, IMAGE, start_command
from app.tunnels import create_pair


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.existing = None
        self.public = base64.b64encode(os.urandom(32)).decode()

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        if argv[:2] == ["docker", "exec"] and kwargs.get("data") is not None:
            assert "-i" in argv[2:], "docker exec must forward key input to the container"
        if argv[:3] == ["getent", "passwd", "amnezia-control"]:
            return None
        if argv[:3] == ["docker", "inspect", "--type"]:
            return json.dumps([self.existing]) if self.existing else None
        if argv[:3] == ["ip", "link", "show"]:
            return None
        if argv[0] == "ss":
            return ""
        if argv[:2] == ["docker", "exec"]:
            return self.public + "\n"
        return "ok"


@pytest.fixture
def node(tmp_path, monkeypatch):
    runner = FakeRunner()
    node = Node(prefix=tmp_path, runner=runner, source=b"trusted-source")
    node.probe = lambda: {"machine": "machine", "architecture": "x86_64", "os": {"ID": "debian", "VERSION_ID": "13"},
                         "free_bytes": 2 * 1024 ** 3}
    monkeypatch.setattr("app.remote_node.shutil.which", lambda command: "/usr/bin/" + command)
    return node, runner


def request(node_id, operation, payload, fence=1, operation_id=None):
    return {"version": 1, "node_id": node_id, "operation_id": operation_id or str(uuid.uuid4()),
            "fence": fence, "operation": operation, "payload": payload}


def bootstrap(node):
    node_id = str(uuid.uuid4())
    key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + os.urandom(32)).decode()
    req = request(node_id, "bootstrap", {"public_key": key, "machine": "machine", "install_packages": False})
    node.execute(req)
    return node_id, req


def test_local_executor_keeps_ingress_identity_and_ru_peer_configuration(node):
    executor, runner = node
    key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + os.urandom(32)).decode()
    executor.execute(request("local", "bootstrap", {"public_key": key, "machine": "machine", "install_packages": False}))
    pair = create_pair("8.8.8.8")
    result = executor.execute(request("local", "configure_awg", {"role": "link_a", "config": pair["ru"]}, fence=2))
    assert result["state"] == "configured_unverified"
    assert (executor.state / "links/ac-link-a.conf").read_text() == pair["ru"]
    assert executor.execute(request("local", "status", {}, fence=3))["node_id"] == "local"
    with pytest.raises(NodeError, match="node_identity_mismatch"):
        executor.execute(request(str(uuid.uuid4()), "status", {}, fence=4))


def test_read_only_routing_status_checks_policy_digest_and_owned_rules(node, monkeypatch):
    executor, runner = node
    key = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + os.urandom(32)).decode()
    executor.execute(request('local', 'bootstrap', {'public_key': key, 'machine': 'machine', 'install_packages': False}))
    policy = {'foreign': [], 'direct': [], 'mode': 'selected_foreign', 'ipv6': 'blocked'}
    expected = digest(canonical(policy))
    write_private(executor.path(STATE + '/user-policy.json'), canonical({'policy': policy, 'digest': expected}))
    monkeypatch.setattr(executor, 'routing_intact', lambda: True)
    assert executor.execute(request('local', 'routing_status', {})) == {'intact': True, 'digest': expected, 'ipv6': 'blocked'}
    monkeypatch.setattr(executor, 'routing_intact', lambda: False)
    assert executor.execute(request('local', 'routing_status', {}))['intact'] is False
    write_private(executor.path(STATE + '/user-policy.json'), canonical({'policy': policy, 'digest': 'wrong'}))
    with pytest.raises(NodeError, match='invalid_policy_digest'):
        executor.execute(request('local', 'routing_status', {}))


def test_occupied_service_port_is_not_replaced(node):
    executor, runner = node
    node_id, _ = bootstrap(executor)
    original = runner.run
    def occupied(argv, **kwargs):
        return "0.0.0.0:51821" if argv[0] == "ss" else original(argv, **kwargs)
    runner.run = occupied
    with pytest.raises(NodeError, match="service_port_conflict"):
        executor.execute(request(node_id, "configure_awg", {"role": "link_a", "config": create_pair("8.8.8.8")["foreign"]}, fence=2))
    assert not any(call[:2] in (["docker", "pull"], ["docker", "run"], ["docker", "rm"]) for call in runner.calls)


def test_bootstrap_is_idempotent_and_forced_command_only(node):
    executor, runner = node
    node_id, req = bootstrap(executor)
    calls = len(runner.calls)
    assert executor.execute(req)["node_id"] == node_id
    assert len(runner.calls) == calls
    auth = executor.path("/var/lib/amnezia-control/service/.ssh/authorized_keys").read_text()
    assert auth.startswith('restrict,command="sudo -n /usr/bin/python3 ')
    assert "--stdio" in auth
    helper = executor.path("/opt/amnezia-control/node/helper.py")
    assert helper.read_bytes() == b"trusted-source"
    assert helper.stat().st_mode & 0o777 == 0o755
    journal = executor.state / "journal.db"
    assert journal.stat().st_mode & 0o777 == 0o600


def test_stale_fence_wrong_node_and_changed_operation_are_rejected(node):
    executor, _ = node
    node_id, req = bootstrap(executor)
    with pytest.raises(NodeError, match="identity_mismatch"):
        executor.execute(request(str(uuid.uuid4()), "status", {}, fence=2))
    with pytest.raises(NodeError, match="stale"):
        executor.execute(request(node_id, "configure_awg", {}, fence=1))
    changed = dict(req, payload=dict(req["payload"], machine="other"))
    with pytest.raises(NodeError, match="operation_identity"):
        executor.execute(changed)


def test_configs_forbid_hooks_paths_and_wireguard_substitution():
    pair = create_pair("8.8.8.8")
    assert validate_config(pair["foreign"], "foreign")["port"] == 51821
    for modified in (pair["foreign"].replace("Table = off", "Table = auto"),
                     pair["foreign"].replace("[Peer]", "PostUp = arbitrary shell\n[Peer]"),
                     pair["foreign"].replace("HeaderProtectionKey", "UnexpectedKey")):
        with pytest.raises(NodeError):
            validate_config(modified, "foreign")


def test_configure_and_adopt_preserve_keys_and_foreign_containers(node):
    executor, runner = node
    node_id, _ = bootstrap(executor)
    config = create_pair("8.8.8.8")["foreign"]
    result = executor.execute(request(node_id, "configure_awg", {"role": "link_a", "config": config}, fence=2))
    assert result["state"] == "configured_unverified"
    assert any(call[:2] == ["docker", "run"] for call in runner.calls)
    runner.existing = {"Config": {"Labels": {"amnezia-control.node": "someone-else"}}, "State": {"Running": True}}
    with pytest.raises(NodeError, match="foreign_container"):
        executor.execute(request(node_id, "adopt_awg", {"role": "link_a", "config": config}, fence=3))
    assert not any(call[:2] == ["docker", "rm"] for call in runner.calls)
    runner.existing["Config"]["Labels"] = {"amnezia-control.node": node_id, "amnezia-control.role": "link_a",
                                           "amnezia-control.config": digest(config.encode())}
    settings = validate_config(config, "foreign")
    runner.existing["Config"].update(Image=IMAGE, Entrypoint=["/bin/bash"], Cmd=["-ec", start_command("ac-link-a", settings["address"])])
    runner.existing["HostConfig"] = {"NetworkMode": "host"}
    runner.existing["Mounts"] = [{"Source": str(executor.state / "links/ac-link-a.conf"),
                                  "Destination": "/etc/awg/ac-link-a.conf", "RW": False}]
    previous_runs = sum(call[:2] == ["docker", "run"] for call in runner.calls)
    executor.execute(request(node_id, "adopt_awg", {"role": "link_a", "config": config}, fence=4))
    assert sum(call[:2] == ["docker", "run"] for call in runner.calls) == previous_runs
    assert (executor.state / "backups" / ("ac-link-a-" + digest(config.encode()) + ".conf")).read_text() == config
    assert "PrivateKey" not in " ".join(executor.runner.calls[-1])


def test_command_keeps_node_lock_when_executor_is_killed(tmp_path):
    marker = tmp_path / "child.pid"
    node_id = str(uuid.uuid4())
    command = "import os,time,pathlib;pathlib.Path(" + repr(str(marker)) + ").write_text(str(os.getpid()));time.sleep(2)"

    def run():
        class WaitingNode(Node):
            def bootstrap(self, node_id, payload):
                self.runner.run([sys.executable, "-c", command])
                return {}
        WaitingNode(prefix=tmp_path).execute(request(node_id, "bootstrap", {}))

    process = multiprocessing.get_context("fork").Process(target=run)
    process.start()
    try:
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists()
        os.kill(process.pid, signal.SIGKILL)
        process.join(timeout=2)
        fd = os.open(tmp_path / "var/lib/amnezia-control/node/operation.lock", os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    assert time.monotonic() < deadline
                    time.sleep(0.05)
        finally:
            os.close(fd)
    finally:
        if process.is_alive():
            process.kill()
        process.join(timeout=2)


def test_user_policy_rejects_nonpublic_ipv6_and_shell_text():
    base = {"foreign": ["8.8.8.8/32"], "direct": [], "mode": "selected_foreign", "ipv6": "blocked"}
    assert validate_user_policy(base) == base
    for value in ("::/0", "0.0.0.0/0", "10.0.0.0/8", "8.0.0.0/5", "8.8.8.8; arbitrary", 134744072):
        with pytest.raises(NodeError):
            validate_user_policy(dict(base, foreign=[value]))


def test_networkd_keeps_external_policy_without_overwriting_other_configuration(node):
    from app.remote_node import NETWORKD_ROUTING
    executor, runner = node
    assert executor._preserve_networkd_routing() is False
    unit = executor.prefix / 'usr/lib/systemd/system/systemd-networkd.service'
    unit.parent.mkdir(parents=True)
    unit.touch()
    assert executor._preserve_networkd_routing() is True
    dropin = executor.path('/etc/systemd/networkd.conf.d/70-amnezia-routing.conf')
    assert dropin.read_text() == NETWORKD_ROUTING
    stamp = dropin.stat().st_mtime_ns
    assert executor._preserve_networkd_routing() is False
    assert dropin.stat().st_mtime_ns == stamp
    dropin.write_text('[Network]\nManageForeignRoutes=yes\n')
    with pytest.raises(NodeError, match='foreign_networkd_configuration'):
        executor._preserve_networkd_routing()
    assert 'yes' in dropin.read_text()
    assert not runner.calls


def test_routing_watchdog_serializes_repairs_and_skips_healthy_state(node):
    executor, runner = node
    executor.state.mkdir(parents=True)
    repaired = []
    intact = [False, True]
    executor.routing_intact = lambda: intact.pop(0)
    executor.restore_egress = lambda mode, activate: repaired.append((mode, activate, runner.lock_fd is not None))
    assert executor.reconcile_routing() == 'repaired'
    assert repaired == [('local', True, True)]
    assert runner.lock_fd is None
    executor.routing_intact = lambda: True
    assert executor.reconcile_routing() == 'healthy'
    with (executor.state / 'operation.lock').open('rb') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert executor.reconcile_routing() == 'busy'
    assert len(repaired) == 1


def test_routing_watchdog_unit_is_owned_and_does_not_depend_on_bot(node):
    executor, runner = node
    executor._install_routing_watchdog()
    unit = executor.path('/etc/systemd/system/amnezia-control-routing-watchdog.service')
    body = unit.read_text()
    assert '--routing-watch' in body and 'User=root' in body
    assert 'Telegram' in body and 'amnezia-bot' not in body
    unit.write_text('a service owned by another administrator')
    with pytest.raises(NodeError, match='foreign_routing_watchdog'):
        executor._install_routing_watchdog()


def test_failed_user_policy_restores_previous_version(node):
    executor, runner = node
    old = {"foreign": ["8.8.8.8/32"], "direct": [], "mode": "selected_foreign", "ipv6": "blocked"}
    new = dict(old, foreign=["1.1.1.1/32"])
    saved = {"policy": old, "digest": digest(canonical(old))}
    write_private(executor.path(STATE + "/user-policy.json"), canonical(saved))
    write_private(executor.path(STATE + "/bot-egress.json"), canonical({"policy": {"exit": "8.8.4.4"}}))
    applied = []
    def install(policy):
        applied.append(policy)
        if policy == new:
            raise NodeError("simulated_apply_failure")
    executor._install_user_policy = install
    executor._user_emergency = lambda: None
    with pytest.raises(NodeError, match="simulated_apply_failure"):
        executor.apply_user_policy("local", {"policy": new, "digest": digest(canonical(new)), "expected_previous": saved["digest"], "expected_exit": "8.8.4.4"})
    assert applied == [new, old]
    assert json.loads(executor.path(STATE + "/user-policy.json").read_text()) == saved
    assert not executor.path(STATE + "/user-policy-pending.json").exists()


def test_local_bootstrap_restarts_existing_watchdog_on_new_code(node):
    executor, runner = node
    key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + os.urandom(32)).decode()
    payload = {"public_key": key, "machine": "machine", "install_packages": False}
    executor.source = b'"""Standalone managed-node executor v1'
    executor.execute(request("local", "bootstrap", payload))
    assert not any("amnezia-control-routing-watchdog.service" in call for call in runner.calls)
    unit = executor.path('/etc/systemd/system/amnezia-control-routing-watchdog.service')
    write_private(unit, b'# managed amnezia-control routing watchdog\n# source old\n', 0o644)
    runner.calls.clear()
    executor.source = b"\"\"\"Standalone managed-node executor v2"
    request_two = request("local", "bootstrap", payload)
    request_two["fence"] = 2
    executor.execute(request_two)
    assert ['systemctl', 'restart', 'amnezia-control-routing-watchdog.service'] in runner.calls
    assert digest(executor.source) in unit.read_text()


def _proc(executor, values):
    for key, value in values.items():
        target = executor.prefix / ("proc/sys/" + key.replace(".", "/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(value + "\n")


def test_host_tuning_raises_limits_and_never_lowers_them(node):
    from app.remote_node import TUNING_CAPABILITY, TUNING_DROPIN, TUNING_HEADER
    executor, runner = node
    _proc(executor, {"net.core.default_qdisc": "fq_codel", "net.ipv4.tcp_congestion_control": "cubic",
                     "net.ipv4.tcp_available_congestion_control": "reno cubic bbr",
                     "net.core.rmem_max": "33554432", "net.core.wmem_max": "212992",
                     "net.ipv4.tcp_rmem": "4096\t131072\t6291456", "net.ipv4.tcp_wmem": "4096 16384 4194304",
                     "net.ipv4.tcp_mtu_probing": "0", "net.ipv4.tcp_slow_start_after_idle": "1"})
    node_id, _ = bootstrap(executor)
    assert TUNING_CAPABILITY in executor.execute(request(node_id, "status", {}, fence=2))["capabilities"]
    runner.calls.clear()
    result = executor.execute(request(node_id, "tune_host", {}, fence=3))
    assert result["applied"] == {"net.core.default_qdisc": "fq", "net.ipv4.tcp_congestion_control": "bbr",
                                 "net.core.rmem_max": "33554432", "net.core.wmem_max": "16777216",
                                 "net.ipv4.tcp_rmem": "4096 131072 16777216", "net.ipv4.tcp_wmem": "4096 16384 16777216",
                                 "net.ipv4.tcp_mtu_probing": "1", "net.ipv4.tcp_slow_start_after_idle": "0"}
    assert result["skipped"] == []
    assert ["sysctl", "-q", "-w", "net.ipv4.tcp_congestion_control=bbr"] in runner.calls
    assert not any(call[-1].startswith("net.core.rmem_max") for call in runner.calls)  # already higher
    text = executor.path(TUNING_DROPIN).read_text()
    assert text.startswith(TUNING_HEADER) and "net.core.rmem_max = 33554432\n" in text
    with pytest.raises(NodeError, match="invalid_tuning"):
        executor.tune_host(node_id, {"extra": 1})


def test_host_tuning_skips_missing_bbr_and_keeps_foreign_sysctl_file(node):
    from app.remote_node import TUNING_DROPIN
    executor, runner = node
    _proc(executor, {"net.ipv4.tcp_congestion_control": "cubic",
                     "net.ipv4.tcp_available_congestion_control": "reno cubic"})
    result = executor.tune_host("local", {})
    assert "net.ipv4.tcp_congestion_control" in result["skipped"]
    assert "net.core.rmem_max" in result["skipped"]  # absent from this kernel's /proc
    assert "tcp_congestion_control" not in executor.path(TUNING_DROPIN).read_text()
    executor.path(TUNING_DROPIN).write_text("net.core.rmem_max = 1\n")
    with pytest.raises(NodeError, match="foreign_sysctl_configuration"):
        executor.tune_host("local", {})
    assert executor.path(TUNING_DROPIN).read_text() == "net.core.rmem_max = 1\n"

import asyncio
import uuid
from contextlib import asynccontextmanager

import pytest

from app import node_release
from app.remote_node import HELPER, SERVICE_HOME, STATE, SUDOERS, VLESS_IMAGE, IMAGE, NodeError
from tests.test_server_purge import bootstrap, host, installed_foreign, names, request, unrelated  # noqa: F401


def owner(prefix):
    import sqlite3
    with sqlite3.connect(prefix / STATE.lstrip("/") / "journal.db") as db:
        return db.execute("SELECT node_id FROM owner").fetchall()


def test_release_frees_node_for_a_new_controller_and_keeps_other_projects(host):
    node, runner, prefix = host
    old, new = str(uuid.uuid4()), str(uuid.uuid4())
    bootstrap(node, old)
    unrelated(runner, prefix)
    installed_foreign(runner, prefix, old)
    keys = prefix / SERVICE_HOME.lstrip("/") / ".ssh/authorized_keys"
    assert keys.read_bytes()
    token = node.execute(request(old, "purge_preview", {}, 1))["token"]
    result = node.execute(request(old, "release", {"token": token}, 2))
    assert result["complete"] is True and result["previous"] == old
    assert set(runner.containers) == {"gosha-db-1"}
    # Pinned images, the helper, sudo rule and account are reused by the next bootstrap.
    assert {VLESS_IMAGE, IMAGE} <= runner.images
    assert (prefix / HELPER.lstrip("/")).exists() and (prefix / SUDOERS.lstrip("/")).exists()
    assert not any(call[0] in ("systemd-run", "userdel", "setsid") for call in runner.calls)
    assert keys.read_bytes() == b""
    state = prefix / STATE.lstrip("/")
    assert sorted(entry.name for entry in state.iterdir() if not entry.name.startswith("journal.db")) == ["operation.lock"]
    assert owner(prefix) == []
    # The old controller's identity no longer works; a new one bootstraps normally.
    with pytest.raises(NodeError, match="bootstrap_required"):
        node.execute(request(old, "status", {}, 3))
    bootstrap(node, new)
    assert owner(prefix) == [(new,)]


def test_release_requires_current_preview_and_newer_fence(host):
    node, runner, prefix = host
    old = str(uuid.uuid4())
    bootstrap(node, old)
    installed_foreign(runner, prefix, old)
    with pytest.raises(NodeError, match="purge_preview_changed"):
        node.execute(request(old, "release", {"token": "0" * 16}, 2))
    token = node.execute(request(old, "purge_preview", {}, 1))["token"]
    with pytest.raises(NodeError, match="stale_operation"):
        node.execute(request(old, "release", {"token": token}, 1))
    with pytest.raises(NodeError, match="node_identity_mismatch"):
        node.execute(request(str(uuid.uuid4()), "release", {"token": token}, 5))
    assert owner(prefix) == [(old,)] and "ac-vless-a" in runner.containers


def test_incomplete_release_keeps_ownership(host):
    node, runner, prefix = host
    old = str(uuid.uuid4())
    bootstrap(node, old)
    installed_foreign(runner, prefix, old)
    runner.fail = {("docker", "rm", "-f")}  # Containers cannot be removed.
    token = node.execute(request(old, "purge_preview", {}, 1))["token"]
    result = node.execute(request(old, "release", {"token": token}, 2))
    assert result["complete"] is False
    assert owner(prefix) == [(old,)]


class Calls:
    def __init__(self, managed, uid=0):
        self.managed, self.uid, self.sent = managed, uid, []

    async def __call__(self, connection, request, *, bootstrap=False, sudo=False, password=None):
        self.sent.append((request["operation"], request.get("node_id"), request.get("fence"), sudo, bootstrap))
        if request["operation"] == "probe":
            return {"uid": 0 if sudo else self.uid, "managed_node": self.managed, "managed_fence": 7}
        if request["operation"] == "purge_preview":
            return {"items": [{"kind": "container", "name": "ac-vless-a"}], "skipped": [], "token": "t" * 16}
        return {"complete": True, "previous": self.managed}


@pytest.fixture
def connected(monkeypatch):
    @asynccontextmanager
    async def connect(target, key, credentials):
        yield object()
    monkeypatch.setattr(node_release, "connect", connect)


def run(calls, node_id, confirm):
    from app.ssh import Target
    return asyncio.run(node_release._release(Target("192.0.2.1", 22, "admin"), "key", {"password": "p"},
                                             node_id, confirm, calls))


def test_controller_releases_previous_owner_after_confirmation(connected):
    previous, node_id = str(uuid.uuid4()), str(uuid.uuid4())
    calls = Calls(previous, uid=1000)
    shown = []
    assert run(calls, node_id, lambda plan: shown.append(plan) or True)["complete"]
    assert [entry[0] for entry in calls.sent] == ["probe", "probe", "purge_preview", "release"]
    assert all(entry[4] for entry in calls.sent) and all(entry[3] for entry in calls.sent[1:])
    assert calls.sent[2][1:3] == (previous, 8) and calls.sent[3][1:3] == (previous, 8)
    assert shown and shown[0]["token"] == "t" * 16


def test_controller_changes_nothing_when_declined_free_or_own(connected):
    previous, node_id = str(uuid.uuid4()), str(uuid.uuid4())
    calls = Calls(previous)
    with pytest.raises(node_release.ReleaseDeclined):
        run(calls, node_id, lambda plan: False)
    assert "release" not in [entry[0] for entry in calls.sent]
    for managed in (None, node_id):
        calls = Calls(managed)
        assert run(calls, node_id, lambda plan: pytest.fail("asked")) is None
        assert [entry[0] for entry in calls.sent] == ["probe"]
    with pytest.raises(node_release.SetupError):
        run(Calls("local"), node_id, lambda plan: True)

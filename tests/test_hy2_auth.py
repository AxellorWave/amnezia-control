import json
import socket
import sqlite3
import threading
import time
import urllib.request
from urllib.error import HTTPError

import pytest

from app import hy2_auth


@pytest.fixture
def hook(tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE users (chat_id INTEGER, hy2_pass TEXT, status TEXT)")
        conn.executemany("INSERT INTO users VALUES (?,?,?)",
                         [(901, "good-pass", "approved"), (902, "pending-pass", "pending"), (903, "gone", "revoked")])
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    stop = threading.Event()
    thread = hy2_auth.start(str(path), port, stop, retry=0.1)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port, path
    stop.set()
    thread.join(5)


def post(port, body, path="/hy2/auth"):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method="POST")
    with urllib.request.urlopen(request, timeout=3) as response:
        return json.loads(response.read())


def test_only_approved_users_are_accepted(hook):
    port, _ = hook
    assert post(port, {"addr": "1.2.3.4:5", "auth": "good-pass", "tx": 0}) == {"ok": True, "id": "u901"}
    for secret in ("pending-pass", "gone", "wrong", "", None, ["good-pass"], "x" * 300):
        assert post(port, {"auth": secret}) == {"ok": False, "id": ""}


def test_malformed_or_oversized_requests_fail_closed(hook):
    port, _ = hook
    assert post(port, b"not json") == {"ok": False, "id": ""}
    assert post(port, b"[1,2]") == {"ok": False, "id": ""}
    assert post(port, json.dumps({"auth": "good-pass", "pad": "x" * 5000}).encode()) == {"ok": False, "id": ""}
    with pytest.raises(HTTPError) as error:
        post(port, {"auth": "good-pass"}, path="/other")
    assert error.value.code == 404


def test_revocation_applies_immediately(hook):
    port, path = hook
    assert post(port, {"auth": "good-pass"})["ok"] is True
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE users SET status='revoked' WHERE chat_id=901")
    assert post(port, {"auth": "good-pass"})["ok"] is False


def test_busy_port_is_retried_until_free(tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE users (chat_id INTEGER, hy2_pass TEXT, status TEXT)")
        conn.execute("INSERT INTO users VALUES (1,'p','approved')")
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    holder.listen()
    port = holder.getsockname()[1]
    stop = threading.Event()
    thread = hy2_auth.start(str(path), port, stop, retry=0.1)
    time.sleep(0.3)
    holder.close()
    for _ in range(50):
        try:
            assert post(port, {"auth": "p"}) == {"ok": True, "id": "u1"}
            break
        except OSError:
            time.sleep(0.1)
    else:
        pytest.fail("hook did not start after the port was released")
    stop.set()
    thread.join(5)
    assert not thread.is_alive()

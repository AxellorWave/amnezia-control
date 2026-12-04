import json
import sqlite3
import uuid

import pytest

from app.db import init_db
from app.inventory import Inventory
from app.jobs import JobStore


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    store = JobStore(path)
    yield store, node
    store.close()


def test_udp_mode_job_is_queued_once_per_request(store):
    from app.udp_mode import enqueue_udp_mode
    store, node = store
    request = str(uuid.uuid4())
    job = enqueue_udp_mode(store, node, "vless", request_id=request)
    assert enqueue_udp_mode(store, node, "vless", request_id=request) == job
    assert store.get(job)["step"] == "set_udp_mode"
    plan = json.loads(store.get(job)["parameters"])["plan_ref"]
    assert store.conn.execute("SELECT mode FROM udp_mode_plans WHERE id=?", (plan,)).fetchone()[0] == "vless"
    with pytest.raises(ValueError):
        enqueue_udp_mode(store, node, "fast", request_id=str(uuid.uuid4()))


def test_other_inventory_jobs_go_to_the_previous_handler(store, monkeypatch):
    from app import udp_mode
    store, node = store
    seen = []
    handler = udp_mode.inventory_dispatch(lambda store, job: seen.append(job["id"]))
    job = {"id": "other", "parameters": json.dumps({"plan_ref": "unknown"})}
    handler(store, job)
    assert seen == ["other"]
    performed = []
    async def perform(store, job, mode, vault_factory):
        performed.append(mode)
    monkeypatch.setattr(udp_mode, "_perform", perform)
    queued = udp_mode.enqueue_udp_mode(store, node, "hysteria2", request_id=str(uuid.uuid4()))
    handler(store, store.get(queued))
    assert performed == ["hysteria2"] and seen == ["other"]


def test_balance_preference_uses_its_own_operation(store):
    from app.udp_mode import _operation, enqueue_udp_mode
    store, node = store
    job = enqueue_udp_mode(store, node, "balance_on", request_id=str(uuid.uuid4()))
    assert store.get(job)["step"] == "set_link_balance"
    assert _operation("balance_off")[:2] == ("set_link_balance", {"enabled": False})
    assert _operation("auto")[:2] == ("set_udp_mode", {"mode": "auto"})

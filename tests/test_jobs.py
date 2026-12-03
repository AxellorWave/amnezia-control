import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.inventory import Inventory, migrate
from app.jobs import JobStore, LeaseLost, run_once


@pytest.fixture
def queue(tmp_path):
    path = tmp_path / "jobs.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
        migrate(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    clock = [1000.0]
    store = JobStore(path, clock=lambda: clock[0])
    yield store, node, clock, path
    store.close()


def enqueue(store, node, **kwargs):
    return store.enqueue(node, "inventory", request_id=str(uuid.uuid4()), **kwargs)


def test_request_idempotency_and_input_validation(queue):
    store, node, _, _ = queue
    request_id = str(uuid.uuid4())
    job = store.enqueue(node, "inventory", request_id=request_id)
    assert store.enqueue(node, "inventory", request_id=request_id) == job
    with pytest.raises(ValueError):
        store.enqueue(node, "bootstrap", request_id=request_id)
    for operation, parameters in (("shell", {}), ("inventory", {"password": "secret"}),
                                  ("inventory", {"credential_ref": "shell text"})):
        with pytest.raises(ValueError):
            store.enqueue(node, operation, parameters=parameters, request_id=str(uuid.uuid4()))
    with pytest.raises(sqlite3.IntegrityError):
        enqueue(store, "missing-node")


def test_same_node_exclusion_but_other_nodes_can_run(queue):
    store, node, _, _ = queue
    first, second = enqueue(store, node), enqueue(store, node)
    other = Inventory(store.conn).add_foreign_node("Other")
    third = enqueue(store, other)
    running = store.claim()
    assert running["id"] == first
    assert store.claim()["id"] == third
    assert store.claim() is None
    store.finish(first, running["lease_token"])
    assert store.claim()["id"] == second


def test_reopen_recovery_and_stale_worker_fencing(queue):
    store, node, clock, path = queue
    job = enqueue(store, node)
    first = store.claim(lease_seconds=10)
    store.checkpoint(job, first["lease_token"], step="inventory_saved", progress=30, lease_seconds=10)
    clock[0] += 11
    recovered = JobStore(path, clock=lambda: clock[0])
    try:
        second = recovered.claim()
        assert second["id"] == job and second["attempts"] == 2
        assert second["step"] == "inventory_saved" and second["progress"] == 30
        for callback in (
            lambda: store.finish(job, first["lease_token"]),
            lambda: store.checkpoint(job, first["lease_token"], step="done", progress=90),
        ):
            with pytest.raises(LeaseLost):
                callback()
        recovered.finish(job, second["lease_token"])
        assert store.get(job)["state"] == "succeeded"
        assert store.get(job)["progress"] == 100
    finally:
        recovered.close()


def test_retry_backoff_and_expiration_limit(queue):
    store, node, clock, _ = queue
    job = enqueue(store, node, max_attempts=2)
    first = store.claim()
    store.finish(job, first["lease_token"], error_code="ssh_unavailable", retry=True)
    assert store.claim() is None
    clock[0] += 5
    second = store.claim(lease_seconds=1)
    assert second["attempts"] == 2
    clock[0] += 2
    assert store.claim() is None
    assert store.get(job)["state"] == "failed"
    assert store.get(job)["error_code"] == "lease_expired"


def test_approval_keeps_node_locked_and_cancel_releases_it(queue):
    store, node, _, _ = queue
    job = enqueue(store, node)
    first = store.claim()
    store.wait_for_approval(job, first["lease_token"])
    next_job = enqueue(store, node)
    assert store.claim() is None
    store.cancel(job)
    assert store.claim()["id"] == next_job
    with pytest.raises(ValueError):
        store.cancel(next_job)


def test_resume_preserves_checkpoint(queue):
    store, node, _, _ = queue
    job = enqueue(store, node)
    first = store.claim()
    store.checkpoint(job, first["lease_token"], step="verify_host_key", progress=10)
    store.wait_for_approval(job, first["lease_token"])
    store.resume(job)
    resumed = store.claim()
    assert resumed["step"] == "verify_host_key"
    assert resumed["lease_token"] != first["lease_token"]


def test_competing_workers_cannot_claim_same_node(queue):
    store, node, _, path = queue
    enqueue(store, node)
    enqueue(store, node)

    def claim():
        worker = JobStore(path, clock=lambda: 1000)
        try:
            return worker.claim()
        finally:
            worker.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: claim(), range(2)))
    assert sum(result is not None for result in results) == 1


def test_dispatch_does_not_save_exception_secrets(queue, caplog):
    store, node, _, _ = queue
    job = enqueue(store, node)

    def broken(store, job):
        raise RuntimeError("password=do-not-persist-this")

    assert run_once(store, {"inventory": broken})
    assert store.get(job)["error_code"] == "operation_failed"
    assert "do-not-persist-this" not in " ".join(store.conn.iterdump())
    assert "do-not-persist-this" not in caplog.text
    assert not run_once(store, {})


def test_dispatch_unknown_operation_fails_closed(queue):
    store, node, _, _ = queue
    job = enqueue(store, node)
    assert run_once(store, {})
    assert store.get(job)["state"] == "failed"
    assert store.get(job)["error_code"] == "unsupported_operation"


def test_dispatch_preserves_waiting_state(queue):
    store, node, _, _ = queue
    job = enqueue(store, node)
    assert run_once(store, {"inventory": lambda s, j: s.wait_for_approval(j["id"], j["lease_token"])})
    assert store.get(job)["state"] == "waiting"


def test_job_migration_rejects_future_version_and_preserves_jobs(queue):
    from app.jobs import migrate as migrate_jobs

    store, node, _, _ = queue
    job = enqueue(store, node)
    migrate_jobs(store.conn)
    assert store.get(job)["state"] == "queued"
    with store.conn:
        store.conn.execute("INSERT INTO job_migrations VALUES (99, 1000)")
    with pytest.raises(RuntimeError, match="newer"):
        migrate_jobs(store.conn)
    assert store.get(job)["state"] == "queued"


def test_scoped_claim_does_not_run_or_recover_unrelated_jobs(queue):
    store, node, clock, _ = queue
    unrelated = enqueue(store, node)
    owned = Inventory(store.conn).add_foreign_node('Bootstrap')
    selected = enqueue(store, owned)
    running = store.claim(job_ids=(unrelated,), lease_seconds=1)
    clock[0] += 2
    assert store.claim(job_ids=()) is None
    assert store.get(unrelated)['state'] == 'running'
    current = store.claim(job_ids=(selected,))
    assert current['id'] == selected
    assert store.get(unrelated)['state'] == 'running'
    recovered = store.claim(job_ids=(unrelated,))
    assert recovered['id'] == unrelated
    assert recovered['lease_token'] != running['lease_token']


def test_scoped_dispatch_cannot_claim_an_earlier_unapproved_operation(queue):
    store, node, _, _ = queue
    foreign_job = enqueue(store, node)
    other = Inventory(store.conn).add_foreign_node('Selected')
    selected = enqueue(store, other)
    assert not run_once(store, {}, job_ids=())
    assert run_once(store, {}, job_ids=(selected,))
    assert store.get(foreign_job)['state'] == 'queued'
    assert store.get(selected)['state'] == 'failed'

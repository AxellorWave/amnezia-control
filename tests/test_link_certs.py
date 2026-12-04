import json
import sqlite3
import uuid

import pytest
from cryptography import x509

from app import link_certs, node_reports
from app.db import init_db
from app.inventory import Inventory
from app.jobs import JobStore
from app.vless_links import create_identity, migrate as migrate_vless

DAY = 86400


class Vault:
    def __init__(self):
        self.records, self.deleted = {}, []

    def put(self, node_id, purpose, credentials, *, ttl=3600):
        reference = str(uuid.uuid4())
        self.records[reference] = (node_id, purpose, dict(credentials))
        return reference

    def get(self, reference, *, node_id, purpose):
        assert self.records[reference][:2] == (node_id, purpose)
        return self.records[reference][2]

    def delete(self, reference):
        self.deleted.append(reference)
        self.records.pop(reference, None)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    path = tmp_path / "bot.db"
    with sqlite3.connect(path) as conn:
        init_db(conn)
        node_reports.migrate(conn)
        node = Inventory(conn).add_foreign_node("Foreign")
    store = JobStore(path)
    migrate_vless(store.conn)
    vault = Vault()
    identity = create_identity(node)
    reference = vault.put(node, "vless_links", identity, ttl=None)
    desired = {"parameters": {"link_a": {"port": 8443}, "link_b": {"port": 8443}}}
    with store._write():
        store.conn.execute("INSERT INTO vless_gateways VALUES (?,?,?,'active',0,0)", (node, reference, json.dumps(desired)))
    queued = []
    def enqueue(store, vault, node_id, *, action, port, request_id, **kwargs):
        queued.append((node_id, action, port, request_id))
        return store.enqueue(node_id, "configure_links", request_id=request_id, parameters={"plan_ref": str(uuid.uuid4())})
    monkeypatch.setattr("app.vless_links.enqueue_vless", enqueue)
    expiry = link_certs._expiry(identity["certificate"])
    yield store, vault, node, identity, queued, expiry
    store.close()


def clock(store, value):
    store.clock = lambda: value


def finish(store, job_id, error=None):
    job = store.claim(job_ids=[job_id])
    store.finish(job_id, job["lease_token"], error_code=error)


def test_renewed_certificate_keeps_authority_name_and_link_keys(setup):
    store, vault, node, identity, queued, expiry = setup
    fresh = link_certs.renewed_identity(identity, expiry - 10 * DAY)
    assert fresh["certificate"] != identity["certificate"] and fresh["key"] != identity["key"]
    assert fresh["hy2_certificate"] != identity["hy2_certificate"] and fresh["hy2_key"] != identity["hy2_key"]
    hy2 = x509.load_pem_x509_certificate(fresh["hy2_certificate"].encode())
    assert hy2.public_key().curve.name == "secp256r1"
    for field in ("ca_certificate", "ca_key", "server_name", "link_a", "link_b"):
        assert fresh[field] == identity[field]
    leaf = x509.load_pem_x509_certificate(fresh["certificate"].encode())
    ca = x509.load_pem_x509_certificate(identity["ca_certificate"].encode())
    leaf.verify_directly_issued_by(ca)
    hy2.verify_directly_issued_by(ca)
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert names == [identity["server_name"]]
    assert link_certs._expiry(fresh["certificate"]) <= link_certs._expiry(identity["ca_certificate"])


def test_nothing_happens_while_the_certificate_is_fresh(setup):
    store, vault, node, identity, queued, expiry = setup
    clock(store, expiry - link_certs.RENEW_BEFORE - DAY)
    assert link_certs.schedule_link_renewal(store, vault) == [] and queued == []


def test_due_certificate_is_replaced_and_old_identity_deleted_after_success(setup):
    store, vault, node, identity, queued, expiry = setup
    old = store.conn.execute("SELECT identity_ref FROM vless_gateways").fetchone()[0]
    clock(store, expiry - 30 * DAY)
    [job_id] = link_certs.schedule_link_renewal(store, vault)
    assert queued[0][:3] == (node, "prepare", 8443)  # the port the links already use
    current = store.conn.execute("SELECT identity_ref FROM vless_gateways").fetchone()[0]
    assert current != old and vault.records[current][2]["certificate"] != identity["certificate"]
    assert link_certs.schedule_link_renewal(store, vault) == []  # job still queued
    finish(store, job_id)
    assert link_certs.schedule_link_renewal(store, vault) == []
    assert vault.deleted == [old]
    assert store.conn.execute("SELECT COUNT(*) FROM link_cert_renewals").fetchone()[0] == 0
    assert [row[0] for row in store.conn.execute("SELECT kind FROM node_report_events")] == ["link_cert_renewed"]


def test_failed_deployment_is_retried_a_day_later_without_new_keys(setup):
    store, vault, node, identity, queued, expiry = setup
    now = expiry - 30 * DAY
    clock(store, now)
    [job_id] = link_certs.schedule_link_renewal(store, vault)
    current = store.conn.execute("SELECT identity_ref FROM vless_gateways").fetchone()[0]
    finish(store, job_id, "vless_setup_failed")
    clock(store, now + 3600)
    assert link_certs.schedule_link_renewal(store, vault) == []
    clock(store, now + DAY)
    [retry] = link_certs.schedule_link_renewal(store, vault)
    assert retry != job_id and vault.deleted == []
    assert store.conn.execute("SELECT identity_ref FROM vless_gateways").fetchone()[0] == current


def test_authority_close_to_expiry_warns_once(setup):
    store, vault, node, identity, queued, expiry = setup
    ca_expiry = link_certs._expiry(identity["ca_certificate"])
    clock(store, ca_expiry - 100 * DAY)
    link_certs.schedule_link_renewal(store, vault)
    link_certs.schedule_link_renewal(store, vault)
    rows = store.conn.execute("SELECT kind FROM node_report_events WHERE kind='link_ca_expiring'").fetchall()
    assert len(rows) == 1

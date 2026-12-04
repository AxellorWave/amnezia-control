"""Renewal of the service link server certificate before it expires.

The foreign end of each service link presents a certificate signed by the
link's private CA (ten years); the certificate itself lives five years. When
it has less than RENEW_BEFORE left, a new key and certificate are issued under
the same CA and installed on the foreign node by the usual `prepare` job. The
controller side trusts the CA, not the leaf, so nothing changes there. The
previous identity is deleted from the vault only after that job succeeded;
a failed job is retried once a day.
"""
import json
import uuid
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .inventory import _transaction, not_retired
from .node_pki import _certificate, _name, _pem

RENEW_BEFORE = 90 * 86400
LEAF_DAYS = 1825
CA_WARN_BEFORE = 180 * 86400
RETRY_AFTER = 86400


def migrate(conn):
    with _transaction(conn):
        conn.execute("""CREATE TABLE IF NOT EXISTS link_cert_renewals (
            node_id TEXT PRIMARY KEY REFERENCES nodes(id), previous_ref TEXT NOT NULL,
            job_id TEXT NOT NULL, expires_at REAL NOT NULL, updated_at REAL NOT NULL)""")


def _expiry(pem):
    return x509.load_pem_x509_certificate(pem.encode()).not_valid_after_utc.replace(tzinfo=timezone.utc).timestamp()


def renewed_identity(identity, now):
    """Same CA, server name and link UUIDs; a new server key and certificate."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    ca = x509.load_pem_x509_certificate(identity["ca_certificate"].encode())
    ca_key = serialization.load_pem_private_key(identity["ca_key"].encode(), password=None)
    days = min(LEAF_DAYS, int((_expiry(identity["ca_certificate"]) - now) // 86400) - 1)
    if days < 1:
        raise ValueError("service link authority expired")
    key = Ed25519PrivateKey.generate()
    certificate = _certificate(key, _name(identity["server_name"]), ca, ca_key, server=True,
                               names=[x509.DNSName(identity["server_name"])], days=days)
    fresh = dict(identity, certificate=certificate.public_bytes(serialization.Encoding.PEM).decode(), key=_pem(key))
    from .vless_links import hy2_certificate
    return hy2_certificate(fresh, days=days)  # the Hysteria2 (ECDSA) certificate is renewed with it


def _ca_warning(conn, node_id, identity, now):
    expires = _expiry(identity["ca_certificate"])
    if expires - now > CA_WARN_BEFORE or not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='node_report_events'").fetchone():
        return
    serial = x509.load_pem_x509_certificate(identity["ca_certificate"].encode()).serial_number
    event = str(uuid.uuid5(uuid.NAMESPACE_URL, "amnezia-control:link-ca:%s:%d" % (node_id, serial)))
    with _transaction(conn):
        conn.execute("INSERT OR IGNORE INTO node_report_events VALUES (?, ?, 'link_ca_expiring', ?, ?, 0)",
                     (event, node_id, json.dumps({"expires_at": expires}), now))


def schedule_link_renewal(store, vault):
    """Hourly: finish or retry a pending renewal, start one when due. Returns queued job ids."""
    from .vless_links import enqueue_vless, migrate as migrate_vless
    migrate_vless(store.conn)
    migrate(store.conn)
    now, queued = store.clock(), []
    rows = store.conn.execute("SELECT node_id, identity_ref, desired FROM vless_gateways WHERE state='active' AND "
                              + not_retired(store.conn, "node_id")).fetchall()
    for node_id, reference, desired in rows:
        busy = store.conn.execute("""SELECT 1 FROM server_jobs WHERE node_id=? AND operation='configure_links'
            AND state NOT IN ('succeeded','failed','cancelled')""", (node_id,)).fetchone()
        if busy:
            continue
        identity = vault.get(reference, node_id=node_id, purpose="vless_links")
        _ca_warning(store.conn, node_id, identity, now)
        port = json.loads(desired)["parameters"]["link_a"]["port"]
        pending = store.conn.execute("SELECT previous_ref, job_id, updated_at FROM link_cert_renewals WHERE node_id=?",
                                     (node_id,)).fetchone()
        if not pending:
            expires = min(_expiry(identity[field]) for field in ("certificate", "hy2_certificate") if identity.get(field))
            if expires - now > RENEW_BEFORE:
                continue
            fresh = renewed_identity(identity, now)
            new_reference = vault.put(node_id, "vless_links", fresh, ttl=None)
            # One transaction: a crash later still leaves a pending renewal to deploy.
            with store._write():
                store.conn.execute("UPDATE vless_gateways SET identity_ref=? WHERE node_id=? AND identity_ref=?",
                                   (new_reference, node_id, reference))
                store.conn.execute("INSERT INTO link_cert_renewals VALUES (?,?,'',?,0)",
                                   (node_id, reference, _expiry(fresh["certificate"])))
            pending = (reference, "", 0)
        job = store.get(pending[1]) if pending[1] else None
        if job and job["state"] == "succeeded":
            vault.delete(pending[0])
            expires = store.conn.execute("SELECT expires_at FROM link_cert_renewals WHERE node_id=?", (node_id,)).fetchone()[0]
            with store._write():
                store.conn.execute("DELETE FROM link_cert_renewals WHERE node_id=?", (node_id,))
                if store.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='node_report_events'").fetchone():
                    store.conn.execute("INSERT OR IGNORE INTO node_report_events VALUES (?, ?, 'link_cert_renewed', ?, ?, 0)",
                                       (str(uuid.uuid5(uuid.NAMESPACE_URL, "amnezia-control:link-cert-done:" + pending[1])),
                                        node_id, json.dumps({"expires_at": expires}), now))
        elif (not job or job["state"] in ("failed", "cancelled")) and now - pending[2] >= RETRY_AFTER:
            request = str(uuid.uuid5(uuid.NAMESPACE_URL, "amnezia-control:link-cert:%s:%d" % (node_id, now // RETRY_AFTER)))
            job_id = enqueue_vless(store, vault, node_id, action="prepare", port=port, request_id=request)
            with store._write():
                store.conn.execute("UPDATE link_cert_renewals SET job_id=?, updated_at=? WHERE node_id=?",
                                   (job_id, now, node_id))
            queued.append(job_id)
    return queued

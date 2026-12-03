"""Private node CA in the external vault; the HTTP listener never receives it."""
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import secrets
import ssl
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .inventory import _transaction, not_retired
from .vault import _private_directory, _read_private
from .remote_node import write_private


def migrate(conn):
    with _transaction(conn):
        conn.execute("CREATE TABLE IF NOT EXISTS node_pki_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)")
        versions = {row[0] for row in conn.execute("SELECT version FROM node_pki_migrations")}
        if versions - {1}:
            raise RuntimeError("node PKI schema is newer than this application")
        if 1 in versions:
            return
        conn.execute("""CREATE TABLE IF NOT EXISTS controller_identity (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), hostname TEXT NOT NULL, authority_ref TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS node_certificates (
            id TEXT PRIMARY KEY NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id),
            fingerprint TEXT UNIQUE NOT NULL, certificate TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),
            expires_at REAL NOT NULL, created_at REAL NOT NULL)""")
        conn.execute("INSERT INTO node_pki_migrations VALUES (1, ?)", (datetime.now(timezone.utc).timestamp(),))


def _name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _pem(key, password=None):
    encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption).decode()


def _certificate(key, subject, issuer_cert=None, issuer_key=None, *, ca=False, names=(), server=False, days=30):
    now = datetime.now(timezone.utc)
    issuer = issuer_cert.subject if issuer_cert else subject
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
               .not_valid_after(now+timedelta(days=days)).add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True))
    builder = builder.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
        key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=ca,
        crl_sign=ca, encipher_only=False, decipher_only=False), critical=True)
    builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    builder = builder.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
        issuer_key.public_key() if issuer_key else key.public_key()), critical=False)
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(names)), critical=False)
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage([
            ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
    return builder.sign(issuer_key or key, algorithm=None)


def initialize_controller(conn, vault, hostname, bundle_dir, password_file):
    migrate(conn)
    if not hostname or any(c in hostname for c in "/:@\x00\n"):
        raise ValueError("controller hostname or IPv4 required")
    try:
        san = x509.IPAddress(ipaddress.IPv4Address(hostname))
    except ValueError:
        hostname = hostname.encode("idna").decode()
        san = x509.DNSName(hostname)
    hostname = hostname.lower()
    roots = [Path(__file__).resolve().parent.parent]
    roots.extend(Path(row[2]).resolve().parent for row in conn.execute("PRAGMA database_list") if row[2])
    if any(Path(bundle_dir).resolve().is_relative_to(root) or Path(password_file).resolve().is_relative_to(root) for root in roots):
        raise ValueError("TLS material must be outside repository and database directories")
    row = conn.execute("SELECT hostname, authority_ref FROM controller_identity WHERE singleton=1").fetchone()
    if row:
        if row[0] != hostname:
            raise ValueError("controller identity already belongs to a different hostname")
        authority = vault.get(row[1], node_id="controller", purpose="tls_authority")
        key = serialization.load_pem_private_key(authority["private_key"].encode(), password=None)
        cert = x509.load_pem_x509_certificate(authority["certificate"].encode())
    else:
        key = Ed25519PrivateKey.generate()
        cert = _certificate(key, _name("amnezia-control node authority"), ca=True, days=3650)
        authority = {"private_key": _pem(key), "certificate": cert.public_bytes(serialization.Encoding.PEM).decode()}
        reference = vault.put("controller", "tls_authority", authority, ttl=None)
        with _transaction(conn):
            conn.execute("INSERT INTO controller_identity VALUES (1, ?, ?)", (hostname, reference))
    bundle = _private_directory(bundle_dir)
    password_path = Path(password_file).absolute()
    if password_path.resolve().is_relative_to(bundle.resolve()):
        raise ValueError("TLS key password must be outside the certificate bundle")
    _private_directory(password_path.parent)
    password = _read_private(password_path, 512) if password_path.exists() else secrets.token_urlsafe(32).encode()
    if not password_path.exists():
        write_private(password_path, password)
    server_key = Ed25519PrivateKey.generate()
    server_cert = _certificate(server_key, _name(hostname), cert, key, names=[san], server=True, days=90)
    write_private(bundle / "ca.crt", authority["certificate"].encode())
    write_private(bundle / "server.key", _pem(server_key, password).encode())
    write_private(bundle / "server.crt", server_cert.public_bytes(serialization.Encoding.PEM))
    return authority["certificate"]


def issue_agent(conn, vault, node_id):
    node_id = str(uuid.UUID(node_id))
    migrate(conn)
    if not conn.execute("SELECT 1 FROM nodes WHERE id=? AND kind='foreign' AND " + not_retired(conn, "id"), (node_id,)).fetchone():
        raise ValueError("unknown foreign node")
    row = conn.execute("SELECT authority_ref FROM controller_identity WHERE singleton=1").fetchone()
    if not row:
        raise ValueError("controller TLS is not initialized")
    authority = vault.get(row[0], node_id="controller", purpose="tls_authority")
    ca_key = serialization.load_pem_private_key(authority["private_key"].encode(), password=None)
    ca_cert = x509.load_pem_x509_certificate(authority["certificate"].encode())
    key = Ed25519PrivateKey.generate()
    cert = _certificate(key, _name(node_id), ca_cert, ca_key,
                        names=[x509.UniformResourceIdentifier("urn:amnezia-control:node:" + node_id)])
    password = secrets.token_urlsafe(32)
    identity = {"private_key": _pem(key, password.encode()), "certificate": cert.public_bytes(serialization.Encoding.PEM).decode(),
                "ca_certificate": authority["certificate"], "key_password": password}
    reference = vault.put(node_id, "agent_identity", identity, ttl=None)
    with _transaction(conn):
        # An older unfinished enrollment must not later displace a newer one.
        # Keep the active certificate valid until the replacement reports in.
        conn.execute("UPDATE node_certificates SET state='revoked' WHERE node_id=? AND state='pending'", (node_id,))
        conn.execute("INSERT INTO node_certificates VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                     (reference, node_id, cert.fingerprint(hashes.SHA256()).hex(), identity["certificate"],
                      cert.not_valid_after_utc.timestamp(), datetime.now(timezone.utc).timestamp()))
    return reference, identity


def server_context(bundle_dir, password_file):
    bundle = Path(bundle_dir)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(bundle / "ca.crt"))
    context.load_cert_chain(str(bundle / "server.crt"), str(bundle / "server.key"), password=_read_private(password_file, 512))
    return context


def renew_controller_if_needed(conn, vault, bundle_dir, password_file):
    row = conn.execute("SELECT hostname FROM controller_identity WHERE singleton=1").fetchone()
    if not row:
        return
    path = Path(bundle_dir) / "server.crt"
    if path.exists():
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        if cert.not_valid_after_utc > datetime.now(timezone.utc) + timedelta(days=7):
            return
    initialize_controller(conn, vault, row[0], bundle_dir, password_file)

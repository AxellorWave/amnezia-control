"""Encrypted SSH credentials outside SQLite, ordinary backups and the repository."""
import json
import os
import stat
import tempfile
import time
import uuid
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


MAX_RECORD = 256 * 1024
PURPOSES = frozenset({"ssh_bootstrap", "ssh_service", "tls_authority", "agent_identity", "awg_links", "vless_links"})


class SecretUnavailable(RuntimeError):
    pass


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_directory(path):
    path = Path(path).absolute()
    if path.resolve() != path:
        raise SecretUnavailable("secret directory must not contain symlinks")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SecretUnavailable("secret directory must be owned by this user with mode 0700")
    return path


def _read_private(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > limit):
                raise SecretUnavailable("secret file ownership, mode, type or size is invalid")
            result = stream.read(limit + 1)
            if len(result) > limit:
                raise SecretUnavailable("secret record is too large")
            return result
    except OSError:
        raise SecretUnavailable("secret file is unavailable") from None


def create_key(path):
    """Explicit one-time initialization; never overwrite a key on startup."""
    path = Path(path).absolute()
    _private_directory(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(Fernet.generate_key())
        stream.flush()
        os.fsync(stream.fileno())
    _sync_directory(path.parent)


class SecretVault:
    def __init__(self, directory, key_file, *, forbidden_roots=(), clock=time.time):
        directory, key_file = Path(directory).absolute(), Path(key_file).absolute()
        roots = (Path(__file__).resolve().parent.parent, *(Path(p).resolve() for p in forbidden_roots))
        if any(directory.resolve().is_relative_to(root) or key_file.resolve().is_relative_to(root)
               for root in roots):
            raise SecretUnavailable("secrets must be outside the repository and backup directories")
        if key_file.resolve().is_relative_to(directory.resolve()):
            raise SecretUnavailable("encryption key must be stored separately from credentials")
        if key_file.resolve() != key_file:
            raise SecretUnavailable("key path must not contain symlinks")
        _private_directory(key_file.parent)
        self.directory = _private_directory(directory)
        self.key_file = key_file
        try:
            self.cipher = Fernet(_read_private(key_file, 1024).strip())
        except (ValueError, TypeError):
            raise SecretUnavailable("encryption key is invalid") from None
        self.clock = clock

    def _path(self, reference):
        try:
            reference = str(uuid.UUID(reference))
        except (ValueError, TypeError, AttributeError):
            raise SecretUnavailable("invalid credential reference") from None
        return self.directory / (reference + ".enc")

    def put(self, node_id, purpose, credentials, *, ttl=3600):
        if purpose not in PURPOSES or not isinstance(node_id, str) or not node_id:
            raise ValueError("credential owner and purpose are required")
        fields = {"password", "private_key", "passphrase", "sudo_password"}
        required = set()
        if purpose == "tls_authority":
            fields = required = {"private_key", "certificate"}
        elif purpose == "agent_identity":
            fields = required = {"private_key", "certificate", "ca_certificate", "key_password"}
        elif purpose == "awg_links":
            fields = required = {"link_a_ru", "link_a_foreign", "link_b_ru", "link_b_foreign"}
        elif purpose == "vless_links":
            required = {"server_name", "ca_certificate", "certificate", "key", "ca_key", "link_a", "link_b"}
            fields = required | {"hy2_certificate", "hy2_key"}  # added to links set up before Hysteria2
        if not isinstance(credentials, dict) or set(credentials) - fields or required - set(credentials):
            raise ValueError("unsupported credential fields")
        if not all(isinstance(value, str) for value in credentials.values()):
            raise ValueError("credentials must be text")
        if purpose.startswith("ssh_") and bool(credentials.get("password")) == bool(credentials.get("private_key")):
            raise ValueError("provide either password or private key")
        if credentials.get("passphrase") and not credentials.get("private_key"):
            raise ValueError("passphrase requires a private key")
        sudo_password = credentials.get("sudo_password")
        if sudo_password is not None and (not sudo_password or len(sudo_password) > 4096
                                         or any(c in sudo_password for c in "\r\n\x00")):
            raise ValueError("sudo password must be a nonempty single line")
        if purpose == "ssh_bootstrap" and ttl is None:
            raise ValueError("bootstrap credentials must expire")
        if ttl is not None and (type(ttl) is not int or not 1 <= ttl <= 86400):
            raise ValueError("credential lifetime must be between 1 second and 1 day")
        reference = str(uuid.uuid4())
        record = {"version": 1, "id": reference, "node_id": node_id, "purpose": purpose,
                  "expires_at": self.clock() + ttl if ttl is not None else None,
                  "credentials": credentials}
        raw = json.dumps(record).encode()
        if len(raw) > MAX_RECORD // 2:
            raise ValueError("credential record is too large")
        self._write(self._path(reference), self.cipher.encrypt(raw))
        return reference

    def _write(self, path, ciphertext):
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.directory, prefix=".pending-", delete=False) as stream:
                temporary = stream.name
                os.fchmod(stream.fileno(), 0o600)
                stream.write(ciphertext)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            _sync_directory(self.directory)
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def _record(self, reference):
        try:
            record = json.loads(self.cipher.decrypt(_read_private(self._path(reference), MAX_RECORD)))
            if record["version"] != 1 or record["id"] != str(uuid.UUID(reference)):
                raise SecretUnavailable("credential format or identity is invalid")
            return record
        except (InvalidToken, ValueError, TypeError, KeyError):
            raise SecretUnavailable("credential record cannot be decrypted or verified") from None

    def get(self, reference, *, node_id, purpose):
        record = self._record(reference)
        if record["node_id"] != node_id or record["purpose"] != purpose:
            raise SecretUnavailable("credential owner or purpose does not match")
        if record["expires_at"] is not None and record["expires_at"] <= self.clock():
            self.delete(reference)
            raise SecretUnavailable("temporary credential has expired")
        return record["credentials"]

    def delete(self, reference):
        """Unlink ciphertext; this does not promise secure erasure on SSD/backups."""
        self._path(reference).unlink(missing_ok=True)
        _sync_directory(self.directory)

    def purge_expired(self):
        removed = 0
        for path in self.directory.glob("*.enc"):
            try:
                record = self._record(path.stem)
                if record["expires_at"] is not None and record["expires_at"] <= self.clock():
                    self.delete(path.stem)
                    removed += 1
            except SecretUnavailable:
                continue  # Do not destroy an unreadable record which may need recovery.
        return removed

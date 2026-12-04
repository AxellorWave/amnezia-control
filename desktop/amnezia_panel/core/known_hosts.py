"""The panel's own known_hosts: only keys the administrator confirmed.

Lines use the OpenSSH format ("host keytype base64", "[host]:port" for other
ports), so the file can be inspected with ordinary tools.
"""
import base64
import binascii
import hashlib
import re
from pathlib import Path

from .paths import data_dir, write_atomic

KNOWN = "known"
UNKNOWN = "unknown"
CHANGED = "changed"
_KEYTYPE = re.compile(r"^[A-Za-z0-9@._-]{3,64}$")


def fingerprint(key_blob):
    """OpenSSH-style SHA256 fingerprint, as shown by ssh-keygen -lf and hosting consoles."""
    digest = hashlib.sha256(key_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def host_entry(host, port):
    return host if int(port) == 22 else f"[{host}]:{int(port)}"


class KnownHosts:
    def __init__(self, path=None):
        self.path = Path(path) if path else data_dir() / "known_hosts"

    def _lines(self):
        try:
            return self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []

    def keys(self, host, port):
        """[(keytype, blob)] confirmed for this address."""
        entry = host_entry(host, port)
        found = []
        for line in self._lines():
            parts = line.split()
            if len(parts) < 3 or line.lstrip().startswith("#"):
                continue
            if entry in parts[0].split(","):
                try:
                    found.append((parts[1], base64.b64decode(parts[2], validate=True)))
                except (binascii.Error, ValueError):
                    continue
        return found

    def check(self, host, port, keytype, blob):
        known = self.keys(host, port)
        if not known:
            return UNKNOWN
        if (keytype, blob) in known:
            return KNOWN
        return CHANGED

    def add(self, host, port, keytype, blob):
        """Remember a confirmed key. Never replaces a different stored key."""
        if not _KEYTYPE.match(keytype):
            raise ValueError("bad key type")
        state = self.check(host, port, keytype, blob)
        if state == KNOWN:
            return
        if state == CHANGED:
            raise ValueError("a different key is already stored for this server")
        lines = self._lines()
        lines.append(f"{host_entry(host, port)} {keytype} {base64.b64encode(blob).decode()}")
        write_atomic(self.path, "\n".join(lines) + "\n")

    def forget(self, host, port):
        """Drop stored keys for an address (used only from an explicit, confirmed action)."""
        entry = host_entry(host, port)
        kept = [line for line in self._lines() if not (line.split() and entry in line.split()[0].split(","))]
        write_atomic(self.path, "\n".join(kept) + ("\n" if kept else ""))

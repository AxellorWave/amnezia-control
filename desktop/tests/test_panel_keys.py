"""Private key files as Windows tools save them."""
import shutil
import subprocess

import pytest

paramiko = pytest.importorskip("paramiko")

from amnezia_panel.core.ssh import SshError, key_text, load_private_key  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="ssh-keygen is not installed")


def make_key(tmp_path, kind="ed25519", passphrase=""):
    path = tmp_path / ("id_" + kind)
    subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", passphrase, "-f", str(path)], check=True)
    return path


@pytest.mark.parametrize("kind", ["ed25519", "ecdsa", "rsa"])
@pytest.mark.parametrize("variant", ["plain", "crlf", "bom", "utf16"])
def test_key_saved_by_windows_editors_loads(tmp_path, kind, variant):
    path = make_key(tmp_path, kind)
    text = path.read_text()
    data = {"plain": text.encode(), "crlf": text.replace("\n", "\r\n").encode(),
            "bom": b"\xef\xbb\xbf" + text.replace("\n", "\r\n").encode(), "utf16": text.encode("utf-16")}[variant]
    path.write_bytes(data)
    assert load_private_key(str(path)).get_name().startswith(("ssh-ed25519", "ecdsa", "ssh-rsa", "rsa"))


def test_passphrase_is_required_and_checked(tmp_path):
    path = make_key(tmp_path, passphrase="phrase-1")
    with pytest.raises(SshError, match="защищён паролем"):
        load_private_key(str(path))
    with pytest.raises(SshError, match="неверный passphrase"):
        load_private_key(str(path), "wrong")
    assert load_private_key(str(path), "phrase-1").get_name() == "ssh-ed25519"


def test_public_and_putty_files_get_a_specific_hint(tmp_path):
    path = make_key(tmp_path)
    with pytest.raises(SshError, match="открытый ключ"):
        load_private_key(str(path) + ".pub")
    with pytest.raises(SshError, match="PuTTY"):
        key_text(b"PuTTY-User-Key-File-3: ssh-ed25519\r\n")
    with pytest.raises(SshError, match="нет закрытого ключа"):
        key_text(b"hello")

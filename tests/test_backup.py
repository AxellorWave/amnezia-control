"""Архивы резервных копий: manifest, хеши, защита от опасных путей (без Docker)."""
import io
import json
import os
import tarfile

import pytest

from app import backup


def _files():
    return {"awg0.conf": b"[Interface]\nAddress = 10.8.1.0/24\nListenPort = 55424\n",
            "clientsTable": b"[]", "container.json": b'{"port": 55424}'}


def test_build_and_verify(tmp_path):
    path = str(tmp_path / "a.tar.gz")
    m = backup.build_archive(path, "awg", _files(), {"origin": "bot", "ports": [["udp", 55424]]})
    got = backup.verify_archive(path)
    assert got["type"] == "awg" and got["format_version"] == backup.FORMAT_VERSION
    assert got["files"] == m["files"] and got["ports"] == [["udp", 55424]]
    out = tmp_path / "x"
    backup.safe_extract(path, str(out))
    assert (out / "awg0.conf").read_bytes() == _files()["awg0.conf"]
    assert json.loads((out / "manifest.json").read_text())["type"] == "awg"


def _raw_archive(path, manifest: dict, members: list[tarfile.TarInfo], datas: list[bytes]):
    with tarfile.open(path, "w:gz") as tar:
        raw = json.dumps(manifest).encode()
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(raw)
        tar.addfile(ti, io.BytesIO(raw))
        for ti, data in zip(members, datas):
            tar.addfile(ti, io.BytesIO(data) if ti.isfile() else None)


def _manifest(files: dict, **kw):
    return {"type": "awg", "format_version": 1, "bot_version": "2.0", "created": "2026-01-01",
            "files": {k: backup.sha256(v) for k, v in files.items()}, **kw}


def test_tampered_hash_rejected(tmp_path):
    path = str(tmp_path / "t.tar.gz")
    files = {"awg0.conf": b"real"}
    m = _manifest(files)
    ti = tarfile.TarInfo("awg0.conf")
    ti.size = 4
    _raw_archive(path, m, [ti], [b"fake"])
    with pytest.raises(backup.BackupError, match="хеш"):
        backup.verify_archive(path)


@pytest.mark.parametrize("name", ["../evil", "/etc/passwd", "a/../../evil"])
def test_traversal_rejected(tmp_path, name):
    path = str(tmp_path / "t.tar.gz")
    files = {name: b"x"}
    ti = tarfile.TarInfo(name)
    ti.size = 1
    _raw_archive(path, _manifest(files), [ti], [b"x"])
    with pytest.raises(backup.BackupError):
        backup.safe_extract(path, str(tmp_path / "out"))
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize("entry_type", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE])
def test_symlink_rejected(tmp_path, entry_type):
    path = str(tmp_path / "t.tar.gz")
    ti = tarfile.TarInfo("link")
    ti.type = entry_type
    ti.linkname = "/etc/passwd"
    _raw_archive(path, _manifest({}), [ti], [b""])
    with pytest.raises(backup.BackupError, match="ссылка"):
        backup.verify_archive(path)


def test_newer_format_rejected(tmp_path):
    path = str(tmp_path / "t.tar.gz")
    _raw_archive(path, _manifest({}, format_version=99), [], [])
    with pytest.raises(backup.BackupError, match="новой версией"):
        backup.verify_archive(path)


def test_missing_manifest_and_garbage(tmp_path):
    p1 = str(tmp_path / "n.tar.gz")
    with tarfile.open(p1, "w:gz") as tar:
        ti = tarfile.TarInfo("x")
        ti.size = 1
        tar.addfile(ti, io.BytesIO(b"x"))
    with pytest.raises(backup.BackupError, match="manifest"):
        backup.verify_archive(p1)
    p2 = tmp_path / "g.tar.gz"
    p2.write_bytes(b"not an archive")
    with pytest.raises(backup.BackupError):
        backup.verify_archive(str(p2))


def test_unlisted_file_rejected(tmp_path):
    path = str(tmp_path / "t.tar.gz")
    ti = tarfile.TarInfo("extra.txt")
    ti.size = 1
    _raw_archive(path, _manifest({}), [ti], [b"x"])
    with pytest.raises(backup.BackupError, match="вне manifest"):
        backup.verify_archive(path)


def test_unknown_type_rejected(tmp_path):
    path = str(tmp_path / "t.tar.gz")
    _raw_archive(path, _manifest({}, type="mystery"), [], [])
    with pytest.raises(backup.BackupError, match="тип"):
        backup.verify_archive(path)


def test_rotate(tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "ARCHIVE_DIR", str(tmp_path))
    for i in range(5):
        p = tmp_path / f"vpnbot-awg-{i}.tar.gz"
        p.write_bytes(b"x")
        os.utime(p, (i, i))
    backup.rotate(2)
    assert sorted(os.listdir(tmp_path)) == ["vpnbot-awg-3.tar.gz", "vpnbot-awg-4.tar.gz"]


def test_env_without_token(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("BOT_TOKEN=123:abc\nVPN_HOST=vpn.example.com\n")
    text = backup.env_text(include_token=False)
    assert "123:abc" not in text and "VPN_HOST=vpn.example.com" in text
    assert "123:abc" in backup.env_text(include_token=True)


def test_payment_key_stays_out_of_telegram_backups(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("YOOKASSA_SHOP_ID=100500\nYOOKASSA_SECRET_KEY=live_private\n")
    text = backup.env_text(include_token=False)
    assert "live_private" not in text and "YOOKASSA_SHOP_ID=100500" in text
    assert "live_private" in backup.env_text(include_token=True)


def test_exported_token_is_removed_without_touching_other_keys(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(" export BOT_TOKEN = '123:private'\nBOT_TOKEN_NOTE=preserve\n")
    text = backup.env_text(include_token=False)
    assert "123:private" not in text and "BOT_TOKEN_NOTE=preserve" in text


def test_streaming_member_limit_does_not_read_full_catalog(monkeypatch, tmp_path):
    files = {f"file-{i}": b"x" for i in range(3)}
    members = [tarfile.TarInfo(name) for name in files]
    for member in members:
        member.size = 1
    path = tmp_path / "many.tar.gz"
    _raw_archive(path, _manifest(files), members, list(files.values()))
    monkeypatch.setattr(backup, "MAX_MEMBERS", 2)
    def forbidden_catalog(*args):
        pytest.fail("the full tar catalog must not be loaded before enforcing limits")
    monkeypatch.setattr(tarfile.TarFile, "getmembers", forbidden_catalog)
    with pytest.raises(backup.BackupError, match="много файлов"):
        backup.verify_archive(str(path))


def test_decompressed_stream_and_manifest_limits(monkeypatch, tmp_path):
    path = tmp_path / "large.tar.gz"
    backup.build_archive(str(path), "awg", {"large": b"0" * 100000})
    monkeypatch.setattr(backup, "MAX_STREAM_BYTES", 4096)
    with pytest.raises(backup.BackupError, match="поток"):
        backup.verify_archive(str(path))
    monkeypatch.setattr(backup, "MAX_STREAM_BYTES", 200000)
    monkeypatch.setattr(backup, "MAX_MANIFEST", 10)
    with pytest.raises(backup.BackupError, match="manifest"):
        backup.verify_archive(str(path))


@pytest.mark.parametrize("files", [
    {"directory": b"x", "directory/file": b"y"},
    {"manifest.json/file": b"x"},
    {"./alias": b"x"}, {"a//b": b"x"}, {"C:/outside": b"x"},
])
def test_conflicting_or_noncanonical_paths_fail_before_extraction(tmp_path, files):
    path = tmp_path / "bad.tar.gz"
    members = []
    for name, data in files.items():
        member = tarfile.TarInfo(name)
        member.size = len(data)
        members.append(member)
    _raw_archive(path, _manifest(files), members, list(files.values()))
    out = tmp_path / "out"
    with pytest.raises(backup.BackupError):
        backup.safe_extract(str(path), str(out))
    assert not out.exists()


@pytest.mark.parametrize("links", [
    {"certs/../../outside": "certs/legit.pem"},
    {"certs/live/domain/key.pem": "../../../../outside"},
    {"certs/live/domain/key.pem": "/etc/private.key"},
    {"certs/live/domain/key.pem": "key.pem"},
    {"other/link": "target"},
])
def test_certificate_link_metadata_cannot_escape_directory(tmp_path, links):
    path = tmp_path / "links.tar.gz"
    _raw_archive(path, _manifest({}, links=links), [], [])
    with pytest.raises(backup.BackupError, match="ссылк"):
        backup.verify_archive(str(path))


def test_legacy_certificate_symlink_metadata_is_preserved(tmp_path):
    path = tmp_path / "certs.tar.gz"
    files = {"hy2/certs/archive/domain/privkey1.pem": b"test-private-key"}
    links = {"hy2/certs/live/domain/privkey.pem": "../../archive/domain/privkey1.pem"}
    backup.build_archive(str(path), "full", files, {"links": links})
    assert backup.verify_archive(str(path))["links"] == links


def test_gzip_checksum_is_verified(tmp_path):
    path = tmp_path / "crc.tar.gz"
    backup.build_archive(str(path), "awg", _files())
    raw = bytearray(path.read_bytes())
    raw[-8] ^= 1
    path.write_bytes(raw)
    with pytest.raises(backup.BackupError):
        backup.verify_archive(str(path))


@pytest.mark.parametrize("manifest", [
    _manifest({}, format_version=True),
    _manifest({}) | {"files": {"bad": None}},
    _manifest({}) | {"files": {"../outside": "0" * 64}},
])
def test_invalid_manifest_shape_is_a_backup_error(tmp_path, manifest):
    path = tmp_path / "manifest.tar.gz"
    _raw_archive(path, manifest, [], [])
    with pytest.raises(backup.BackupError):
        backup.verify_archive(str(path))


def test_restore_directories_are_unique_and_private(monkeypatch, tmp_path):
    monkeypatch.setattr(backup, "RESTORE_DIR", str(tmp_path / "restore"))
    first, second = backup.new_restore_dir(), backup.new_restore_dir()
    assert first != second
    assert os.stat(first).st_mode & 0o777 == 0o700
    assert os.stat(second).st_mode & 0o777 == 0o700


def test_builder_rejects_oversized_copy_before_writing(monkeypatch, tmp_path):
    monkeypatch.setattr(backup, "MAX_TOTAL", 10)
    path = tmp_path / "oversized.tar.gz"
    with pytest.raises(backup.BackupError, match="размер"):
        backup.build_archive(str(path), "awg", _files())
    assert not path.exists()

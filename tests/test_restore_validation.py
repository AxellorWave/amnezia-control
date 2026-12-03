import base64
import json
from pathlib import Path
import sqlite3
import uuid
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from app import backup
from app.db import init_db
from app.protocols import xray, hysteria
from app.restore_validation import inspect_restore, trusted_database, validated_awg, validated_settings, validated_certbot


def pair():
    private = X25519PrivateKey.generate()
    return tuple(base64.b64encode(value).decode() for value in (
        private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()),
        private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)))


@pytest.fixture
def legacy_copy(tmp_path):
    private, public = pair()
    client_private, client_public = pair()
    psk = pair()[0]
    awg = (f"[Interface]\nPrivateKey = {private}\nAddress = 10.8.1.0/24\nListenPort = 55424\n"
           f"Jc = 4\nS1 = 12\nS2 = 12\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
           f"PostUp = untrusted hook containing a secret\nDNS = 8.8.8.8\n"
           f"[Peer]\nPublicKey = {client_public}\nPresharedKey = {psk}\nAllowedIPs = 10.8.1.2/32\n")
    xpriv, xpub = xray.x25519()
    xs = {"port": 443, "private_key": xpriv, "public_key": xpub, "sni": "example.com",
          "short_ids": ["ab"], "xhttp": True, "xhttp_port": 8443, "xhttp_path": "/old-path", "api_port": 11111}
    cert, key, pin = hysteria.self_signed("vpn.example.com")
    hs = {"port": 443, "self_signed": True, "pin_sha256": pin, "sni": "vpn.example.com",
          "domain": "vpn.example.com", "obfs": True, "obfs_password": "original-obfs", "stats_secret": "old-stats",
          "stats_port": 11112, "auth_port": 11113}
    snapshot = tmp_path / "snapshot.db"
    with sqlite3.connect(snapshot) as conn:
        init_db(conn)
        conn.execute("INSERT INTO users (chat_id,status,uuid,hy2_pass,sub_token,max_devices) VALUES (10,'approved',?,'original-password','old-subscription',7)", (str(uuid.uuid4()),))
        conn.execute("INSERT INTO users (chat_id,status) VALUES (20,'revoked')")
        conn.execute("INSERT INTO devices (chat_id,name,ip,priv,pub,psk) VALUES (10,'original','10.8.1.2',?,?,?)", (client_private, client_public, psk))
        conn.execute("INSERT INTO route_overrides (key,title,extra_cidrs) VALUES ('custom','Custom','[\"8.8.8.8/32\"]')")
        conn.execute("INSERT INTO broadcasts (id,kind,admin_id,status,options,scheduled_at) VALUES (1,'broadcast',1,'scheduled','{}',9999999999)")
        conn.execute("INSERT INTO bc_items (bc_id,chat_id,message_id,kind) VALUES (1,1,123,'text')")
        conn.execute("INSERT INTO bc_queue (bc_id,chat_id,status) VALUES (1,10,'pending')")
        conn.execute("INSERT INTO conversations (chat_id,direction,summary) VALUES (10,'in','original message')")
        conn.execute("INSERT INTO incidents (kind,started_at,old_ip) VALUES ('ip_blocked',1,'198.51.100.7')")
        conn.execute("INSERT INTO incident_notified (incident_id,chat_id) VALUES (1,10)")
        conn.execute("INSERT INTO block_checks (target,blocked,checked_at,details) VALUES ('198.51.100.7',1,1,'{}')")
        # A legacy archive has no node inventory. Data import must add its own.
        conn.execute("CREATE TRIGGER untrusted_restore_hook AFTER UPDATE ON users BEGIN DELETE FROM devices; END")
    files = {"bot.db": snapshot.read_bytes(), ".env": b"BOT_TOKEN=not-the-current-token\nHOST_DATA_DIR=/old/path\n",
             "awg/awg0.conf": awg.encode(), "awg/wireguard_server_public_key.key": public.encode(),
             "awg/container.json": b'{"port":55424,"name":"untrusted-container-name"}',
             "xray/settings.json": json.dumps(xs).encode(), "hy2/settings.json": json.dumps(hs).encode(),
             "hy2/files/cert.pem": cert, "hy2/files/key.pem": key}
    archive = tmp_path / "full.tar.gz"
    meta = {"protocols": {"awg": {}, "xray": {}, "hy2": {"self_signed": True}}, "token_included": True}
    backup.build_archive(str(archive), "full", files, meta)
    destination = tmp_path / "extracted"
    backup.safe_extract(str(archive), str(destination))
    return files, meta, archive, destination


def test_legacy_plan_and_trusted_schema_preserve_identity(legacy_copy):
    files, meta, archive, directory = legacy_copy
    preview = inspect_restore(directory, kind="full")
    assert preview["protocols"]["users"] == 2
    assert preview["protocols"]["devices"] == 1
    assert preview["ports"] == [("tcp", 443), ("tcp", 8443), ("udp", 443), ("udp", 55424)]
    assert any("PostUp" in message for message in preview["warnings"])
    with trusted_database(directory / "bot.db") as trusted:
        original = sqlite3.connect(directory / "bot.db")
        for table in ("users", "devices", "route_overrides", "conversations", "block_checks"):
            assert [tuple(row) for row in trusted.execute(f"SELECT * FROM {table}")] == original.execute(f"SELECT * FROM {table}").fetchall()
        assert not trusted.execute("SELECT 1 FROM sqlite_master WHERE name='untrusted_restore_hook'").fetchone()
        trusted.execute("UPDATE users SET name='safe' WHERE chat_id=10")
        assert trusted.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
        original.close()
    normalized, peers, removed = validated_awg({name[4:]: raw for name, raw in files.items() if name.startswith("awg/")})
    assert "PostUp" not in normalized and "DNS" not in normalized
    assert "untrusted hook" not in normalized
    xs = validated_settings("xray", files["xray/settings.json"])
    assert xs["api_port"] == xray.API_PORT and xs["xhttp_path"] == "/old-path"
    hs = validated_settings("hy2", files["hy2/settings.json"])
    assert hs["auth_port"] == hysteria.HY2_AUTH_PORT
    assert hs["pin_sha256"] == json.loads(files["hy2/settings.json"])["pin_sha256"]


def _pending_hysteria(monkeypatch, tmp_path, legacy_copy, *, matching=True):
    files, meta, archive, directory = legacy_copy
    preview = inspect_restore(directory, kind='full')
    monkeypatch.setattr(backup, 'PENDING', str(tmp_path / 'pending.json'))
    monkeypatch.setattr(backup, 'RESTORE_DIR', str(tmp_path / 'audit'))
    monkeypatch.setattr(backup, 'ADMIN_IDS', {1})
    backup._write_pending({'dir': str(directory), 'protocols': ['awg', 'xray', 'hy2'],
                           'done': ['awg', 'xray'], 'confirmation': preview['confirmation']})
    settings = validated_settings('hy2', files['hy2/settings.json'])
    if not matching:
        settings['port'] = 449
    current = {'settings.json': json.dumps(settings).encode(),
               'files/config.json': json.dumps(hysteria.build_config(settings)).encode(),
               'files/cert.pem': files['hy2/files/cert.pem'], 'files/key.pem': files['hy2/files/key.pem']}
    monkeypatch.setitem(backup.COLLECTORS, 'hy2', lambda: (current, {}))
    monkeypatch.setattr('app.detect.installed', lambda protocol: protocol == 'hy2')
    monkeypatch.setattr('app.detect.running', lambda protocol: protocol == 'hy2')
    monkeypatch.setattr(hysteria, 'host_path', lambda part: '/owned/' + part)
    monkeypatch.setattr('app.docker_util.inspect', lambda _: {
        'Config': {'Labels': {'vpnbot.proto': 'hy2'}, 'Cmd': ['server', '-c', hysteria.MOUNT + '/config.json']},
        'HostConfig': {'NetworkMode': 'host'}, 'State': {'Running': True},
        'Mounts': [{'Source': '/owned/hy2', 'Destination': hysteria.MOUNT, 'RW': False}]})
    monkeypatch.setattr(backup, 'restore_protocol', lambda *args: pytest.fail('must not reinstall an existing protocol'))


def test_restart_recognizes_completed_hysteria_without_changing_keys(monkeypatch, tmp_path, legacy_copy):
    _pending_hysteria(monkeypatch, tmp_path, legacy_copy)
    sent = AsyncMock(return_value=True)
    monkeypatch.setattr('app.ui.notify', sent)
    asyncio.run(backup.resume_pending(object()))
    asyncio.run(backup.resume_pending(object()))
    assert not Path(backup.PENDING).exists()
    assert sent.await_count == 1
    assert 'идентичность проверена' in sent.call_args.args[2]
    assert 'частично' not in sent.call_args.args[2]


def test_incompatible_installed_protocol_stays_paused_without_restart_spam(monkeypatch, tmp_path, legacy_copy):
    _pending_hysteria(monkeypatch, tmp_path, legacy_copy, matching=False)
    sent = AsyncMock(return_value=True)
    monkeypatch.setattr('app.ui.notify', sent)
    asyncio.run(backup.resume_pending(object()))
    asyncio.run(backup.resume_pending(object()))
    assert json.loads(Path(backup.PENDING).read_text())['paused'] is True
    assert sent.await_count == 1
    assert 'ожидает проверки' in sent.call_args.args[2]
    state = backup.pending_summary()
    with pytest.raises(backup.BackupError):
        backup.close_pending('stale')
    backup.close_pending(state['confirmation'])
    assert not Path(backup.PENDING).exists()
    assert len(list((tmp_path / 'audit').glob('closed-journal-*.json'))) == 1


def test_failed_pending_notification_is_retried_on_next_start(monkeypatch, tmp_path, legacy_copy):
    _pending_hysteria(monkeypatch, tmp_path, legacy_copy, matching=False)
    sent = AsyncMock(side_effect=[False, True])
    monkeypatch.setattr('app.ui.notify', sent)
    for _ in range(3):
        asyncio.run(backup.resume_pending(object()))
    assert sent.await_count == 2


def test_modified_staging_cannot_reuse_confirmation(legacy_copy):
    _, _, _, directory = legacy_copy
    inspect_restore(directory)
    (directory / "awg/awg0.conf").write_bytes(b"changed after preview")
    with pytest.raises(backup.BackupError, match="хеш"):
        inspect_restore(directory)


def test_full_restore_saves_previous_database_and_preserves_old_records(legacy_copy, tmp_path, monkeypatch):
    from app import db as dbm
    _, _, _, directory = legacy_copy
    target = sqlite3.connect(tmp_path / "current.db")
    target.row_factory = sqlite3.Row
    init_db(target)
    with target:
        target.execute("INSERT INTO users (chat_id,status) VALUES (999,'pending')")
    from app.inventory import Inventory
    inventory = Inventory(target)
    node_id = inventory.add_foreign_node("Keep existing foreign node")
    inventory.assign_endpoint(node_id, "exit", "8.8.8.8", reason="test deployment")
    monkeypatch.setattr(dbm, "db", target)
    monkeypatch.setattr(backup, "PENDING", str(tmp_path / "restore_pending.json"))
    monkeypatch.setattr(backup.detect, "installed", lambda pid: False)
    restored = []
    monkeypatch.setattr(backup, "restore_protocol", lambda pid, *args: restored.append(pid))
    plan = inspect_restore(directory)
    with pytest.raises(backup.BackupError, match="изменилась"):
        backup.restore("full", str(directory), lambda message: None, confirmation="outdated")
    assert target.execute("SELECT chat_id FROM users").fetchall()[0][0] == 999
    assert backup.restore("full", str(directory), lambda message: None, confirmation=plan["confirmation"]) == ["awg", "xray", "hy2"]
    user = target.execute("SELECT * FROM users WHERE chat_id=10").fetchone()
    assert (user["hy2_pass"], user["sub_token"], user["max_devices"]) == ("original-password", "old-subscription", 7)
    assert target.execute("SELECT status FROM users WHERE chat_id=20").fetchone()[0] == "revoked"
    assert not target.execute("SELECT 1 FROM sqlite_master WHERE name='untrusted_restore_hook'").fetchone()
    assert inventory.endpoint(node_id, "exit")["address"] == "8.8.8.8"
    assert target.execute("SELECT status FROM broadcasts WHERE id=1").fetchone()[0] == "draft"
    assert target.execute("SELECT closed_at FROM incidents WHERE id=1").fetchone()[0] is not None
    assert target.execute("SELECT summary FROM conversations").fetchone()[0] == "original message"
    assert target.execute("SELECT blocked FROM block_checks").fetchone()[0] == 1
    snapshots = list(directory.parent.glob("before-restore-*.db"))
    assert len(snapshots) == 1 and snapshots[0].stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(snapshots[0]) as previous:
        assert previous.execute("SELECT chat_id FROM users").fetchall() == [(999,)]
    assert not Path(backup.PENDING).exists()
    target.close()


def test_full_restore_conflicts_with_any_installed_protocol(legacy_copy, monkeypatch):
    monkeypatch.setattr(backup.detect, "installed", lambda pid: pid == "hy2")
    assert backup.conflicts({"type": "full", "protocols": {"awg": {}}}) == ["hy2"]


def test_certbot_renewal_uses_fixed_paths_and_excludes_hooks():
    account = "a" * 32
    root = f"certs/accounts/acme-v02.api.letsencrypt.org/directory/{account}/"
    files = {
        "certs/renewal/vpn.example.com.conf": (
            "archive_dir = /host/private/path\n[renewalparams]\n"
            f"account = {account}\nserver = https://acme-v02.api.letsencrypt.org/directory\n"
            "authenticator = standalone\nrenew_hook = dangerous archived command\n").encode(),
        root + "private_key.json": b'{"kty":"RSA","private":"account-identity"}',
        root + "regr.json": b'{"uri":"https://acme-v02.api.letsencrypt.org/acme/acct/123"}',
        root + "meta.json": b'{}',
        "certs/archive/vpn.example.com/fullchain1.pem": b"original certificate bytes",
        "certs/renewal-hooks/deploy/evil.sh": b"dangerous archived command",
    }
    output = validated_certbot(files, "vpn.example.com")
    text = output["certs/renewal/vpn.example.com.conf"].decode()
    assert "/host/private/path" not in text and "hook" not in text
    assert "cert = /etc/letsencrypt/live/vpn.example.com/cert.pem" in text
    assert output[root + "private_key.json"] == files[root + "private_key.json"]
    assert "certs/renewal-hooks/deploy/evil.sh" not in output
    files[root + "regr.json"] = b'{"uri":"https://untrusted.example/acme/acct/123"}'
    with pytest.raises(backup.BackupError):
        validated_certbot(files, "vpn.example.com")


def test_backup_callbacks_and_uploads_require_private_admin_chat():
    from app.handlers import backup_admin as handlers
    async def scenario():
        callbacks = (handlers.cb_backup, handlers.cb_backup_full, handlers.cb_restore_start,
                     handlers.cb_restore_go, handlers.cb_reconcile)
        for user, chat, chat_type in ((2, 2, "private"), (1, -100, "group"), (1, 2, "private")):
            for callback in callbacks:
                event = SimpleNamespace(from_user=SimpleNamespace(id=user),
                    message=SimpleNamespace(chat=SimpleNamespace(id=chat, type=chat_type)), answer=AsyncMock())
                await callback(event)
                assert event.answer.call_args.kwargs["show_alert"]
            message = SimpleNamespace(from_user=SimpleNamespace(id=user), chat=SimpleNamespace(id=chat, type=chat_type))
            state, bot = AsyncMock(), AsyncMock()
            await handlers.restore_file(message, state, bot)
            state.clear.assert_awaited_once()
            bot.download.assert_not_awaited()
    asyncio.run(scenario())


@pytest.mark.parametrize("change", ["certificate_pin", "client_psk", "image", "unknown_table"])
def test_incompatible_copy_rejected_before_restore(legacy_copy, tmp_path, change, caplog):
    files, meta, _, _ = legacy_copy
    if change == "certificate_pin":
        settings = json.loads(files["hy2/settings.json"])
        settings["pin_sha256"] = "0" * 64
        files["hy2/settings.json"] = json.dumps(settings).encode()
    elif change == "client_psk":
        files["awg/awg0.conf"] = files["awg/awg0.conf"].replace(b"AllowedIPs = 10.8.1.2/32", b"AllowedIPs = 10.8.1.3/32")
    elif change == "image":
        settings = json.loads(files["xray/settings.json"])
        settings["image"] = "untrusted/image:secret-key-value"
        files["xray/settings.json"] = json.dumps(settings).encode()
    else:
        path = tmp_path / "unknown.db"
        path.write_bytes(files["bot.db"])
        with sqlite3.connect(path) as conn:
            conn.execute("CREATE TABLE unsupported (value TEXT)")
        files["bot.db"] = path.read_bytes()
    archive = tmp_path / "invalid.tar.gz"
    backup.build_archive(str(archive), "full", files, meta)
    destination = tmp_path / "invalid"
    backup.safe_extract(str(archive), str(destination))
    with pytest.raises(backup.BackupError) as error:
        inspect_restore(destination)
    assert "secret-key-value" not in str(error.value) + caplog.text

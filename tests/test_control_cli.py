import sqlite3

import pytest

from app import control_cli
from app.inventory import Inventory, migrate as migrate_inventory
from app.node_reports import migrate as migrate_reports
from app.ssh import migrate as migrate_ssh


@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "bot.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE protocols (id TEXT, origin TEXT, container TEXT)")
    conn.execute("CREATE TABLE users (id INTEGER)")
    conn.execute("CREATE TABLE devices (id INTEGER)")
    migrate_inventory(conn)
    migrate_ssh(conn)
    migrate_reports(conn)
    conn.commit()
    monkeypatch.setenv("DB_PATH", str(path))
    monkeypatch.setattr("app.controller_migration.standby", lambda *a: False)
    yield conn
    conn.close()


def test_status_lists_counts_addresses_and_stale_agent(database):
    conn = database
    conn.executemany("INSERT INTO users VALUES (?)", [(1,), (2,)])
    conn.execute("INSERT INTO devices VALUES (1)")
    conn.execute("INSERT INTO protocols VALUES ('xray','bot','vpnbot-xray')")
    conn.execute("INSERT INTO ssh_hosts VALUES ('local','31.76.0.1',22,'root',1,NULL,NULL,NULL)")
    node = Inventory(conn).add_foreign_node("Germany")
    conn.executemany("INSERT INTO node_endpoints (node_id,role,address,state,updated_at) VALUES (?,?,?,'ready',1)",
                     [(node, "exit", "150.0.0.3"), (node, "link_a", "150.0.0.1")])
    conn.execute("INSERT INTO node_reports VALUES (?,1,'h','[]','{}',1000)", (node,))
    conn.commit()
    lines = control_cli.status(now=1000 + 600)
    text = "\n".join(lines)
    assert "Режим: рабочий" in text
    assert "Пользователи: 2, устройства: 1" in text
    assert "Протоколы: xray" in text
    assert "IP этого сервера для управления: 31.76.0.1" in text
    assert "«Germany»: EXIT 150.0.0.3, LINK-A 150.0.0.1" in text
    assert "10 мин назад" in text and "нет свежих отчётов" in text


def test_status_without_foreign_reports(database):
    node = Inventory(database).add_foreign_node("Germany")
    database.commit()
    assert any("агент ещё не присылал" in line for line in control_cli.status())
    assert node


def test_backup_refuses_telegram_in_standby(monkeypatch):
    monkeypatch.setattr("app.backup.create_backup", lambda kind: "/data/backups/archives/x.tar.gz")
    monkeypatch.setattr("app.controller_migration.standby", lambda *a: True)
    assert control_cli.backup() == {"path": "/data/backups/archives/x.tar.gz"}
    with pytest.raises(SystemExit):
        control_cli.backup(send=True)


class FakeArchive:
    TITLES = {"awg": "AmneziaWG", "xray": "XRay"}

    class BackupError(Exception):
        pass

    def __init__(self, root, kind="full", busy=(), broken=False):
        self.root, self.kind, self.busy, self.broken, self.calls = root, kind, list(busy), broken, []

    def new_restore_dir(self):
        path = self.root / "restore-1"
        path.mkdir()
        return str(path)

    def safe_extract(self, archive, dest):
        if self.broken:
            raise self.BackupError("повреждён архив")
        return {"type": self.kind}

    def conflicts(self, manifest):
        return self.busy

    def describe(self, manifest, data):
        return "<p><b>Пользователи:</b> 13</p><p>Устройства: 22</p>"

    def restore(self, kind, data, progress, confirmation=None):
        progress("Восстановление: AmneziaWG")
        self.calls.append((kind, confirmation))
        return ["awg", "xray"]


def _restore(monkeypatch, tmp_path, fake, answer):
    import app
    import app.restore_validation as validation
    from app import control_cli
    monkeypatch.setattr(app, "backup", fake, raising=False)
    monkeypatch.setitem(__import__("sys").modules, "app.backup", fake)
    monkeypatch.setattr(validation, "inspect_restore", lambda data: {"confirmation": "c1", "warnings": ["старая версия"]})
    source = tmp_path / "copy.tar.gz"
    source.write_bytes(b"x")
    return control_cli.restore(str(source), answer=lambda prompt: answer)


def test_restore_file_confirms_and_restores(monkeypatch, tmp_path, capsys):
    fake = FakeArchive(tmp_path)
    assert _restore(monkeypatch, tmp_path, fake, "ДА") == 0
    out = capsys.readouterr().out
    assert "Пользователи: 13" in out and "<b>" not in out and "! старая версия" in out
    assert fake.calls == [("full", "c1")]
    assert (tmp_path / "restore-1").exists()  # kept for resume after a restart


def test_restore_file_changes_nothing_without_consent_or_when_unsuitable(monkeypatch, tmp_path, capsys):
    for fake, answer, message in ((FakeArchive(tmp_path), "нет", "Отменено"),
                                  (FakeArchive(tmp_path, kind="awg"), "ДА", "Нужна полная копия"),
                                  (FakeArchive(tmp_path, busy=["awg"]), "ДА", "Уже установлено: AmneziaWG"),
                                  (FakeArchive(tmp_path, broken=True), "ДА", "повреждён архив")):
        assert _restore(monkeypatch, tmp_path, fake, answer) == 1
        assert message in capsys.readouterr().out
        assert fake.calls == [] and not (tmp_path / "restore-1").exists()

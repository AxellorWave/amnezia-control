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

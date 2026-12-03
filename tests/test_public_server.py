import sqlite3

from app import geo
from app.db import init_db
from app.inventory import Inventory


def test_public_location_uses_exit_and_keeps_link_addresses_private():
    conn = sqlite3.connect(":memory:")
    init_db(conn)
    node = Inventory(conn).add_foreign_node("Foreign")
    for role, address in (("exit", "8.8.8.8"), ("link_a", "8.8.4.4"), ("link_b", "1.1.1.1")):
        Inventory(conn).assign_endpoint(node, role, address, reason="fixture")
    conn.execute("INSERT INTO gateway_state VALUES (1,?,?,?,0)", (node, "fixture", "{}"))
    label, value = geo.public_server_row(conn)
    assert "Зарубежный выход" in label
    assert "🇩🇪 Германия" in value and "8.8.8.8" in value
    assert "8.8.4.4" not in value and "1.1.1.1" not in value
    conn.close()


def test_legacy_location_remains_available_without_foreign_gateway(monkeypatch):
    conn = sqlite3.connect(":memory:")
    init_db(conn)
    monkeypatch.setattr(geo, "server_location_html", lambda: "Legacy location")
    label, value = geo.public_server_row(conn)
    assert "Сервер" in label and value == "Legacy location"
    conn.close()


def test_fresh_vless_only_installation_shows_exit_without_legacy_gateway():
    from app.vless_links import migrate
    conn = sqlite3.connect(':memory:')
    init_db(conn)
    migrate(conn)
    node = Inventory(conn).add_foreign_node('Foreign')
    Inventory(conn).assign_endpoint(node, 'exit', '8.8.8.8', reason='fixture')
    conn.execute("INSERT INTO vless_gateways VALUES (?,?,'{}','active',0,0)", (node, 'identity'))
    assert not conn.execute('SELECT 1 FROM gateway_state').fetchone()
    label, value = geo.public_server_row(conn)
    assert 'Зарубежный выход' in label and '8.8.8.8' in value
    conn.close()

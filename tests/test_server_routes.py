import json
import ipaddress
import sqlite3

import pytest

from app import server_routes as routes


def test_strict_files_normalize_and_never_truncate(monkeypatch):
    assert routes.parse_ip_file(b"8.8.8.9/24 # comment\n8.8.8.0/24\n") == ["8.8.8.0/24"]
    for raw in (b"", b"# empty", b"example.com", b"broken", b"192.168.1.0/24", b"::/0", b"0.0.0.0/0", b"8.0.0.0/5"):
        with pytest.raises(routes.PolicyError):
            routes.parse_ip_file(raw)
    monkeypatch.setattr(routes, "MAX_NETWORKS", 1)
    with pytest.raises(routes.PolicyError, match="too_many"):
        routes.parse_ip_file(b"8.8.8.8\n1.1.1.1")


def test_source_failure_keeps_last_valid_routes_and_provenance():
    conn = sqlite3.connect(":memory:")
    catalog = {"service": {"sources": [("cidr", "https://example.com/ips")], "extra_cidrs": ["1.1.1.1"]}}
    assert routes.record_source(conn, "service", "https://example.com/ips", raw=b"8.8.8.0/24", clock=lambda: 1)
    previous = routes.build_preview(conn, catalog, ["service"])
    for raw in (b"", b"broken", b"::/0"):
        assert not routes.record_source(conn, "service", "https://example.com/ips", raw=raw, clock=lambda: 2)
        preview = routes.build_preview(conn, catalog, ["service"])
        assert preview["policy"] == previous["policy"]
        assert preview["warnings"][0]["state"] == "stale"
        assert any(origin["source"] == "manual" and origin["networks"] == ["1.1.1.1/32"] for origin in preview["origins"])
    identifier, digest = routes.save_draft(conn, preview)
    row = conn.execute("SELECT state,policy,digest FROM server_route_versions WHERE id=?", (identifier,)).fetchone()
    assert row[0] == "draft" and row[2] == digest
    assert json.loads(row[1]) == previous["policy"]
    assert conn.execute("SELECT current_version FROM server_route_settings").fetchone()[0] is None


def test_direct_exceptions_and_empty_groups_are_visible():
    conn = sqlite3.connect(":memory:")
    catalog = {"group": {"cidrs": ["8.8.0.0/16"], "excluded_cidrs": ["8.8.8.0/24"]}}
    preview = routes.build_preview(conn, catalog, ["group"], manual_direct=["8.8.9.9"])
    assert preview["conflicts"]
    assert "8.8.8.0/24" not in preview["policy"]["foreign"]
    assert all(ipaddress.ip_address("8.8.8.8") not in ipaddress.ip_network(value)
               for value in preview["policy"]["foreign"])
    with pytest.raises(routes.PolicyError, match="no_ipv4"):
        routes.build_preview(conn, {"empty": {"domains": ["example.com"]}}, ["empty"])


def test_upstream_mixed_ranges_keep_public_portions_and_report_exclusions():
    values, ignored, excluded = routes.parse_source_file(b'126.0.0.0/7\n8.8.8.0/24\n2001:4860::/32\n')
    assert values == ['8.8.8.0/24', '126.0.0.0/8']
    assert ignored == 1 and '127.0.0.0/8' in excluded
    with pytest.raises(routes.PolicyError):
        routes.parse_ip_file(b'126.0.0.0/7')
    conn = sqlite3.connect(':memory:')
    assert routes.record_source(conn, 'mixed', 'https://example.com/ip', raw=b'126.0.0.0/7\n::1')
    assert tuple(conn.execute('SELECT ignored_ipv6,excluded FROM server_route_source_filters').fetchone()) == (1, '["127.0.0.0/8"]')
    for raw in (b'0.0.0.0/0', b'127.0.0.0/8', b'<html>error</html>'):
        assert not routes.record_source(conn, 'mixed', 'https://example.com/ip', raw=raw)
        assert json.loads(conn.execute('SELECT networks FROM server_route_sources').fetchone()[0]) == ['126.0.0.0/8']

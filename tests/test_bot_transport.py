import asyncio
import socket
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from app import bot_transport as transport


def test_bot_socket_mark_and_no_direct_retry_on_permission_failure(monkeypatch):
    sock = Mock()
    factory = Mock(return_value=sock)
    monkeypatch.setattr(transport.socket, "socket", factory)
    info = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("1.1.1.1", 443))
    assert transport.marked_socket(info) is sock
    sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_MARK, transport.BOT_MARK)
    sock.setsockopt.side_effect = PermissionError("mark unavailable")
    with pytest.raises(PermissionError):
        transport.marked_socket(info)
    assert factory.call_count == 2
    sock.close.assert_called_once()


def test_aiogram_connector_uses_marked_socket_and_retains_tls(monkeypatch, tmp_path):
    async def scenario():
        monkeypatch.setenv("BOT_EGRESS_MARK", str(transport.BOT_MARK))
        ready = tmp_path / "ready.json"
        ready.write_text(json.dumps({"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "mark": transport.BOT_MARK, "guarded": True}))
        monkeypatch.setenv("BOT_EGRESS_READY_FILE", str(ready))
        session = transport.create_session()
        try:
            client = await session.create_session()
            assert client.connector._socket_factory is transport.marked_socket
            assert client.connector.family == socket.AF_INET
            assert session._connector_init["ssl"].check_hostname
            assert session._connector_init["ttl_dns_cache"] == 60
        finally:
            await session.close()
        monkeypatch.delenv("BOT_EGRESS_MARK")
        direct = transport.create_session()
        assert "socket_factory" not in direct._connector_init
        await direct.close()
    asyncio.run(scenario())


def test_bot_refuses_to_start_with_missing_or_previous_boot_guard(monkeypatch, tmp_path):
    monkeypatch.setenv("BOT_EGRESS_MARK", str(transport.BOT_MARK))
    monkeypatch.delenv("BOT_EGRESS_READY_FILE", raising=False)
    with pytest.raises(RuntimeError, match="guard"):
        transport.create_session()
    ready = tmp_path / "stale.json"
    ready.write_text(json.dumps({"boot_id": "previous-boot", "mark": transport.BOT_MARK, "guarded": True}))
    monkeypatch.setenv("BOT_EGRESS_READY_FILE", str(ready))
    with pytest.raises(RuntimeError, match="guard"):
        transport.create_session()

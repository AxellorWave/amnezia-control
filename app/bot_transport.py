"""Mark only Bot API sockets for the controller's managed foreign route."""
import os
import socket
import json
from pathlib import Path

from aiogram.client.session.aiohttp import AiohttpSession


BOT_MARK = 44050


def marked_socket(address_info):
    family, kind, protocol = address_info[:3]
    sock = socket.socket(family, kind, protocol)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, BOT_MARK)
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise  # Never retry with an unmarked/direct socket.


def create_session():
    mark = int(os.getenv("BOT_EGRESS_MARK", "0"))
    if mark not in (0, BOT_MARK):
        raise ValueError("unsupported Bot API routing mark")
    session = AiohttpSession()
    if mark:
        path = os.getenv("BOT_EGRESS_READY_FILE")
        if not path:
            raise RuntimeError("managed Bot API routing requires a current-boot guard acknowledgement")
        ready = json.loads(Path(path).read_text())
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if ready != {"boot_id": boot, "mark": BOT_MARK, "guarded": True}:
            raise RuntimeError("Bot API routing guard is not confirmed for this boot")
        # aiogram owns ClientSession lifecycle. Its connector options are tested
        # against the constrained dependency range; aiohttp owns socket creation.
        session._connector_init.update(socket_factory=marked_socket, family=socket.AF_INET, ttl_dns_cache=60)
    return session

"""Take over a foreign node whose previous controller is lost.

The administrator's SSH access (root or sudo) is the authority: the current
executor source runs once over that connection, shows what the previous
controller left on the node and, after confirmation, frees the node for a
normal bootstrap. Other projects on the node are never part of the list.
"""
import asyncio
import uuid

from .node_setup import SetupError, remote_call
from .remote_node import VERSION
from .ssh import HostTrust, Target, connect


class ReleaseDeclined(Exception):
    pass


async def _release(target, trusted_key, credentials, node_id, confirm, rpc=remote_call):
    async with connect(target, trusted_key, credentials) as connection:
        probe = await rpc(connection, {"operation": "probe"}, bootstrap=True)
        sudo = probe["uid"] != 0
        password = credentials.get("sudo_password")
        if sudo:
            probe = await rpc(connection, {"operation": "probe"}, bootstrap=True, sudo=True, password=password)
        if probe["uid"] != 0:
            raise SetupError("root_privileges_required")
        previous = probe.get("managed_node")
        if previous in (None, node_id):
            return None
        if previous == "local":
            # The node is itself a controller host; never dismantle it from here.
            raise SetupError("node_identity_mismatch")
        fence = probe.get("managed_fence", 0)
        if type(fence) is not int:
            raise SetupError("node_identity_mismatch")

        def request(operation, payload):
            return {"version": VERSION, "node_id": str(uuid.UUID(previous)), "operation_id": str(uuid.uuid4()),
                    "fence": fence + 1, "operation": operation, "payload": payload}
        plan = await rpc(connection, request("purge_preview", {}), bootstrap=True, sudo=sudo, password=password)
        if not confirm(plan):
            raise ReleaseDeclined()
        result = await rpc(connection, request("release", {"token": plan["token"]}),
                           bootstrap=True, sudo=sudo, password=password)
        if not result.get("complete"):
            raise SetupError("node_operation_failed")
        return result


def release_previous(conn, node_id, credentials, confirm, rpc=remote_call):
    """None when the node has no other controller; the release result otherwise."""
    host = HostTrust(conn).get(node_id)
    if not host or not host["trusted_key"]:
        raise SetupError("node_identity_mismatch")
    target = Target(host["address"], host["port"], host["username"])
    return asyncio.run(_release(target, host["trusted_key"], credentials, node_id, confirm, rpc))

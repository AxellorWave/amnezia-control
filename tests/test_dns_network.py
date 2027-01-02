"""The DNS redirect and proxy in a private privileged container."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from app import remote_node


class Capture:
    def __init__(self):
        self.scripts = []

    def run(self, argv, *, data=None, **kwargs):
        if argv[:3] == ["ip", "-j", "address"]:
            return json.dumps([{"addr_info": [{"family": "inet", "local": "203.0.113.5"}]}])
        if argv[:2] == ["nft", "-j"]:
            return None
        if data:
            self.scripts.append(data.decode())
        return ""


@pytest.mark.skipif(os.getenv("RUN_NETWORK_TESTS") != "1", reason="isolated DNS network test is opt-in")
def test_redirected_host_dns_is_answered_from_the_resolver_address(tmp_path):
    fixture = "ac-egress-fixture:test"
    subprocess.run(["docker", "build", "-t", fixture, str(Path(__file__).parent / "fixtures/egress")],
                   check=True, capture_output=True, timeout=600)
    capture = Capture()
    node = remote_node.Node(prefix=tmp_path / "root", runner=capture, source=b"x")
    # The resolver itself is a foreign address: its queries are marked before the redirect.
    (tmp_path / "policy.nft").write_text(node._user_policy_script(
        {"foreign": ["8.8.8.0/24"], "direct": []}, {"link_a": {"local": "10.253.240.1"}}))
    node._dns_redirect(True)
    (tmp_path / "dns.nft").write_text(capture.scripts[-1])
    shutil.copy(remote_node.__file__, tmp_path / "helper.py")
    fixtures = Path(__file__).parent / "fixtures/dns"
    for name in ("stub_upstream.py", "client.py"):
        shutil.copy(fixtures / name, tmp_path / name)
    script = """set -e
nft -f /n/policy.nft
nft -f /n/dns.nft
mkdir -p /var/lib/amnezia-control/node
echo '{"domains":["youtube.com"],"upstream":["127.0.0.2"]}' > /var/lib/amnezia-control/node/dns-domains.json
python3 /n/stub_upstream.py &
python3 /n/helper.py --dns-proxy &
sleep 1
python3 /n/client.py www.youtube.com vk.com
nft list set inet ac_user_routes foreign_dns4
"""
    result = subprocess.run(["docker", "run", "--rm", "--privileged", "-v", str(tmp_path) + ":/n:ro",
                             "--entrypoint", "sh", fixture, "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    answers = json.loads(lines[0])
    assert answers == {"www.youtube.com": [["142.250.9.9", 60]], "vk.com": [["142.250.9.9", 60]]}
    assert "142.250.9.9 timeout 1h" in result.stdout


@pytest.mark.skipif(os.getenv("RUN_NETWORK_TESTS") != "1", reason="isolated DNS network test is opt-in")
def test_direct_addresses_leave_locally_and_shared_ones_abroad(tmp_path):
    fixture = "ac-egress-fixture:test"
    subprocess.run(["docker", "build", "-t", fixture, str(Path(__file__).parent / "fixtures/egress")],
                   check=True, capture_output=True, timeout=600)
    node = remote_node.Node(prefix=tmp_path / "root", runner=Capture(), source=b"x")
    (tmp_path / "policy.nft").write_text(node._user_policy_script(
        {"foreign": ["142.250.0.0/15"], "direct": []}, {"link_a": {"local": "10.253.240.1"}}))
    (tmp_path / "probe.py").write_text("""import json, pathlib, socket, subprocess
def count(): return [int(pathlib.Path(f"/sys/class/net/{name}/statistics/tx_packets").read_text()) for name in ("wan0", "ac-vless-a")]
def send(sock):
    before = count(); sock.send(b"x"); return [b - a for a, b in zip(before, count())]
def udp(address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sock.connect((address, 443)); return sock
direct = udp("142.250.1.1")
result = {"direct": send(direct), "shared": send(udp("142.250.1.2")), "listed": send(udp("142.250.1.3")), "other": send(udp("87.240.1.1"))}
subprocess.run(["nft", "flush", "set", "inet", "ac_user_routes", "direct_dns4"], check=True)
result["kept"] = send(direct)
result["new"] = send(udp("142.250.1.1"))
print(json.dumps(result))
""")
    script = """set -e
for name in wan0 ac-vless-a; do ip link add $name type dummy; ip link set $name arp off up; done
ip address add 203.0.113.5/24 dev wan0
ip address add 10.253.240.1/30 dev ac-vless-a
ip route replace default dev wan0
ip route add default dev ac-vless-a table 44050
ip rule add priority 1051 fwmark 44051 lookup 44050
nft -f /n/policy.nft
nft add element inet ac_user_routes direct_dns4 '{ 142.250.1.1 timeout 1h, 142.250.1.2 timeout 1h }'
nft add element inet ac_user_routes foreign_dns4 '{ 142.250.1.2 timeout 1h }'
python3 /n/probe.py
"""
    result = subprocess.run(["docker", "run", "--rm", "--privileged", "--network", "none", "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
                             "-v", str(tmp_path) + ":/n:ro", "--entrypoint", "sh", fixture, "-c", script],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    local, abroad = [1, 0], [0, 1]
    assert json.loads(result.stdout) == {"direct": local, "shared": abroad, "listed": abroad, "other": local,
                                         "kept": local, "new": abroad}

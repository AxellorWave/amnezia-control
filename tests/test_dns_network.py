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

"""Real kernel policy routing/NAT in isolated containers, with no host rules."""
import json
import os
from pathlib import Path
import subprocess
import uuid

import pytest

from app.remote_node import STATE, canonical, digest
from app.tunnels import create_pair


@pytest.mark.skipif(os.getenv("RUN_NETWORK_TESTS") != "1", reason="isolated kernel network test is opt-in")
def test_guarded_egress_and_distinct_transport_sources(tmp_path):
    def docker(*args, check=True):
        result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=180)
        if check:
            assert result.returncode == 0, result.stderr
        return result.stdout.strip() if check else result
    image = "ac-egress-fixture:test"
    docker("build", "-t", image, str(Path(__file__).parent / "fixtures/egress"))
    tag = "ac-egress-" + uuid.uuid4().hex[:10]
    names = [tag + suffix for suffix in ("-ru", "-de", "-target", "-client")]
    networks = [tag + "-public"]
    ru, de, target, client = names
    policy = {"exit": "8.8.8.8", "link_a": "8.8.4.4", "link_b": "1.1.1.1", "active": "link_a"}
    try:
        for network in networks:
            # Internal bridge mode drops routed addresses outside its own CIDR,
            # including our synthetic decrypted /30. Disable masquerading so
            # only the application's SNAT can produce the expected EXIT.
            docker("network", "create", "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", network)
        for name in (de, target):
            docker("run", "-d", "--name", name, "--network", networks[0], "--privileged", image)
        foreign_pid = json.loads(docker("inspect", de))[0]["State"]["Pid"]
        docker("run", "-d", "--name", client, "--network", "none", "--privileged", image)
        client_pid = json.loads(docker("inspect", client))[0]["State"]["Pid"]
        # The mount names only the other test container's namespace. All link
        # creation happens inside these namespaces, never the host namespace.
        docker("run", "-d", "--name", ru, "--network", networks[0], "--privileged",
               "-v", f"/proc/{foreign_pid}/ns/net:/run/netns/foreign:ro",
               "-v", f"/proc/{client_pid}/ns/net:/run/netns/client:ro", image)
        public = {name: json.loads(docker("inspect", name))[0]["NetworkSettings"]["Networks"][networks[0]]["IPAddress"] for name in (ru,de,target)}
        docker("exec", ru, "ip", "link", "add", "user-in", "type", "veth", "peer", "name", "user-out")
        docker("exec", ru, "ip", "link", "set", "user-out", "netns", "client")
        for name, dev, suffix in ((ru, "user-in", 1), (client, "user-out", 2)):
            docker("exec", name, "ip", "address", "add", f"10.9.0.{suffix}/24", "dev", dev)
            docker("exec", name, "ip", "link", "set", dev, "up")
            docker("exec", name, "ip", "-6", "address", "add", f"fd42:1::{suffix}/64", "dev", dev, "nodad")
        docker("exec", client, "ip", "route", "add", "default", "via", "10.9.0.1")
        docker("exec", client, "ip", "-6", "route", "add", "default", "via", "fd42:1::1")
        docker("exec", ru, "sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        docker("exec", ru, "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", "10.9.0.0/24", "-o", "eth0", "-j", "MASQUERADE")
        # A local test receiver stands in for the provider gateway. A marked
        # default route must not send synthetic public sources to the host.
        docker("exec", de, "ip", "route", "replace", "default", "via", public[target], "dev", "eth0")
        for index, role in enumerate(("link_a", "link_b"), 1):
            dev = "ac-" + role.replace("_", "-")
            peer = "peer-" + str(index)
            docker("exec", ru, "ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
            docker("exec", ru, "ip", "link", "set", peer, "netns", "foreign")
            docker("exec", de, "ip", "link", "set", peer, "name", dev)
            for name in (ru, de):
                private = "10.252.0." + str((index - 1) * 4 + (1 if name == ru else 2)) + "/30"
                docker("exec", name, "ip", "address", "add", private, "dev", dev)
                docker("exec", name, "ip", "link", "set", dev, "up")
        for name, suffix in ((ru, 2), (de, 1)):
            docker("exec", name, "ip", "-6", "address", "add", f"fd42:2::{suffix}/64", "dev", "ac-link-a", "nodad")
        docker("exec", de, "ip", "-6", "route", "add", "fd42:1::/64", "via", "fd42:2::2")
        # Both freshly activated veth hops may still be initializing IPv6
        # neighbors/link-local addresses on a fast runner. Require a working
        # baseline within a bounded window before testing policy denial.
        baseline = docker("exec", client, "ping", "-6", "-c", "5", "-w", "10", "fd42:2::1", check=False)
        if baseline.returncode:
            diagnostics = {name: {"addresses": docker("exec", name, "ip", "-6", "address"),
                                  "routes": docker("exec", name, "ip", "-6", "route"),
                                  "neighbors": docker("exec", name, "ip", "-6", "neighbor")}
                           for name in (client, ru, de)}
            pytest.fail(f"IPv6 baseline unavailable: {baseline.stdout} {baseline.stderr}; {diagnostics}")
        for address in (policy["exit"], policy["link_a"], policy["link_b"]):
            docker("exec", de, "ip", "address", "add", address + "/32", "dev", "eth0")
        for name in (ru, de):
            docker("exec", name, "mkdir", "-p", STATE + "/links")
            docker("cp", str(Path(__file__).parents[1] / "app/remote_node.py"), name + ":/tmp/helper.py")
            for index, role in enumerate(("link_a", "link_b")):
                pair = create_pair(policy[role], subnet=f"10.252.0.{index * 4}/30", port=51821 + index, mark=44001 + index)
                config = tmp_path / (name + role + ".conf")
                config.write_text(pair["ru" if name == ru else "foreign"])
                config.chmod(0o600)
                docker("cp", str(config), name + ":" + STATE + "/links/ac-" + role.replace("_", "-") + ".conf")
            saved = tmp_path / (name + ".json")
            saved.write_bytes(canonical({"node_id": "local" if name == ru else str(uuid.uuid4()), "policy": policy}))
            docker("cp", str(saved), name + ":" + STATE + "/bot-egress.json")
        docker("exec", target, "ip", "route", "add", "8.8.8.8/32", "via", public[de])
        # A reply proves the destination observed EXIT, not a Docker or LINK IP.
        docker("exec", target, "iptables", "-A", "INPUT", "-p", "icmp", "--icmp-type", "echo-request", "!", "-s", policy["exit"], "-j", "DROP")
        for name, mode in ((de, "foreign"), (ru, "local")):
            docker("exec", name, "python3", "/tmp/helper.py", "--egress-routes", mode)
        # Ethernet substitutes for each decrypted point-to-point TUN here.
        # Deliver its nonlocal destination to the foreign router's MAC.
        for dev in ("ac-link-a", "ac-link-b"):
            mac = json.loads(docker("exec", de, "ip", "-j", "link", "show", "dev", dev))[0]["address"]
            docker("exec", ru, "ip", "neigh", "replace", public[target], "lladdr", mac, "nud", "permanent", "dev", dev)
        def ping(destination, *, marked=True):
            args = ["exec", ru, "ping", "-c", "1", "-W", "1"]
            if marked:
                args += ["-m", "44050"]
            return docker(*args, destination, check=False)
        initial = ping(public[target])
        if initial.returncode:
            diagnostics = {name: {"rules": docker("exec", name, "iptables-save", "-c"),
                                  "routes": docker("exec", name, "ip", "route", "show", "table", "all")}
                           for name in names}
            pytest.fail(initial.stdout + json.dumps(diagnostics), pytrace=False)
        assert ping(public[de], marked=False).returncode == 0
        # Force a leaked main-interface route: the firewall must still drop it.
        docker("exec", ru, "ip", "route", "replace", "default", "dev", "eth0", "src", public[ru], "metric", "10", "table", "44050")
        assert ping(public[de]).returncode != 0
        assert ping(public[de], marked=False).returncode == 0
        # No tunnel route must leave an unreachable route, never main fallback.
        docker("exec", ru, "ip", "route", "del", "default", "metric", "10", "table", "44050")
        route = docker("exec", ru, "ip", "route", "get", public[de], "mark", "44050", check=False)
        assert route.returncode != 0
        docker("exec", ru, "python3", "/tmp/helper.py", "--egress-routes", "local")
        assert ping(public[target]).returncode == 0
        # Native proxy-like sockets have no socket mark. The OUTPUT route hook
        # must classify them, preserve direct egress and SNAT selected traffic.
        server = "from http.server import BaseHTTPRequestHandler,HTTPServer\nclass H(BaseHTTPRequestHandler):\n def do_GET(self):\n  b=self.client_address[0].encode();self.send_response(200);self.end_headers();self.wfile.write(b)\n def log_message(self,*a):pass\nHTTPServer(('0.0.0.0',18080),H).serve_forever()"
        for name in (target, de):
            docker("exec", "-d", name, "python3", "-c", server)
        # Exercise the kernel installer with private fixture addresses. The RPC
        # boundary's public-address validation is covered separately.
        user_policy = {"foreign": [public[target] + "/32"], "direct": [], "mode": "selected_foreign", "ipv6": "blocked"}
        syntax_code = "import sys,json,subprocess;sys.path.insert(0,'/tmp');from helper import Node,STATE;n=Node();g=json.loads(n.path(STATE+'/bot-egress.json').read_text());links=n._egress_context('local',g['policy'])[1];s=n._user_policy_script(json.loads(sys.argv[1]),links);r=subprocess.run(['nft','-c','-f','-'],input=s,text=True);sys.exit(r.returncode)"
        docker("exec", ru, "python3", "-c", syntax_code, json.dumps(user_policy))
        apply_code = "import sys,json;sys.path.insert(0,'/tmp');from helper import Node;n=Node();n._install_user_policy(json.loads(sys.argv[1]));n.runner.run(['nft','delete','table','inet','ac_user_emergency'])"
        docker("exec", ru, "python3", "-c", apply_code, json.dumps(user_policy))
        def observed(address, sender=ru):
            return docker("exec", sender, "python3", "-c", "import urllib.request,sys;print(urllib.request.urlopen('http://'+sys.argv[1]+':18080/',timeout=3).read().decode())", address, check=False)
        selected = observed(public[target])
        if selected.returncode != 0 or selected.stdout.strip() != policy["exit"]:
            diagnostics = {name: {"iptables": docker("exec", name, "iptables-save", "-c"), "nft": docker("exec", name, "nft", "list", "ruleset"),
                                  "routes": docker("exec", name, "ip", "route", "show", "table", "all")} for name in names}
            pytest.fail(selected.stderr + selected.stdout + json.dumps(diagnostics), pytrace=False)
        assert observed(public[de]).stdout.strip() == public[ru]
        assert observed(public[target], client).stdout.strip() == policy["exit"]
        assert observed(public[de], client).stdout.strip() == public[ru]
        assert docker("exec", client, "ping", "-6", "-c", "1", "-W", "1", "fd42:2::1", check=False).returncode != 0
        # A forced main-interface policy route must not bypass either guard.
        docker("exec", ru, "ip", "route", "replace", "default", "dev", "eth0", "src", public[ru], "metric", "10", "table", "44050")
        assert observed(public[target]).returncode != 0
        assert observed(public[target], client).returncode != 0
        assert observed(public[de], client).stdout.strip() == public[ru]
        docker("exec", ru, "python3", "/tmp/helper.py", "--egress-routes", "local")
        assert observed(public[target], client).stdout.strip() == policy["exit"]
        # Deleting an interface cannot open a direct route for marked sockets.
        docker("exec", ru, "ip", "link", "delete", "ac-link-a")
        assert ping(public[de]).returncode != 0
        assert observed(public[target]).returncode != 0
        assert observed(public[target], client).returncode != 0
        assert observed(public[de]).stdout.strip() == public[ru]
        # Exercise outer-UDP SNAT using actual SO_MARK, separately from EXIT.
        for index, role in enumerate(("link_a", "link_b")):
            # Bypass SNAT for this probe: policy routing itself must select
            # the correct local LINK, before any conntrack/NAT translation.
            docker("exec", de, "iptables", "-t", "nat", "-I", "AC_DE_NAT", "1", "-m", "mark", "--mark", str(44001 + index), "-j", "RETURN")
            receiver = subprocess.Popen(["docker", "exec", target, "python3", "-u", "-c",
                "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(10);s.bind(('0.0.0.0',19001));print('ready',flush=True);p=s.recvfrom(64)[1];print(p[0]+':'+str(p[1]),flush=True)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                assert receiver.stdout.readline().strip() == "ready"
                sender = ("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                          f"s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,{44001 + index});"
                          f"s.bind(('0.0.0.0',{51821 + index}));s.sendto(b'probe',('{public[target]}',19001))")
                docker("exec", de, "python3", "-c", sender)
                output, error = receiver.communicate(timeout=15)
                assert receiver.returncode == 0, error
                assert output.strip() == policy[role] + ":" + str(51821 + index)
            finally:
                if receiver.poll() is None:
                    receiver.kill()
                    receiver.communicate()
    finally:
        for name in names:
            docker("rm", "-f", name, check=False)
        for network in reversed(networks):
            docker("network", "rm", network, check=False)

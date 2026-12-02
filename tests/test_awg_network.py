"""Actual AWG transport in isolated Docker namespaces; never host networking."""
import os
import subprocess
import time
import uuid

import pytest

from app.remote_node import IMAGE, start_command, Runner, derive_container_public_key
from app.tunnels import create_pair


@pytest.mark.skipif(os.getenv("RUN_NETWORK_TESTS") != "1", reason="isolated privileged Docker test is opt-in")
def test_real_awg_exchange(tmp_path):
    def docker(*args):
        result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    tag = "ac-test-" + uuid.uuid4().hex[:12]
    containers = [tag + "-ru", tag + "-de"]
    network = tag + "-net"
    docker("network", "create", "--internal", network)
    try:
        for name in containers:
            docker("run", "-d", "--name", name, "--network", network, "--cap-add", "NET_ADMIN",
                   "--device", "/dev/net/tun", "--entrypoint", "/bin/sh", IMAGE, "-c", "sleep 300")
        endpoint = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", containers[1])
        pair = create_pair("8.8.8.8")
        pair["ru"] = pair["ru"].replace("8.8.8.8:51821", endpoint + ":51821")
        for role, name, address in zip(("foreign", "ru"), reversed(containers), ("10.252.0.2/30", "10.252.0.1/30")):
            config = tmp_path / (role + ".conf")
            config.write_text(pair[role])
            config.chmod(0o600)
            docker("exec", name, "mkdir", "-p", "/etc/awg")
            docker("cp", str(config), name + ":/etc/awg/ac-test.conf")
            docker("exec", "-d", name, "/bin/bash", "-ec", start_command("ac-test", address))
        for _ in range(10):
            result = subprocess.run(["docker", "exec", containers[0], "ping", "-c", "1", "-W", "1", "10.252.0.2"],
                                    capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            pytest.fail("actual AWG path did not exchange packets")
        handshakes = docker("exec", containers[0], "awg", "show", "ac-test", "latest-handshakes")
        assert int(handshakes.split()[-1]) > 0
        private = next(line.split("=", 1)[1].strip() for line in pair["ru"].splitlines() if line.startswith("PrivateKey"))
        # Exercise the installer's actual stdin path, not just its argv shape.
        expected = derive_container_public_key(Runner(), containers[0], private)
        assert expected == docker("exec", containers[0], "awg", "show", "ac-test", "public-key")
    finally:
        for name in containers:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20)
        subprocess.run(["docker", "network", "rm", network], capture_output=True, timeout=20)

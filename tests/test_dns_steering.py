import json
import socket
import struct

import pytest

from app import remote_node
from app.remote_node import (DNS_HEALTH_NAME, DnsSteering, NodeError, STATE, dns_addresses, dns_health_reply,
                             dns_matches, dns_question, validate_dns_domains, write_private, canonical)


def name(value):
    return b"".join(bytes([len(label)]) + label.encode() for label in value.split(".")) + b"\x00"


def query(value, ident=b"\x12\x34"):
    return ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name(value) + b"\x00\x01\x00\x01"


def answer(value, records, ident=b"\x12\x34"):
    """A response with a CNAME (compressed) followed by A records."""
    body = ident + b"\x81\x80\x00\x01" + struct.pack(">H", 1 + len(records)) + b"\x00\x00\x00\x00"
    body += name(value) + b"\x00\x01\x00\x01"
    target = name("edge.cdn.example")
    body += b"\xc0\x0c" + b"\x00\x05\x00\x01" + struct.pack(">IH", 300, len(target)) + target
    for address, ttl in records:
        body += b"\xc0\x0c" + b"\x00\x01\x00\x01" + struct.pack(">IH", ttl, 4) + socket.inet_aton(address)
    return body


def test_parsing_finds_question_and_a_records_after_cname():
    packet = answer("www.YouTube.com", [("142.250.1.1", 60), ("142.250.1.2", 7200)])
    assert dns_question(query("www.YouTube.com")) == "www.youtube.com"
    assert dns_addresses(packet) == [("142.250.1.1", 60), ("142.250.1.2", 7200)]
    assert dns_addresses(packet[:-3]) == []  # truncated: nothing trusted
    assert dns_question(b"short") is None


def test_matching_is_by_whole_labels_and_never_a_tld():
    domains = frozenset(["youtube.com", "googlevideo.com"])
    assert dns_matches("youtube.com", domains) and dns_matches("rr1.sn-abc.googlevideo.com", domains)
    assert not dns_matches("notyoutube.com", domains) and not dns_matches("com", domains)
    assert validate_dns_domains(["b.com", "a.com", "a.com"]) == ["a.com", "b.com"]
    for bad in (["com"], ["-x.com"], ["a..com"], ["A.com"], ["a.com; drop"], "a.com", [1]):
        with pytest.raises(NodeError):
            validate_dns_domains(bad)


def test_health_reply_keeps_id_and_question():
    packet = query(DNS_HEALTH_NAME, b"\xab\xcd")
    reply = dns_health_reply(packet)
    assert reply[:2] == b"\xab\xcd" and reply[2] & 0x80 and dns_question(reply) == DNS_HEALTH_NAME


class Recorder:
    def __init__(self):
        self.scripts = []

    def run(self, argv, *, data=None, **kwargs):
        self.scripts.append(data.decode())
        return ""


def test_matching_answers_are_added_once_with_bounded_timeouts(tmp_path):
    config = tmp_path / "dns-domains.json"
    config.write_text(json.dumps({"domains": ["youtube.com"], "upstream": ["1.1.1.1"]}))
    runner = Recorder()
    steering = DnsSteering(config, runner)
    steering.reload()
    packet = answer("www.youtube.com", [("142.250.1.1", 60), ("142.250.1.2", 999999)])
    steering.steer("www.youtube.com", packet)
    assert runner.scripts == ["add element inet ac_user_routes foreign_dns4 { 142.250.1.1 timeout 3600s, 142.250.1.2 timeout 86400s }\n"]
    steering.steer("www.youtube.com", packet)
    assert len(runner.scripts) == 1  # still fresh in the set
    steering.steer("vk.com", answer("vk.com", [("87.240.1.1", 60)]))
    assert len(runner.scripts) == 1
    steering.refresh()
    assert "142.250.1.1 timeout" in runner.scripts[-1] and "142.250.1.2" in runner.scripts[-1]


def test_health_name_is_answered_without_upstream(tmp_path):
    steering = DnsSteering(tmp_path / "missing.json", Recorder())
    packet = query(DNS_HEALTH_NAME)
    assert steering.resolve(packet) == dns_health_reply(packet)
    assert steering.resolve(query("example.com")) is None  # no upstream configured


class NftRunner:
    def __init__(self):
        self.calls, self.table = [], False

    def run(self, argv, *, data=None, optional=False, **kwargs):
        self.calls.append((argv, data))
        if argv[:5] == ["nft", "-j", "list", "table", "inet"]:
            if not self.table:
                return None
            return json.dumps({"nftables": [{"table": {"name": "ac_user_dns", "comment": "amnezia-control-user-policy"}}]})
        if argv[:2] == ["nft", "-f"]:
            self.table = True
        if argv[:3] == ["nft", "delete", "table"]:
            self.table = False
        return "ok"


@pytest.fixture
def executor(tmp_path, monkeypatch):
    runner = NftRunner()
    node = remote_node.Node(prefix=tmp_path, runner=runner, source=b"x")
    node.state.mkdir(parents=True)
    return node, runner


def test_domains_turn_the_redirect_on_only_with_a_healthy_proxy(executor, monkeypatch):
    node, runner = executor
    monkeypatch.setattr(remote_node, "dns_proxy_healthy", lambda timeout=0.5: True)
    result = node.set_dns_domains("local", {"domains": ["youtube.com"], "upstream": ["1.1.1.1", "8.8.8.8"]})
    assert result == {"domains": 1, "active": True} and runner.table
    script = [data.decode() for argv, data in runner.calls if argv == ["nft", "-f", "-"]][0]
    assert 'iifname "amn0"' in script and "meta mark 44062 return" in script and "redirect to :10953" in script
    unit = node.path("/etc/systemd/system/amnezia-control-dns.service").read_text()
    assert unit.startswith("# managed amnezia-control dns\n") and "--dns-proxy" in unit
    monkeypatch.setattr(remote_node, "dns_proxy_healthy", lambda timeout=0.5: False)
    node.reconcile_dns()
    assert not runner.table  # fail open: clients keep their own DNS
    monkeypatch.setattr(remote_node, "dns_proxy_healthy", lambda timeout=0.5: True)
    node.reconcile_dns()
    assert runner.table
    assert node.set_dns_domains("local", {"domains": [], "upstream": ["1.1.1.1"]}) == {"domains": 0, "active": False}
    assert not runner.table
    node.reconcile_dns()
    assert not runner.table


def test_invalid_dns_payloads_are_refused(executor):
    node, runner = executor
    for payload in ({"domains": ["a.com"]}, {"domains": ["a.com"], "upstream": []},
                    {"domains": ["a.com"], "upstream": ["10.0.0.1"]}, {"domains": ["a.com"], "upstream": ["x"]}):
        with pytest.raises(NodeError, match="invalid_dns_domains"):
            node.set_dns_domains("local", payload)
    with pytest.raises(NodeError, match="invalid_dns_domains"):
        node.set_dns_domains("8c7f7e2e-1111-4222-8333-944444444444", {"domains": [], "upstream": ["1.1.1.1"]})


def test_policy_set_steers_dns_addresses_abroad(executor, monkeypatch):
    node, runner = executor
    monkeypatch.setattr(node, "_nft_owned", lambda name: False)
    runner.run = lambda argv, **kwargs: json.dumps([{"addr_info": [{"family": "inet", "local": "203.0.113.5"}]}])
    script = node._user_policy_script({"foreign": ["8.8.8.0/24"], "direct": []}, {"link_a": {"local": "10.0.0.1"}})
    assert "set foreign_dns4 { type ipv4_addr; flags timeout; }" in script
    assert "ip daddr @foreign_dns4 ct mark set 44051 meta mark set 44051" in script
    assert script.index("@direct4 ct mark set 0") < script.index("@foreign_dns4 ct mark")  # exclusions win


def test_controller_sends_group_domains_and_public_resolvers(monkeypatch):
    from app import routes, server_route_jobs
    monkeypatch.setattr(routes, "collect", lambda services: {"domains": ["YouTube.com", "www.youtube.com", "googlevideo.com", "bad name"]})
    monkeypatch.setattr(routes, "SERVICES", {"youtube": {}})
    monkeypatch.setattr("app.config.DNS1", "1.1.1.1")
    monkeypatch.setattr("app.config.DNS2", "10.0.0.1")  # private: not an upstream the executor accepts
    payload = server_route_jobs.dns_payload(["youtube", "unknown"])
    assert payload == {"domains": ["googlevideo.com", "youtube.com"], "upstream": ["1.1.1.1"]}
    validate_dns_domains(payload["domains"])


def test_udp_upstreams_are_raced_and_a_silent_one_is_ignored(tmp_path):
    import threading
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.3", 0))
    answering = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    answering.bind(("127.0.0.4", 0))
    seen = []

    def serve():
        packet, client = answering.recvfrom(512)
        seen.append(packet)
        answering.sendto(answer("www.youtube.com", [("142.250.1.1", 60)], packet[:2]), client)
    threading.Thread(target=serve, daemon=True).start()
    steering = DnsSteering(tmp_path / "missing.json", Recorder())
    steering.upstream = ["127.0.0.3", "127.0.0.4"]
    ports = {"127.0.0.3": silent.getsockname()[1], "127.0.0.4": answering.getsockname()[1]}
    original = socket.socket.sendto
    sent = []

    class Probe(socket.socket):
        def setsockopt(self, level, option, value):
            if option != socket.SO_MARK:  # needs root; the service runs as root
                super().setsockopt(level, option, value)

        def sendto(self, data, address):
            sent.append(address[0])
            return original(self, data, (address[0], ports[address[0]]))

        def recvfrom(self, size):
            data, (address, port) = super().recvfrom(size)
            return data, (address, 53)
    remote_node.socket.socket, saved = Probe, remote_node.socket.socket
    try:
        packet = query("www.youtube.com", b"\x55\x66")
        result = steering._resolve_udp(packet)
    finally:
        remote_node.socket.socket = saved
        silent.close()
        answering.close()
    assert result[:2] == b"\x55\x66" and dns_addresses(result) == [("142.250.1.1", 60)]
    assert sorted(sent[:2]) == ["127.0.0.3", "127.0.0.4"]  # both asked in the first round


def test_direct_domains_fill_their_own_set_and_the_specific_name_wins(tmp_path):
    config = tmp_path / "dns-domains.json"
    config.write_text(json.dumps({"domains": ["googleapis.com", "ai.youtube.com"], "upstream": ["1.1.1.1"],
                                  "direct": ["youtube.com", "youtubei.googleapis.com"]}))
    runner = Recorder()
    steering = DnsSteering(config, runner)
    steering.reload()
    for host, target in (("www.youtube.com", "direct_dns4"), ("youtubei.googleapis.com", "direct_dns4"),
                         ("generativelanguage.googleapis.com", "foreign_dns4"), ("ai.youtube.com", "foreign_dns4")):
        steering.steer(host, answer(host, [("142.250.1.1", 60)]))
        if host in ("www.youtube.com", "generativelanguage.googleapis.com"):
            assert runner.scripts[-1] == "add element inet ac_user_routes " + target + " { 142.250.1.1 timeout 3600s }\n"
    assert len(runner.scripts) == 2  # each set gets a shared address once
    runner.scripts.clear()
    steering.refresh()
    assert sorted(script.split()[4] for script in runner.scripts) == ["direct_dns4", "foreign_dns4"]


def test_changed_direct_list_forgets_learned_addresses(executor, monkeypatch):
    node, runner = executor
    monkeypatch.setattr(remote_node, "dns_proxy_healthy", lambda timeout=0.5: True)
    write_private(node.path(STATE + "/user-policy.json"), b"{}")
    def flushes():
        return [data for argv, data in runner.calls if data and b"flush set" in data]
    payload = {"domains": ["gemini.google.com"], "upstream": ["1.1.1.1"]}
    node.set_dns_domains("local", payload)
    assert not flushes()
    node.set_dns_domains("local", dict(payload, direct=["youtube.com"]))
    assert len(flushes()) == 1
    restart = next(i for i, call in reversed(list(enumerate(runner.calls))) if call[0][:2] == ["systemctl", "restart"])
    assert restart < next(i for i, call in enumerate(runner.calls) if call[1] and b"flush set" in call[1])
    node.set_dns_domains("local", dict(payload, direct=["youtube.com"]))
    assert len(flushes()) == 1
    node.set_dns_domains("local", payload)
    assert len(flushes()) == 2
    # Only direct domains still need the proxy.
    node.set_dns_domains("local", dict(payload, domains=[], direct=["youtube.com"]))
    node.reconcile_dns()
    assert runner.table
    with pytest.raises(NodeError, match="invalid_dns_domains"):
        node.set_dns_domains("local", dict(payload, direct=["com"]))


def test_table_of_an_older_helper_is_rebuilt_for_direct_domains(executor, monkeypatch):
    node, runner = executor
    monkeypatch.setattr(remote_node, "dns_proxy_healthy", lambda timeout=0.5: True)
    write_private(node.path(STATE + "/user-policy.json"), b"{}")
    original, rebuilt = runner.run, []
    runner.run = lambda argv, **kwargs: None if argv[:3] == ["nft", "list", "set"] else original(argv, **kwargs)
    monkeypatch.setattr(node, "restore_user_policy", lambda: rebuilt.append(1))
    node.set_dns_domains("local", {"domains": [], "upstream": ["1.1.1.1"], "direct": ["youtube.com"]})
    assert rebuilt == [1]


def test_payload_moves_direct_groups_out_of_the_foreign_list(monkeypatch):
    from app import routes, server_route_jobs as jobs
    groups = {"youtube": ["youtube.com", "www.youtube.com", "youtubei.googleapis.com"], "ai": ["gemini.google.com", "youtube.com"]}
    monkeypatch.setattr(routes, "SERVICES", dict.fromkeys(groups, {}))
    monkeypatch.setattr(routes, "collect", lambda keys: {"domains": [name for key in keys for name in groups[key]]})
    monkeypatch.setattr("app.config.DNS1", "1.1.1.1")
    monkeypatch.setattr("app.config.DNS2", "")
    payload = jobs.dns_payload(["youtube", "ai"], ["site.com"], direct=["youtube"])
    assert payload == {"domains": ["gemini.google.com", "site.com"], "upstream": ["1.1.1.1"],
                       "direct": ["youtube.com", "youtubei.googleapis.com"]}
    assert "direct" not in jobs.supported_dns_payload(payload, [remote_node.DNS_CAPABILITY])
    assert jobs.supported_dns_payload(payload, [remote_node.DNS_DIRECT_CAPABILITY]) == payload
    assert "direct" not in jobs.dns_payload(["youtube", "ai"])

"""Standalone managed-node executor (Python standard library only).

Transport is verified SSH. Inputs are structured operations, never shell text or
host paths. The installed forced-command key can only enter this dispatcher.
"""
import base64
import configparser
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import struct
import sys
import tempfile
import threading
import time
import uuid
import ssl
import urllib.parse
import pwd

VERSION = 1
REPORT_SOURCE_CAPABILITY = "report-sources-v1"
LINK_SETUP_CAPABILITY = "awg-links-v1"
BOT_EGRESS_CAPABILITY = "bot-egress-v1"
USER_POLICY_CAPABILITY = "user-policy-v1"
VLESS_LINK_CAPABILITY = "vless-links-v1"
VLESS_IMAGE = "ghcr.io/sagernet/sing-box@sha256:c1e01e2d32bfae60218f9678e7367ed7f54a43f581d2414d0c5a2e9eb51fa838"
VLESS_MARK = 44061
VLESS_PORT = 443
VLESS_HEALTH_PORT = 19090
HY2_CAPABILITY = "hy2-udp-v1"
BALANCE_CAPABILITY = "link-balance-v1"  # connections spread over every healthy link
DNS_CAPABILITY = "dns-domains-v1"  # domains of the selected groups go abroad by their DNS answers
DNS_DIRECT_CAPABILITY = "dns-direct-v1"  # chosen domains leave through the controller host itself
DNS_PROXY_PORT = 10953
DNS_MARK = 44062      # the proxy's own upstream queries; never redirected back to it
DNS_HEALTH_NAME = "health.amnezia.internal"
DNS_AWG_BRIDGE = "amn0"  # bridge of the AmneziaWG container; its clients' DNS arrives here
DNS_UNIT = "amnezia-control-dns"
DNS_UNIT_MARKER = "# managed amnezia-control dns\n"
UDP_MODES = ("auto", "vless", "hysteria2")  # auto: Hysteria2 while it passes checks, else UDP inside VLESS
UDP_OUTBOUNDS = {"hysteria2": "hy2-out", "vless": "service-out"}
NETWORKD_ROUTING = ("# managed amnezia-control routing\n[Network]\n"
                    "ManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n")
RESOURCE_CAPABILITY = "resources-v1"
PURGE_CAPABILITY = "purge-v1"
UNBIND_CAPABILITY = "foreign-unbind-v1"
ALERT_CAPABILITY = "foreign-alerts-v1"
ADDRESS_MODE_CAPABILITY = "address-modes-v1"  # one link or a shared EXIT
TUNING_CAPABILITY = "host-tuning-v1"
TUNING_DROPIN = "/etc/sysctl.d/70-amnezia-tuning.conf"
TUNING_HEADER = "# managed amnezia-control tuning\n"
# BBR with fq pacing copes with loss on long cross-border paths; larger socket
# buffers let one TCP or UDP (Hysteria) flow fill such a path. Values below the
# host's current ones are never applied: tuning only raises limits.
TUNING_SETTINGS = (("net.core.default_qdisc", "fq"), ("net.ipv4.tcp_congestion_control", "bbr"),
                   ("net.core.rmem_max", "16777216"), ("net.core.wmem_max", "16777216"),
                   ("net.ipv4.tcp_rmem", "4096 131072 16777216"), ("net.ipv4.tcp_wmem", "4096 65536 16777216"),
                   ("net.ipv4.tcp_mtu_probing", "1"), ("net.ipv4.tcp_slow_start_after_idle", "0"))
ALERT_CONFIG = "/etc/amnezia-control/alerts.json"
ALERT_SILENCE = 240     # seconds without a passing link check before the foreign node alerts
ALERT_PAIR_WINDOW = 10  # a check passes when its UDP answer follows its TCP request this closely
ALERT_STARTUP_GRACE = 360
UNBIND_MARKER = "foreign-unbound.json"
BOT_MARK = 44050
USER_MARK = 44051
DIRECT_MARK = 44052  # conntrack only: this connection was sent out locally and stays there
IMAGE = "amneziavpn/amneziawg-go@sha256:e6ac67745f024e3e41a4897b8e72f090cd15c375e42c7e3e6f9c981e057edafd"
SERVICE_USER = "amnezia-control"
HELPER = "/opt/amnezia-control/node/helper.py"
STATE = "/var/lib/amnezia-control/node"
FORCED = f"sudo -n /usr/bin/python3 {HELPER} --stdio"
START = ('set -euo pipefail; amneziawg-go {iface}; '
         'awg-quick strip /etc/awg/{iface}.conf | awg setconf {iface} /dev/stdin; '
         'ip address add {address} dev {iface}; ip link set mtu 1280 up dev {iface}; '
         "trap 'ip link delete {iface}; exit' TERM INT; "
         'while ip link show dev {iface} >/dev/null 2>&1; do sleep 5 & wait $!; done; exit 1')

# Removal inventory. Every entry is a fixed name created by this helper; each
# is listed only after its ownership marker (header, label, comment, exact
# content or matching identity) is verified on the host.
PURGE_UNITS = (  # Stop order: the watchdog first so nothing re-applies routing.
    ("amnezia-control-routing-watchdog", "# managed amnezia-control routing watchdog\n"),
    ("amnezia-control-egress-routes", "# managed amnezia-control egress\n"),
    ("amnezia-control-egress-guard", "# managed amnezia-control egress\n"),
    ("amnezia-control-link-health", "# managed amnezia-control link health\n"),
    ("amnezia-control-dns", "# managed amnezia-control dns\n"),
    ("amnezia-control-agent", "# managed amnezia-control node agent\n"))
PURGE_LINK_CONTAINERS = (("ac-vless-a", "link_a"), ("ac-vless-b", "link_b"), ("ac-link-a", "link_a"), ("ac-link-b", "link_b"))
# Controller-only VPN containers started by the bot (fixed names plus label/image).
PURGE_VPN_CONTAINERS = (("vpnbot-xray", ("label", "vpnbot.proto", "xray")),
                        ("vpnbot-hysteria", ("label", "vpnbot.proto", "hy2")),
                        ("amnezia-awg2", ("image", "amnezia-awg2")))
PURGE_CHAINS = (("filter", "AC_BOT_GUARD"), ("filter", "AC_DE_FWD"), ("filter", "AC_USER_FWD"),
                ("mangle", "AC_DE_TAG"), ("nat", "AC_DE_NAT"))
_FALLBACK = ["-m", "comment", "--comment", "amnezia-control-egress-fallback", "-j", "DROP"]
PURGE_JUMPS = (  # (table, chain, rule, owning chain or None for uniquely commented rules)
    ("filter", "OUTPUT", ["-m", "mark", "--mark", str(BOT_MARK)] + _FALLBACK, None),
    ("filter", "OUTPUT", ["-m", "mark", "--mark", str(BOT_MARK), "-j", "AC_BOT_GUARD"], "AC_BOT_GUARD"),
    ("filter", "FORWARD", ["-i", "ac-link-a"] + _FALLBACK, None),
    ("filter", "FORWARD", ["-i", "ac-link-b"] + _FALLBACK, None),
    ("filter", "FORWARD", ["-j", "AC_DE_FWD"], "AC_DE_FWD"),
    ("filter", "FORWARD", ["-j", "AC_USER_FWD"], "AC_USER_FWD"),
    ("mangle", "PREROUTING", ["-j", "AC_DE_TAG"], "AC_DE_TAG"),
    ("nat", "POSTROUTING", ["-j", "AC_DE_NAT"], "AC_DE_NAT"))
PURGE_NFT_TABLES = ("ac_user_routes", "ac_user_emergency", "ac_user_dns")
PURGE_RULES = ((1041, 44001, 44001), (1042, 44002, 44002), (1050, BOT_MARK, BOT_MARK), (1051, USER_MARK, BOT_MARK))
PURGE_ROUTE_TABLES = (44001, 44002, BOT_MARK)
PURGE_FILES = ("/usr/lib/amnezia-control/node.py", "/usr/lib/amnezia-control/link-health.py",
               "/etc/amnezia-control/agent-key-password", "/var/lib/amnezia-control/agent", ALERT_CONFIG)
PURGE_EMPTY_DIRS = ("/usr/lib/amnezia-control", "/etc/amnezia-control")
NETWORKD_DROPIN = "/etc/systemd/networkd.conf.d/70-amnezia-routing.conf"
SERVICE_HOME = "/var/lib/amnezia-control/service"
SUDOERS = "/etc/sudoers.d/amnezia-control"
SUDOERS_RULE = f"{SERVICE_USER} ALL=(root) NOPASSWD: /usr/bin/python3 {HELPER} --stdio\n"
PURGE_FINAL_UNIT = "amnezia-control-purge-final"
PURGE_FINAL_DELAY = 10


def start_command(interface, address):
    if not re.fullmatch(r"ac-(?:link-[ab]|test)", interface):
        raise NodeError("invalid_interface")
    address = str(ipaddress.IPv4Interface(address))
    return START.replace("{iface}", interface).replace("{address}", address)


def derive_container_public_key(runner, container, private):
    return runner.run(["docker", "exec", "-i", container, "awg", "pubkey"], data=(private + "\n").encode()).strip()


LINK_ROLES = ("link_a", "link_b")
# Address modes (see app/inventory.py). "three" is the original layout and is
# never written explicitly, so its payloads and state files stay unchanged.
ADDRESS_MODES = ("three", "two", "one")


def mode_links(mode):
    if mode not in ADDRESS_MODES:
        raise NodeError("invalid_address_mode")
    return LINK_ROLES if mode == "three" else ("link_a",)


def mode_roles(mode):
    return ("exit",) + mode_links(mode)


def declared_mode(value, error):
    """An explicit mode field: absent means three; "three" itself is never sent."""
    if value is None:
        return "three"
    if value not in ("two", "one"):
        raise NodeError(error)
    return value


def validate_endpoints(endpoints, mode, error):
    """EXIT and LINK addresses for a declared mode.

    three/two: every role has its own address. one: LINK-A is the EXIT
    address. Any other reuse of an address is refused.
    """
    roles = mode_roles(mode)
    if not isinstance(endpoints, dict) or set(endpoints) != set(roles):
        raise NodeError(error)
    for value in endpoints.values():
        try:
            ip = ipaddress.IPv4Address(value)
        except (ValueError, TypeError):
            raise NodeError(error) from None
        if not ip.is_global or ip.is_multicast or str(ip) != value:
            raise NodeError(error)
    if mode == "one":
        if endpoints["exit"] != endpoints["link_a"]:
            raise NodeError(error)
    elif len(set(endpoints.values())) != len(roles):
        raise NodeError(error)
    return {role: endpoints[role] for role in roles}


def policy_mode(policy):
    return declared_mode(policy.get("address_mode"), "invalid_egress_policy")


def policy_endpoints(policy):
    return {role: policy[role] for role in mode_roles(policy_mode(policy))}
LINK_CHECK_INTERVAL = 60  # seconds between rounds; a link is down after three failed rounds (~3 min)
LINK_CHECK_ATTEMPTS = 3   # one round fails only when every attempt fails
LINK_RETRY_PAUSE = 3
LINK_EVENT_KINDS = ("link_unavailable", "link_recovered", "link_switched", "link_switch_failed",
                    "all_links_unavailable", "link_path_recovered", "udp_fallback", "udp_restored")
LINK_EVENTS_KEPT = 100


class LinkHealth:
    """Deterministic path decisions from consecutive check results.

    The active path switches after `failure_threshold` consecutive failures only
    when the reserve passed its recent checks; there is no automatic fail-back.
    With a single link there is no reserve: failures are reported, never switched.
    """

    def __init__(self, active, state=None, roles=LINK_ROLES):
        state = state or {}
        self.roles = tuple(roles)
        self.active = active
        self.failures = {role: int(state.get("failures", {}).get(role, 0)) for role in self.roles}
        self.successes = {role: int(state.get("successes", {}).get(role, 0)) for role in self.roles}
        self.down = {role: bool(state.get("down", {}).get(role, False)) for role in self.roles}
        self.last_switch = state.get("last_switch")
        self.unavailable = bool(state.get("unavailable", False))

    def state(self):
        return {"failures": self.failures, "successes": self.successes, "down": self.down,
                "last_switch": self.last_switch, "unavailable": self.unavailable}

    def observe(self, results, now, *, failure_threshold=3, recovery_threshold=2, cooldown=60):
        if self.active not in self.roles or set(results) != set(self.roles):
            raise ValueError("every declared path is required")
        events = []
        for role in self.roles:
            if results[role] is True:
                self.failures[role] = 0
                self.successes[role] = min(recovery_threshold, self.successes[role] + 1)
                if self.down[role] and self.successes[role] >= recovery_threshold:
                    self.down[role] = False
                    events.append({"kind": "link_recovered", "role": role})
            else:
                self.successes[role] = 0
                self.failures[role] = min(failure_threshold, self.failures[role] + 1)
                if not self.down[role] and self.failures[role] >= failure_threshold:
                    self.down[role] = True
                    events.append({"kind": "link_unavailable", "role": role})
        reserve = next((role for role in self.roles if role != self.active), None)
        cooled = self.last_switch is None or now - self.last_switch >= cooldown
        if (reserve is not None and self.failures[self.active] >= failure_threshold and results[reserve] is True
                and self.successes[reserve] >= recovery_threshold and cooled):
            previous = self.active
            self.active, self.last_switch = reserve, now
            events.append({"kind": "link_switched", "previous": previous, "active": reserve})
        unavailable = all(self.down[role] for role in self.roles)
        if unavailable != self.unavailable:
            self.unavailable = unavailable
            event = {"kind": "all_links_unavailable" if unavailable else "link_path_recovered", "active": self.active}
            if len(self.roles) == 1:
                event["links"] = 1  # Lets the bot say "the only link" instead of "both".
            events.append(event)
        return events


class NodeError(RuntimeError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def resource_snapshot(proc=Path('/proc'), sysfs=Path('/sys'), root=Path('/')):
    """Fixed, bounded host counters; never enumerate processes or credentials."""
    cpu = [int(value) for value in (proc / 'stat').read_text().splitlines()[0].split()[1:9]]
    memory = {}
    for line in (proc / 'meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        if key in ('MemTotal', 'MemAvailable'):
            memory[key] = int(value.split()[0]) * 1024
    traffic = {}
    for line in (proc / 'net/dev').read_text().splitlines()[2:]:
        name, values = line.split(':', 1)
        name, fields = name.strip(), values.split()
        if name != 'lo' and (sysfs / 'class/net' / name / 'device').exists():
            traffic[name] = {'rx': int(fields[0]), 'tx': int(fields[8])}
    disk = shutil.disk_usage(root)
    return {'version': 1, 'boot_id': (proc / 'sys/kernel/random/boot_id').read_text().strip(),
            'uptime': float((proc / 'uptime').read_text().split()[0]), 'cpu_total': sum(cpu),
            'cpu_idle': cpu[3] + cpu[4], 'cores': os.cpu_count() or 1,
            'memory_total': memory['MemTotal'], 'memory_available': memory['MemAvailable'],
            'disk_total': disk.total, 'disk_available': disk.free, 'traffic': traffic}


def tuning_value(key, wanted, current, available):
    """The value to apply, or None when the kernel cannot take it."""
    if current is None:
        return None
    if key == "net.ipv4.tcp_congestion_control":
        return wanted if wanted in (available or "").split() else None
    if key == "net.core.default_qdisc":
        return wanted
    if key == "net.ipv4.tcp_slow_start_after_idle":
        return wanted
    ours, theirs = [int(part) for part in wanted.split()], [int(part) for part in current.split()]
    if len(ours) != len(theirs):
        return None
    if len(ours) == 3:  # min and default stay the host's; only the maximum grows
        return " ".join(str(part) for part in (theirs[0], theirs[1], max(ours[2], theirs[2])))
    return str(max(ours[0], theirs[0]))


def vless_interface(role):
    if role not in ("link_a", "link_b"):
        raise NodeError("invalid_link")
    return "ac-vless-" + role[-1]


def vless_address(role):
    vless_interface(role)
    return "10.253.240." + ("1/30" if role == "link_a" else "5/30")


def vless_socks_port(role):
    vless_interface(role)
    return 10901 if role == "link_a" else 10902


def hy2_probe_port(role):
    """Local SOCKS port whose UDP always goes over the link's Hysteria2 path."""
    return vless_socks_port(role) + 10


def udp_control_port(role):
    """Loopback sing-box API that picks the UDP path without restarting the link."""
    return vless_socks_port(role) + 20


def tcp_listener_conflict(output, address):
    """ss -H -lnt includes a wildcard peer even for address-bound listeners."""
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 5:
            raise NodeError("invalid_listener_inventory")
        local = fields[3].rsplit(":", 1)[0].strip("[]")
        if local in (address, "0.0.0.0", "::", "*"):
            return True
    return False


def validate_vless_payload(payload, local):
    fields = {"role", "endpoints", "port", "uuid", "server_name", "ca_certificate"}
    if not local:
        fields |= {"certificate", "key"}
        if isinstance(payload, dict) and "hy2_certificate" in payload:
            fields |= {"hy2_certificate", "hy2_key"}  # ECDSA: QUIC refuses the Ed25519 service key
    if isinstance(payload, dict) and "address_mode" in payload:
        fields |= {"address_mode"}
    if not isinstance(payload, dict) or set(payload) != fields:
        raise NodeError("invalid_vless_config")
    vless_interface(payload["role"])
    mode = declared_mode(payload.get("address_mode"), "invalid_vless_config")
    if payload["role"] not in mode_links(mode):
        raise NodeError("invalid_vless_config")
    if type(payload["port"]) is not int or not 1 <= payload["port"] <= 65535:
        raise NodeError("invalid_vless_config")
    validate_endpoints(payload["endpoints"], mode, "invalid_vless_endpoint")
    if str(uuid.UUID(payload["uuid"])) != payload["uuid"]:
        raise NodeError("invalid_vless_config")
    if not re.fullmatch(r"node-[a-f0-9-]{36}\.amnezia\.internal", payload["server_name"]):
        raise NodeError("invalid_vless_config")
    for field in ("ca_certificate",) if local else ("ca_certificate", "certificate", "key") + (("hy2_certificate", "hy2_key") if "hy2_certificate" in payload else ()):
        if not isinstance(payload[field], str) or not 100 <= len(payload[field]) <= 16384 or "\x00" in payload[field]:
            raise NodeError("invalid_vless_identity")
    return payload


def vless_config(payload, *, local, hy2=True):
    """Fixed structured service configuration; no caller-supplied proxy rules.

    TCP always goes over VLESS/TLS. On the controller host UDP from the tunnel
    goes through the `udp-path` selector: Hysteria2 (QUIC, no head-of-line
    blocking behind TCP) or XUDP inside VLESS. The selector is switched at
    runtime through the loopback API, so a switch never restarts the link.
    The foreign side listens for Hysteria2 on the same address and port over
    UDP, unless that UDP port is taken (`hy2=False`).
    """
    validate_vless_payload(payload, local)
    role = payload["role"]
    tls = {"enabled": True, "server_name": payload["server_name"], "insecure": False,
           "certificate_path": "/etc/sing-box/ca.crt"}
    obfs = {"type": "salamander", "password": payload["uuid"]}
    experimental = None
    if local:
        user = [{"username": "controller", "password": payload["uuid"]}]
        inbounds = [{"type": "tun", "tag": "service-tun", "interface_name": vless_interface(role),
                     "address": [vless_address(role)], "mtu": 1500, "auto_route": False,
                     "auto_redirect": False, "dns_mode": "disabled", "stack": "system"},
                    {"type": "socks", "tag": "service-probe", "listen": "127.0.0.1",
                     "listen_port": vless_socks_port(role), "users": user},
                    {"type": "socks", "tag": "hy2-probe", "listen": "127.0.0.1",
                     "listen_port": hy2_probe_port(role), "users": user}]
        outbounds = [{"type": "vless", "tag": "service-out", "server": payload["endpoints"][role],
                      "server_port": payload["port"], "uuid": payload["uuid"], "packet_encoding": "xudp",
                      "routing_mark": VLESS_MARK, "connect_timeout": "5s",
                      "tls": dict(tls, min_version="1.3")},
                     {"type": "hysteria2", "tag": "hy2-out", "server": payload["endpoints"][role],
                      "server_port": payload["port"], "password": payload["uuid"], "obfs": obfs,
                      "routing_mark": VLESS_MARK, "connect_timeout": "5s",
                      "tls": dict(tls, alpn=["h3"])},
                     # Starts inside VLESS: Hysteria2 is used only after it passed checks.
                     {"type": "selector", "tag": "udp-path", "outbounds": ["service-out", "hy2-out"],
                      "default": "service-out", "interrupt_exist_connections": False}]
        rules = [{"inbound": ["service-probe"], "ip_version": 4, "network": ["tcp", "udp"],
                  "action": "route", "outbound": "service-out"},
                 {"inbound": ["hy2-probe"], "ip_version": 4, "network": ["udp"],
                  "action": "route", "outbound": "hy2-out"},
                 {"inbound": ["service-tun"], "ip_version": 4, "network": ["tcp"],
                  "action": "route", "outbound": "service-out"},
                 {"inbound": ["service-tun"], "ip_version": 4, "network": ["udp"],
                  "action": "route", "outbound": "udp-path"}]
        experimental = {"clash_api": {"external_controller": "127.0.0.1:" + str(udp_control_port(role)),
                                      "secret": payload["uuid"]}}
    else:
        server = {"certificate_path": "/etc/sing-box/server.crt", "key_path": "/etc/sing-box/server.key"}
        inbounds = [{"type": "vless", "tag": "service-in", "listen": payload["endpoints"][role],
                     "listen_port": payload["port"], "users": [{"uuid": payload["uuid"]}],
                     "tls": dict(server, enabled=True, min_version="1.3")}]
        if hy2 and "hy2_certificate" in payload:
            inbounds.append({"type": "hysteria2", "tag": "service-hy2", "listen": payload["endpoints"][role],
                             "listen_port": payload["port"], "users": [{"name": "controller", "password": payload["uuid"]}],
                             "obfs": obfs, "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": "/etc/sing-box/hy2.crt",
                                                   "key_path": "/etc/sing-box/hy2.key"}})
        outbounds = [{"type": "direct", "tag": "service-out", "inet4_bind_address": payload["endpoints"]["exit"],
                      "connect_timeout": "5s"}]
        rules = [{"inbound": [item["tag"] for item in inbounds], "ip_version": 4,
                  "network": ["tcp", "udp"], "action": "route", "outbound": "service-out"}]
    config = {"log": {"level": "warn", "timestamp": True}, "inbounds": inbounds, "outbounds": outbounds,
              "route": {"rules": rules + [{"action": "reject"}]}}
    if experimental:
        config["experimental"] = experimental
    return config


DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])")


def validate_dns_domains(values):
    """Lowercase names with at least two labels (never a whole TLD); at most 20 000."""
    if not isinstance(values, list) or len(values) > 20000:
        raise NodeError("invalid_dns_domains")
    result = set()
    for value in values:
        if not isinstance(value, str) or len(value) > 253 or not DNS_NAME.fullmatch(value):
            raise NodeError("invalid_dns_domains")
        result.add(value)
    return sorted(result)


def dns_question(packet):
    """Lowercase name of the first question, or None for anything unexpected."""
    if len(packet) < 17 or int.from_bytes(packet[4:6], "big") < 1:
        return None
    labels, offset = [], 12
    while offset < len(packet):
        size = packet[offset]
        if size == 0:
            return ".".join(labels).lower() if labels else ""
        if size & 0xC0 or offset + 1 + size > len(packet):
            return None
        labels.append(packet[offset + 1:offset + 1 + size].decode("ascii", "replace"))
        offset += 1 + size
    return None


def _skip_name(packet, offset):
    while True:
        size = packet[offset]
        if size == 0:
            return offset + 1
        if size & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + size


def dns_addresses(packet):
    """[(IPv4, ttl)] of the A records in the answer section; [] if malformed."""
    try:
        questions, answers = int.from_bytes(packet[4:6], "big"), int.from_bytes(packet[6:8], "big")
        offset = 12
        for _ in range(questions):
            offset = _skip_name(packet, offset) + 4
        result = []
        for _ in range(answers):
            offset = _skip_name(packet, offset)
            kind, klass = int.from_bytes(packet[offset:offset + 2], "big"), int.from_bytes(packet[offset + 2:offset + 4], "big")
            ttl, size = int.from_bytes(packet[offset + 4:offset + 8], "big"), int.from_bytes(packet[offset + 8:offset + 10], "big")
            offset += 10
            if offset + size > len(packet):
                return []
            if kind == 1 and klass == 1 and size == 4:
                result.append((socket.inet_ntoa(packet[offset:offset + 4]), ttl))
            offset += size
        return result
    except IndexError:
        return []


def dns_matches(name, domains):
    return dns_match_length(name, domains) > 0


def dns_match_length(name, domains):
    """Labels in the longest listed domain covering the name; 0 when none does."""
    labels = (name or "").split(".")
    return next((len(labels) - index for index in range(len(labels) - 1) if ".".join(labels[index:]) in domains), 0)


def dns_health_reply(query):
    """Answer for the local health name: same id and question, no records."""
    return query[:2] + b"\x81\x80" + query[4:6] + b"\x00\x00\x00\x00\x00\x00" + query[12:]


def dns_proxy_healthy(timeout=0.5):
    ident = os.urandom(2)
    query = ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
        bytes([len(label)]) + label.encode() for label in DNS_HEALTH_NAME.split(".")) + b"\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(timeout)
            probe.sendto(query, ("127.0.0.1", DNS_PROXY_PORT))
            answer, _ = probe.recvfrom(512)
        return answer[:2] == ident and answer[2] & 0x80 == 0x80
    except OSError:
        return False


class DnsSteering:
    """Adds the addresses of matching DNS answers to the foreign set before the client sees them."""
    MIN_TIMEOUT, MAX_TIMEOUT = 3600, 86400

    def __init__(self, config_path, runner=None):
        self.config_path, self.runner = Path(config_path), runner or Runner()
        self.domains, self.direct, self.upstream, self.loaded = frozenset(), frozenset(), [], None
        self.added = {}  # (nft set, ip) -> (expires monotonic, timeout)
        self.lock = threading.Lock()

    def reload(self):
        try:
            stamp = self.config_path.stat().st_mtime_ns
            if stamp != self.loaded:
                config = json.loads(self.config_path.read_text())
                self.domains, self.upstream, self.loaded = frozenset(config["domains"]), list(config["upstream"]), stamp
                self.direct = frozenset(config.get("direct", []))
        except (OSError, ValueError, KeyError):
            pass

    def steer(self, name, answer):
        foreign, direct = dns_match_length(name, self.domains), dns_match_length(name, self.direct)
        if not foreign and not direct:
            return
        target = "direct_dns4" if direct > foreign else "foreign_dns4"  # the more specific domain decides
        now, elements = time.monotonic(), []
        with self.lock:
            for address, ttl in dns_addresses(answer):
                timeout = min(self.MAX_TIMEOUT, max(self.MIN_TIMEOUT, ttl * 2))
                expires = self.added.get((target, address), (0, 0))[0]
                if expires - now > timeout / 2:
                    continue  # recently added; the set keeps it
                self.added[target, address] = (now + timeout, timeout)
                elements.append(address + " timeout " + str(timeout) + "s")
        self._add(target, elements)

    def refresh(self):
        """Re-add live entries: a policy change recreates the set empty."""
        now = time.monotonic()
        with self.lock:
            for key in [key for key, value in self.added.items() if value[0] <= now]:
                del self.added[key]
            pending = {"foreign_dns4": [], "direct_dns4": []}
            for (target, address), (expires, _) in self.added.items():
                pending[target].append(address + " timeout " + str(max(60, int(expires - now))) + "s")
        for target, elements in pending.items():
            for start in range(0, len(elements), 500):
                self._add(target, elements[start:start + 500])

    def _add(self, target, elements):
        if elements:
            script = "add element inet ac_user_routes " + target + " { " + ", ".join(elements) + " }\n"
            self.runner.run(["nft", "-f", "-"], data=script.encode(), optional=True, timeout=5)

    def resolve(self, query, *, tcp=False):
        """Upstream answer for one query (raw DNS message, no TCP length prefix), or None."""
        if dns_question(query) == DNS_HEALTH_NAME:
            return dns_health_reply(query)
        if not tcp:
            answer = self._resolve_udp(query)
            if answer:
                self.steer(dns_question(query), answer)
            return answer
        for server in self.upstream:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as upstream:
                    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, DNS_MARK)
                    upstream.settimeout(2)
                    upstream.connect((server, 53))
                    if tcp:
                        upstream.sendall(len(query).to_bytes(2, "big") + query)
                        size = int.from_bytes(_receive(upstream, 2), "big")
                        answer = _receive(upstream, size)
                    else:
                        upstream.send(query)
                        answer = upstream.recv(65535)
                if answer[:2] != query[:2]:
                    continue
                self.steer(dns_question(query), answer)
                return answer
            except OSError:
                continue
        return None


    def _resolve_udp(self, query, rounds=(0.7, 1.0, 1.5)):
        """Ask every upstream at once and resend on silence; the first matching answer wins.

        Some VPS networks lose a share of datagrams to public resolvers: waiting for
        one server and then the next made clients time out first."""
        import select
        if not self.upstream:
            return None
        servers = set(self.upstream)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
            upstream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, DNS_MARK)
            upstream.setblocking(False)
            for wait in rounds:
                for server in self.upstream:
                    try:
                        upstream.sendto(query, (server, 53))
                    except OSError:
                        pass
                deadline = time.monotonic() + wait
                while (left := deadline - time.monotonic()) > 0:
                    if not select.select([upstream], [], [], left)[0]:
                        break
                    try:
                        answer, (address, port) = upstream.recvfrom(65535)
                    except OSError:
                        continue
                    if address in servers and port == 53 and answer[:2] == query[:2]:
                        return answer
        return None


def _receive(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)


def query_destination(ancillary):
    """Destination address of a received datagram (struct in_pktinfo.ipi_addr)."""
    for level, kind, data in ancillary:
        if level == socket.IPPROTO_IP and kind == IP_PKTINFO and len(data) >= 12:
            return data[8:12]
    return None


def pktinfo(address):
    """in_pktinfo that sends from `address` (4 packed bytes) on any interface."""
    return struct.pack("=i4s4s", 0, address, bytes(4))


def dns_proxy(config_path=None):
    """UDP and TCP DNS forwarder on DNS_PROXY_PORT; reached only through the nft redirect."""
    import concurrent.futures
    steering = DnsSteering(config_path or STATE + "/dns-domains.json")
    steering.reload()
    pool = concurrent.futures.ThreadPoolExecutor(64)
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # A redirected query reaches us at 127.0.0.1 or the bridge address. The reply must
    # leave from that same address, or conntrack cannot restore the resolver's.
    server.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    server.bind(("0.0.0.0", DNS_PROXY_PORT))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", DNS_PROXY_PORT))
    listener.listen(128)

    def answer_udp(query, client, local):
        reply = steering.resolve(query)
        if reply:
            server.sendmsg([reply], [(socket.IPPROTO_IP, IP_PKTINFO, pktinfo(local))] if local else [], 0, client)

    def answer_tcp(connection):
        with connection:
            connection.settimeout(10)
            try:
                while True:
                    query = _receive(connection, int.from_bytes(_receive(connection, 2), "big"))
                    reply = steering.resolve(query, tcp=True)
                    if not reply:
                        return
                    connection.sendall(len(reply).to_bytes(2, "big") + reply)
            except OSError:
                return

    def accept():
        while True:
            connection, _ = listener.accept()
            pool.submit(answer_tcp, connection)

    def maintain():
        while True:
            time.sleep(60)
            steering.reload()
            steering.refresh()

    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=maintain, daemon=True).start()
    while True:
        query, ancillary, _, client = server.recvmsg(4096, socket.CMSG_SPACE(12))
        steering.reload()
        pool.submit(answer_udp, query, client, query_destination(ancillary))


def udp_exchange(port, password, expected, exit_address):
    """One UDP round trip through a local SOCKS port to the foreign health receiver."""
    control, bound = socks_open(port, 3, password=password)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
        datagram.settimeout(3)
        nonce = os.urandom(16)
        packet = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + VLESS_HEALTH_PORT.to_bytes(2, "big") + nonce
        datagram.sendto(packet, bound)
        result, _ = datagram.recvfrom(2048)
        body = json.loads(result[10:])
        return (body.get("node_id") == expected and body.get("source") == exit_address
                and body.get("nonce") == nonce.hex())


def socks_open(port, command, *, target="127.0.0.1", target_port=VLESS_HEALTH_PORT, password=None):
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    def receive(size):
        value = b""
        while len(value) < size:
            chunk = sock.recv(size - len(value))
            if not chunk:
                raise OSError("proxy closed")
            value += chunk
        return value
    try:
        sock.sendall(bytes([5, 1, 2 if password is not None else 0]))
        if receive(2) != bytes([5, 2 if password is not None else 0]):
            raise OSError("proxy authentication failed")
        if password is not None:
            secret = password.encode()
            if not 1 <= len(secret) <= 255:
                raise OSError("invalid proxy credential")
            sock.sendall(b"\x01\x0acontroller" + bytes([len(secret)]) + secret)
            if receive(2) != b"\x01\x00":
                raise OSError("proxy authentication failed")
        address = target if command == 1 else "0.0.0.0"
        service_port = target_port if command == 1 else 0
        sock.sendall(bytes([5, command, 0, 1]) + socket.inet_aton(address) + service_port.to_bytes(2, "big"))
        header = receive(4)
        if header[:3] != b"\x05\x00\x00" or header[3] != 1:
            raise OSError("proxy connection failed")
        host, bound_port = socket.inet_ntoa(receive(4)), int.from_bytes(receive(2), "big")
        return sock, ("127.0.0.1" if host == "0.0.0.0" else host, bound_port)
    except BaseException:
        sock.close()
        raise


class LinkSilenceAlert:
    """Decide when the foreign node itself tells administrators that no link works."""

    def __init__(self, started, *, silence=ALERT_SILENCE, grace=ALERT_STARTUP_GRACE):
        self.started, self.silence, self.grace = started, silence, grace
        self.last_probe = None
        self.last_tcp = None
        self.alerted = False

    def probe(self, now):
        """A whole check passed: the controller would count this link as working."""
        self.last_probe = now

    def tcp(self, now):
        self.last_tcp = now

    def udp(self, now):
        # The controller counts a link as working only when both its TCP request and
        # the UDP exchange that follows it answer. A stray packet that gets through a
        # failing link must not hide the outage from administrators.
        if self.last_tcp is not None and 0 <= now - self.last_tcp <= ALERT_PAIR_WINDOW:
            self.probe(now)

    def due(self, now):
        """'down', 'up' or None for this moment."""
        since = self.last_probe if self.last_probe is not None else self.started
        quiet = now - since
        if not self.alerted and now - self.started >= self.grace and quiet >= self.silence:
            return "down"
        if self.alerted and self.last_probe is not None and quiet < self.silence / 2:
            return "up"
        return None


def alert_text(kind, name, quiet, now):
    stamp = time.strftime("%d.%m %H:%M:%S UTC", time.gmtime(now))
    if kind == "down":
        return (f"⚠️ {name}: от российского сервера нет проверок ни по одному каналу уже {int(quiet)} с. "
                "Либо каналы до зарубежного сервера не работают, либо недоступен сам российский сервер. "
                f"VPN к зарубежным сайтам сейчас не работает. Время: {stamp}. "
                "Сообщение отправлено напрямую с зарубежного сервера.")
    return f"✅ {name}: проверки от российского сервера снова приходят. Время: {stamp}."


def send_alert(config, text, *, opener=None):
    """True when at least one administrator received the message."""
    import urllib.request
    opener = opener or urllib.request.urlopen
    delivered = False
    for chat_id in config["chat_ids"]:
        body = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
        request = urllib.request.Request("https://api.telegram.org/bot" + config["token"] + "/sendMessage", data=body)
        try:
            with opener(request, timeout=10) as response:
                delivered = json.loads(response.read(65536)).get("ok") is True or delivered
        except Exception:
            pass  # Never log: the URL contains the token.
    return delivered


def alert_loop(state, lock, *, config_path=ALERT_CONFIG, clock=time.time, sleep=time.sleep, sender=send_alert, once=False):
    while True:
        try:
            with open(config_path, encoding="utf-8") as file:
                config = json.load(file)
        except (OSError, ValueError):
            config = None
        now = clock()
        with lock:
            kind = state.due(now) if config else None
            quiet = now - (state.last_probe if state.last_probe is not None else state.started)
        if kind:
            delivered = sender(config, alert_text(kind, config.get("name", "Зарубежный сервер"), quiet, now))
            # The journal shows whether the foreign node spoke up; the token is never logged.
            print(f"link alert {kind}: {'delivered' if delivered else 'not delivered'}, quiet {int(quiet)} s",
                  file=sys.stderr, flush=True)
            if delivered:
                with lock:
                    state.alerted = kind == "down"
        if once:
            return kind
        sleep(10)


def vless_health_server(node_id):
    import http.server
    import threading
    node_id = str(uuid.UUID(node_id))
    silence = LinkSilenceAlert(time.time())
    lock = threading.Lock()

    def seen(kind):
        with lock:
            getattr(silence, kind)(time.time())
    threading.Thread(target=alert_loop, args=(silence, lock), daemon=True).start()

    class Health(http.server.BaseHTTPRequestHandler):
        timeout = 3
        def do_GET(self):
            seen("tcp")
            body = canonical({"node_id": node_id, "source": self.client_address[0]})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", VLESS_HEALTH_PORT), Health)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", VLESS_HEALTH_PORT))
        while True:
            nonce, source = receiver.recvfrom(257)
            if len(nonce) == 16:
                seen("udp")
                receiver.sendto(canonical({"node_id": node_id, "source": source[0], "nonce": nonce.hex()}), source)


def validate_user_policy(policy):
    if (not isinstance(policy, dict) or set(policy) != {"foreign", "direct", "mode", "ipv6"}
            or policy["mode"] != "selected_foreign" or policy["ipv6"] != "blocked"):
        raise NodeError("invalid_user_policy")
    result = dict(policy)
    reserved = list(map(ipaddress.IPv4Network, ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3")))
    for field in ("foreign", "direct"):
        if not isinstance(policy[field], list) or len(policy[field]) > 20000:
            raise NodeError("invalid_user_policy")
        values = []
        for value in policy[field]:
            if not isinstance(value, str):
                raise NodeError("invalid_user_policy")
            try:
                network = ipaddress.IPv4Network(value, strict=True)
            except (TypeError, ValueError):
                raise NodeError("invalid_user_policy") from None
            if (not network.network_address.is_global or not network.broadcast_address.is_global
                    or any(network.overlaps(item) for item in reserved)):
                raise NodeError("invalid_user_policy")
            values.append(network)
        result[field] = list(map(str, ipaddress.collapse_addresses(values)))
    return result


def write_private(path, data, mode=0o600):
    path = Path(path)
    if path.is_symlink():
        raise NodeError("unsafe_path")
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            temp = out.name
            os.fchmod(out.fileno(), mode)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temp and os.path.exists(temp):
            os.unlink(temp)


def unlink_private(path):
    path.unlink()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Runner:
    lock_fd = None

    def run(self, argv, *, data=None, timeout=60, optional=False):
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err,
                                       start_new_session=True,
                                       pass_fds=(self.lock_fd,) if self.lock_fd is not None else ())
            try:
                process.communicate(data, timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                raise NodeError("command_timeout") from None
            if process.returncode and not optional:
                raise NodeError("command_failed")
            out.seek(0)
            result = out.read(1024 * 1024 + 1)
            if len(result) > 1024 * 1024:
                raise NodeError("output_limit")
            return result.decode(errors="replace") if process.returncode == 0 else None


def validate_config(text, role):
    if not isinstance(text, str) or len(text) > 16384 or "\x00" in text:
        raise NodeError("invalid_awg_config")
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str
    try:
        parser.read_string(text)
        if parser.sections() != ["Interface", "Peer"]:
            raise ValueError()
        interface, peer = parser["Interface"], parser["Peer"]
        allowed = {"PrivateKey", "Address", "ListenPort", "MTU", "FwMark", "Table", "Jc", "Jmin", "Jmax",
                   "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "HeaderProtectionKey",
                   "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
                   "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"}
        if set(interface) - allowed or set(peer) - {"PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"}:
            raise ValueError()
        for value in (interface["PrivateKey"], interface["HeaderProtectionKey"], peer["PublicKey"], peer["PresharedKey"]):
            if len(base64.b64decode(value, validate=True)) != 32:
                raise ValueError()
        address = ipaddress.ip_interface(interface["Address"])
        if address.version != 4 or not address.ip.is_private or address.network.prefixlen != 30:
            raise ValueError()
        if interface["Table"] != "off" or not 1 <= int(interface["ListenPort"]) <= 65535:
            raise ValueError()
        if not 1200 <= int(interface["MTU"]) <= 1420:
            raise ValueError()
        for key in set(interface) - {"PrivateKey", "Address", "Table", "HeaderProtectionKey"}:
            if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?|on|off", interface[key]):
                raise ValueError()
        networks = [ipaddress.ip_network(n.strip()) for n in peer["AllowedIPs"].split(",")]
        if not networks or any(n.version != 4 for n in networks):
            raise ValueError()
        if role == "foreign" and (len(networks) != 1 or networks[0].prefixlen != 32
                                   or networks[0].network_address not in address.network):
            raise ValueError()
        if role == "ru" and networks != [ipaddress.IPv4Network("0.0.0.0/0")]:
            raise ValueError()
        if "Endpoint" in peer:
            ip, port = peer["Endpoint"].rsplit(":", 1)
            if not ipaddress.ip_address(ip).is_global or not 1 <= int(port) <= 65535:
                raise ValueError()
        if "PersistentKeepalive" in peer and not 0 <= int(peer["PersistentKeepalive"]) <= 120:
            raise ValueError()
        mark = int(interface["FwMark"])
        if not 1 <= mark <= 65535:
            raise ValueError()
        return {"port": int(interface["ListenPort"]), "address": str(address), "mark": mark}
    except (ValueError, KeyError, configparser.Error):
        raise NodeError("invalid_awg_config") from None


class Node:
    def __init__(self, *, prefix=Path("/"), runner=None, source=None):
        self.prefix = Path(prefix)
        self.runner = runner or Runner()
        self.source = source
        self.state = self.path(STATE)

    def path(self, path):
        target = self.prefix / path.lstrip("/")
        if target.resolve() != target.absolute():
            raise NodeError("unsafe_path")
        return target

    def probe(self):
        os_info = {}
        # /etc/os-release is normally a distro-owned symlink to /usr/lib/os-release.
        # It is a fixed read-only input, unlike managed secret/output paths.
        for line in (self.prefix / "etc/os-release").read_text().splitlines():
            key, _, value = line.partition("=")
            if key in ("ID", "VERSION_ID"):
                os_info[key] = value.strip('"')
        arch = self.runner.run(["uname", "-m"]).strip()
        docker = self.runner.run(["docker", "info", "--format", "{{json .ServerVersion}}"], optional=True) if shutil.which("docker") else None
        managed_node = None
        managed_fence = 0
        journal = self.state / "journal.db"
        if journal.is_file() and not journal.is_symlink():
            with sqlite3.connect("file:" + str(journal) + "?mode=ro", uri=True) as db:
                row = db.execute("SELECT node_id, fence FROM owner").fetchone()
                managed_node = row[0] if row else None
                managed_fence = row[1] if row else 0
        missing = [package for command, package in (("docker", "docker.io"), ("sudo", "sudo"), ("ip", "iproute2"), ("nft", "nftables"),
                                                    ("iptables", "iptables"), ("sysctl", "procps"))
                   if not shutil.which(command)]
        return {"os": os_info, "architecture": arch, "docker": bool(docker),
                "free_bytes": shutil.disk_usage(self.prefix).free,
                "machine": digest(self.path("/etc/machine-id").read_bytes()), "version": VERSION,
                "uid": os.geteuid(), "missing_packages": missing, "managed_node": managed_node,
                "managed_fence": managed_fence}

    def execute(self, request):
        if (not isinstance(request, dict) or set(request) != {"version", "node_id", "operation_id", "fence", "operation", "payload"}
                or request["version"] != VERSION or type(request["fence"]) is not int or request["fence"] < 1):
            raise NodeError("invalid_request")
        # The controller inventory reserves this fixed alias for its own host.
        # All remote/foreign nodes still require globally unique UUID identities.
        node_id = "local" if request["node_id"] == "local" else str(uuid.UUID(request["node_id"]))
        operation_id = str(uuid.UUID(request["operation_id"]))
        if request["operation"] not in ("bootstrap", "configure_awg", "adopt_awg", "configure_agent", "configure_vless_link", "activate_vless_links", "probe_vless_link", "probe_awg_link", "configure_bot_egress", "apply_user_policy", "probe_bot_egress", "routing_status", "status", "network_status", "probe_link", "resources", "purge_preview", "purge", "release", "unbind_preview", "unbind_foreign", "configure_alerts", "tune_host", "set_udp_mode", "set_link_balance", "set_dns_domains"):
            raise NodeError("unsupported_operation")
        if not isinstance(request["payload"], dict):
            raise NodeError("invalid_request")
        self.state.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self.state.is_symlink() or self.state.stat().st_mode & 0o077 or self.state.stat().st_uid != os.geteuid():
            raise NodeError("unsafe_state_directory")
        fd = os.open(self.state / "operation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise NodeError("node_busy") from None
                    time.sleep(0.1)
            self.runner.lock_fd = fd
            return self._locked(request, node_id, operation_id)
        finally:
            self.runner.lock_fd = None
            os.close(fd)

    def _locked(self, request, node_id, operation_id):
        journal_path = self.state / "journal.db"
        if journal_path.is_symlink():
            raise NodeError("unsafe_path")
        with sqlite3.connect(journal_path) as db:
            os.chmod(journal_path, 0o600)
            db.execute("CREATE TABLE IF NOT EXISTS owner (node_id TEXT PRIMARY KEY, fence INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, hash TEXT NOT NULL, state TEXT NOT NULL, result TEXT)")
            owner = db.execute("SELECT node_id, fence FROM owner").fetchone()
            if owner and owner[0] != node_id:
                raise NodeError("node_identity_mismatch")
            if not owner:
                if request["operation"] != "bootstrap":
                    raise NodeError("bootstrap_required")
                db.execute("INSERT INTO owner VALUES (?, 0)", (node_id,))
                owner = (node_id, 0)
            if request["operation"] == "status":
                if request["payload"]:
                    raise NodeError("invalid_request")
                return {"version": VERSION, "node_id": node_id, "fence": owner[1],
                        "capabilities": [REPORT_SOURCE_CAPABILITY, LINK_SETUP_CAPABILITY, BOT_EGRESS_CAPABILITY, USER_POLICY_CAPABILITY, VLESS_LINK_CAPABILITY, RESOURCE_CAPABILITY, PURGE_CAPABILITY,
                                         UNBIND_CAPABILITY, ALERT_CAPABILITY, ADDRESS_MODE_CAPABILITY, TUNING_CAPABILITY, HY2_CAPABILITY, BALANCE_CAPABILITY, DNS_CAPABILITY, DNS_DIRECT_CAPABILITY]}
            if request["operation"] == "release":
                return self.release(db, node_id, request)
            if request["operation"] == "purge_preview":
                if request["payload"]:
                    raise NodeError("invalid_request")
                return self.purge_plan(node_id)
            if request["operation"] == "unbind_preview":
                if set(request["payload"]) - {"address_mode"} != {"endpoints"}:
                    raise NodeError("invalid_unbind")
                return self.unbind_plan(node_id, request["payload"]["endpoints"], request["payload"].get("address_mode"))
            if request['operation'] == 'resources':
                if request['payload']:
                    raise NodeError('invalid_request')
                return resource_snapshot()
            if request["operation"] == "network_status":
                if request["payload"]:
                    raise NodeError("invalid_request")
                return {"node_id": node_id, "version": VERSION,
                        "addresses": json.loads(self.runner.run(["ip", "-j", "address", "show"])),
                        "routes": json.loads(self.runner.run(["ip", "-j", "route", "show", "table", "main"]))}
            if request['operation'] == 'routing_status':
                if node_id != 'local' or request['payload']:
                    raise NodeError('invalid_request')
                policy = json.loads(self.path(STATE + '/user-policy.json').read_text())
                normalized = validate_user_policy(policy['policy'])
                if digest(canonical(normalized)) != policy['digest']:
                    raise NodeError('invalid_policy_digest')
                return {'intact': self.routing_intact(), 'digest': policy['digest'],
                        'ipv6': normalized['ipv6']}
            if request["operation"] == "probe_link":
                return self.probe_link(node_id, request["payload"])
            if request["operation"] == "probe_awg_link":
                return self.probe_awg_link(node_id, request["payload"])
            if request["operation"] == "probe_vless_link":
                if node_id != "local" or set(request["payload"]) != {"role"}:
                    raise NodeError("invalid_link")
                return self.probe_vless_link(request["payload"]["role"])
            if request["operation"] == "probe_bot_egress":
                return self.probe_bot_egress(node_id, request["payload"])
            if request["operation"] == "set_dns_domains":
                return self.set_dns_domains(node_id, request["payload"])
            if request["operation"] == "set_link_balance":
                return self.set_link_balance(node_id, request["payload"])
            if request["operation"] == "set_udp_mode":
                # A preference of the controller host, applied at once and by the watchdog.
                return self.set_udp_mode(node_id, request["payload"])
            payload_hash = digest(canonical({"operation": request["operation"], "payload": request["payload"]}))
            previous = db.execute("SELECT hash, state, result FROM operations WHERE id=?", (operation_id,)).fetchone()
            if previous and previous[0] != payload_hash:
                raise NodeError("operation_identity_mismatch")
            if previous and previous[1] == "done":
                return json.loads(previous[2])
            if request["fence"] <= owner[1]:
                raise NodeError("stale_operation")
            db.execute("UPDATE owner SET fence=?", (request["fence"],))
            db.execute("INSERT OR IGNORE INTO operations VALUES (?, ?, 'running', NULL)", (operation_id, payload_hash))
            db.commit()  # Persist intent/fencing before external changes.
            operation = request["operation"]
            if operation == "bootstrap":
                result = self.bootstrap(node_id, request["payload"])
            elif operation in ("configure_awg", "adopt_awg"):
                result = self.configure_awg(node_id, request["payload"], adopt=operation == "adopt_awg")
            elif operation == "configure_agent":
                result = self.configure_agent(node_id, request["payload"])
            elif operation == "configure_bot_egress":
                result = self.configure_bot_egress(node_id, request["payload"])
            elif operation == "configure_vless_link":
                result = self.configure_vless_link(node_id, request["payload"])
            elif operation == "activate_vless_links":
                result = self.activate_vless_links(node_id, request["payload"])
            elif operation == "apply_user_policy":
                result = self.apply_user_policy(node_id, request["payload"])
            elif operation == "purge":
                result = self.purge(node_id, request["payload"])
            elif operation == "unbind_foreign":
                result = self.unbind_foreign(node_id, request["payload"])
            elif operation == "configure_alerts":
                result = self.configure_alerts(node_id, request["payload"])
            elif operation == "tune_host":
                result = self.tune_host(node_id, request["payload"])
            else:
                if request["payload"]:
                    raise NodeError("invalid_request")
                result = {"version": VERSION, "node_id": node_id}
            db.execute("UPDATE operations SET state='done', result=? WHERE id=?", (json.dumps(result), operation_id))
            return result

    def bootstrap(self, node_id, payload):
        if set(payload) != {"public_key", "machine", "install_packages"} or type(payload["install_packages"]) is not bool:
            raise NodeError("invalid_bootstrap")
        key = payload["public_key"]
        if not isinstance(key, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", key):
            raise NodeError("invalid_service_key")
        blob = base64.b64decode(key.split()[1], validate=True)
        if len(blob) != 51 or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20":
            raise NodeError("invalid_service_key")
        probe = self.probe()
        if probe["machine"] != payload["machine"]:
            raise NodeError("machine_changed")
        if probe["architecture"] != "x86_64" or probe["os"].get("ID") not in ("debian", "ubuntu"):
            raise NodeError("unsupported_platform")
        minimum = {"debian": 12, "ubuntu": 22}[probe["os"]["ID"]]
        if int(probe["os"].get("VERSION_ID", "0").split(".")[0]) < minimum or probe["free_bytes"] < 1024 ** 3:
            raise NodeError("platform_requirements")
        missing = [package for command, package in (("docker", "docker.io"), ("sudo", "sudo"), ("ip", "iproute2"), ("nft", "nftables"))
                   if not shutil.which(command)]
        if missing and not payload["install_packages"]:
            raise NodeError("packages_not_approved")
        if missing:
            self.runner.run(["apt-get", "update"], timeout=300)
            self.runner.run(["apt-get", "install", "-y", "--no-install-recommends", "--no-upgrade", *missing], timeout=900)
        self.runner.run(["docker", "info", "--format", "{{json .ServerVersion}}"])
        source = self.source if self.source is not None else Path(__file__).read_bytes()
        if isinstance(source, str):
            source = source.encode()
        helper = self.path(HELPER)
        if helper.exists() and helper.read_bytes() != source:
            if not helper.read_bytes().startswith(b'"""Standalone managed-node executor'):
                raise NodeError("helper_path_conflict")
            write_private(self.state / "backups" / (digest(helper.read_bytes()) + ".py"), helper.read_bytes())
        write_private(helper, source, 0o755)
        account = self.runner.run(["getent", "passwd", SERVICE_USER], optional=True)
        home = "/var/lib/amnezia-control/service"
        if account:
            fields = account.strip().split(":")
            if len(fields) != 7 or fields[5] != home or fields[6] != "/bin/sh":
                raise NodeError("service_account_conflict")
        else:
            self.runner.run(["useradd", "--system", "--password", "*", "--home-dir", home, "--shell", "/bin/sh", SERVICE_USER])
        home_path = self.path(home)
        home_path.mkdir(parents=True, mode=0o755, exist_ok=True)
        os.chmod(home_path, 0o755)
        ssh_dir = home_path / ".ssh"
        ssh_dir.mkdir(mode=0o755, exist_ok=True)
        if (ssh_dir.resolve() != ssh_dir.absolute() or home_path.stat().st_uid != os.geteuid()
                or ssh_dir.stat().st_uid != os.geteuid()):
            raise NodeError("service_home_conflict")
        auth = ssh_dir / "authorized_keys"
        line = f'restrict,command="{FORCED}" {key}\n'.encode()
        # A previous managed key is retained during enrollment/rotation.
        old = auth.read_bytes() if auth.exists() else b""
        if any(not entry.startswith(f'restrict,command="{FORCED}" ssh-ed25519 '.encode()) for entry in old.splitlines()):
            raise NodeError("service_authorized_keys_conflict")
        if line.strip() not in old.splitlines():
            write_private(auth, old + line, 0o644)
        sudoers = self.path("/etc/sudoers.d/amnezia-control")
        rule = f"{SERVICE_USER} ALL=(root) NOPASSWD: /usr/bin/python3 {HELPER} --stdio\n".encode()
        if sudoers.exists() and sudoers.read_bytes() != rule:
            raise NodeError("sudoers_conflict")
        candidate = self.state / "sudoers.candidate"
        write_private(candidate, rule, 0o440)
        self.runner.run(["visudo", "-cf", str(candidate)])
        write_private(sudoers, rule, 0o440)
        if node_id == "local" and self.path("/etc/systemd/system/amnezia-control-routing-watchdog.service").exists():
            # The watchdog runs the helper file: restart it on the new code.
            self._install_routing_watchdog()
        return {"version": VERSION, "node_id": node_id, "service_user": SERVICE_USER,
                "helper_hash": digest(source), "packages_installed": missing}

    def configure_awg(self, node_id, payload, *, adopt=False):
        if set(payload) != {"role", "config"} or payload["role"] not in ("link_a", "link_b"):
            raise NodeError("invalid_link")
        role = payload["role"]
        settings = validate_config(payload["config"], "ru" if node_id == "local" else "foreign")
        name = "ac-" + role.replace("_", "-")
        config = self.state / "links" / (name + ".conf")
        checksum = digest(payload["config"].encode())
        raw = self.runner.run(["docker", "inspect", "--type", "container", name], optional=True)
        existing = json.loads(raw)[0] if raw else None
        if existing:
            labels = existing.get("Config", {}).get("Labels", {})
            if labels.get("amnezia-control.node") != node_id or labels.get("amnezia-control.role") != role:
                raise NodeError("foreign_container_conflict")
            expected_command = ["-ec", start_command(name, settings["address"])]
            compatible_mount = any(m.get("Source") == str(config) and m.get("Destination") == "/etc/awg/" + name + ".conf"
                                   and m.get("RW") is False for m in existing.get("Mounts", []))
            if (existing["Config"].get("Image") != IMAGE or existing["Config"].get("Entrypoint") != ["/bin/bash"]
                    or existing["Config"].get("Cmd") != expected_command
                    or existing.get("HostConfig", {}).get("NetworkMode") != "host" or not compatible_mount):
                raise NodeError("incompatible_managed_container")
            if labels.get("amnezia-control.config") != checksum or not config.is_file() or digest(config.read_bytes()) != checksum:
                raise NodeError("existing_link_config_mismatch")
            # Keep a private local adoption snapshot before recording ownership.
            write_private(self.state / "backups" / (name + "-" + checksum + ".conf"), config.read_bytes())
        elif adopt:
            raise NodeError("compatible_link_not_found")
        else:
            if self.runner.run(["ip", "link", "show", "dev", name], optional=True) is not None:
                raise NodeError("foreign_interface_conflict")
            if self.runner.run(["ss", "-H", "-lun", "sport = :" + str(settings["port"])]).strip():
                raise NodeError("service_port_conflict")
            if config.exists() and digest(config.read_bytes()) != checksum:
                raise NodeError("existing_link_config_mismatch")
            self.runner.run(["docker", "pull", IMAGE], timeout=900)
            write_private(config, payload["config"].encode())
            # Host interfaces are deliberately limited to two owned service names.
            self.runner.run(["docker", "run", "-d", "--name", name, "--network", "host",
                "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--restart", "unless-stopped",
                "--label", "amnezia-control.node=" + node_id, "--label", "amnezia-control.role=" + role,
                "--label", "amnezia-control.config=" + checksum,
                "-v", str(config) + ":/etc/awg/" + name + ".conf:ro",
                "--entrypoint", "/bin/bash", IMAGE, "-ec", start_command(name, settings["address"])])
        if existing and not existing.get("State", {}).get("Running"):
            self.runner.run(["docker", "start", name])
        for _ in range(10):
            public = self.runner.run(["docker", "exec", name, "awg", "show", name, "public-key"], optional=True)
            if public and len(base64.b64decode(public.strip(), validate=True)) == 32:
                private = next(line.split("=", 1)[1].strip() for line in payload["config"].splitlines()
                               if line.startswith("PrivateKey"))
                expected = derive_container_public_key(self.runner, name, private)
                if public.strip() != expected.strip():
                    raise NodeError("interface_identity_mismatch")
                return {"role": role, "interface": name, "config_hash": checksum,
                        "state": "configured_unverified", "public_key": public.strip()}
            time.sleep(1)
        raise NodeError("link_start_failed")

    def _vless_enabled(self):
        path = self.path(STATE + "/vless-gateway.json")
        return path.exists() and json.loads(path.read_text()).get("enabled") is True

    def _owned_vless(self, node_id, role):
        name = vless_interface(role)
        raw = self.runner.run(["docker", "inspect", "--type", "container", name], optional=True)
        if raw is None:
            return None
        container = json.loads(raw)[0]
        metadata_path = self.path(STATE + "/vless/" + role + ".json")
        metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {}
        labels = container.get("Config", {}).get("Labels", {})
        expected = {"amnezia-control.node": node_id, "amnezia-control.role": role,
                    "amnezia-control.transport": "vless", "amnezia-control.config": metadata.get("digest")}
        directory = str(self.path(STATE + "/vless/" + role))
        mounted = any(m.get("Source") == directory and m.get("Destination") == "/etc/sing-box" and m.get("RW") is False
                      for m in container.get("Mounts", []))
        if (any(labels.get(key) != value or value is None for key, value in expected.items())
                or container["Config"].get("Image") != VLESS_IMAGE
                or container.get("HostConfig", {}).get("NetworkMode") != "host" or not mounted
                or container["Config"].get("Cmd") != ["run", "-c", "/etc/sing-box/config.json"]):
            raise NodeError("foreign_vless_container")
        return container

    def _run_vless(self, node_id, role, directory, checksum):
        args = ["docker", "run", "-d", "--name", vless_interface(role), "--network", "host",
                "--restart", "unless-stopped", "--read-only", "--security-opt", "no-new-privileges:true",
                "--cap-drop", "ALL", "--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "-v", str(directory) + ":/etc/sing-box:ro"]
        if node_id == "local":
            args += ["--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--device", "/dev/net/tun:/dev/net/tun"]
        else:
            args += ["--cap-add", "NET_BIND_SERVICE"]
        for key, value in {"node": node_id, "role": role, "transport": "vless", "config": checksum}.items():
            args += ["--label", "amnezia-control." + key + "=" + value]
        self.runner.run(args + [VLESS_IMAGE, "run", "-c", "/etc/sing-box/config.json"], timeout=120)

    def configure_alerts(self, node_id, payload):
        """Let the foreign link-health service message administrators by itself.

        Send-only Bot API access: the service never polls. The message goes out
        when no link probe from the controller host arrived for ALERT_SILENCE
        seconds, i.e. every link is down or the controller host is down.
        """
        if node_id == "local" or set(payload) != {"token", "chat_ids", "name"}:
            raise NodeError("invalid_alerts")
        token, chat_ids, name = payload["token"], payload["chat_ids"], payload["name"]
        if (not isinstance(token, str) or not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{30,64}", token)
                or not isinstance(chat_ids, list) or not 1 <= len(chat_ids) <= 20
                or any(type(value) is not int or value == 0 for value in chat_ids)
                or not isinstance(name, str) or not 0 < len(name) <= 64 or any(ord(c) < 32 for c in name)):
            raise NodeError("invalid_alerts")
        marker = self.path(STATE + "/vless-health.json")
        if not marker.exists() or json.loads(marker.read_text()).get("node_id") != node_id:
            raise NodeError("link_health_missing")
        config = self.path(ALERT_CONFIG)
        write_private(config, canonical({"token": token, "chat_ids": sorted(set(chat_ids)), "name": name}), 0o640)
        try:
            os.chown(config, 0, pwd.getpwnam(SERVICE_USER).pw_gid)  # readable by the health service only
        except KeyError:
            raise NodeError("service_account_missing") from None
        self._vless_health_service(node_id)  # refresh the service code as well
        self.runner.run(["systemctl", "restart", "amnezia-control-link-health.service"])
        return {"node_id": node_id, "chat_ids": len(set(chat_ids)), "silence": ALERT_SILENCE}

    def tune_host(self, node_id, payload):
        """Raise TCP/UDP limits for the cross-border path; idempotent, never lowers a value."""
        if payload:
            raise NodeError("invalid_tuning")
        target = self.path(TUNING_DROPIN)
        if target.exists() and not target.read_text().startswith(TUNING_HEADER):
            raise NodeError("foreign_sysctl_configuration")
        self._quiet(["modprobe", "tcp_bbr"])  # the kernel may have it built in or lack kmod
        applied, skipped = {}, []
        for key, wanted in TUNING_SETTINGS:
            current = self._sysctl(key)
            value = tuning_value(key, wanted, current, self._sysctl("net.ipv4.tcp_available_congestion_control"))
            if value is None:
                skipped.append(key)
                continue
            if value != current and self.runner.run(["sysctl", "-q", "-w", key + "=" + value], optional=True) is None:
                skipped.append(key)
                continue
            applied[key] = value
        body = TUNING_HEADER + "".join(key + " = " + value + "\n" for key, value in applied.items())
        if not target.exists() or target.read_text() != body:
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_private(target, body.encode(), 0o644)
        return {"node_id": node_id, "applied": applied, "skipped": skipped,
                "congestion": self._sysctl("net.ipv4.tcp_congestion_control")}

    def _sysctl(self, key):
        try:
            return " ".join(self.path("/proc/sys/" + key.replace(".", "/")).read_text().split())
        except OSError:
            return None

    def _vless_health_service(self, node_id):
        marker = self.path(STATE + "/vless-health.json")
        unit = self.path("/etc/systemd/system/amnezia-control-link-health.service")
        script = self.path("/usr/lib/amnezia-control/link-health.py")
        if marker.exists():
            if json.loads(marker.read_text()).get("node_id") != node_id:
                raise NodeError("node_identity_mismatch")
        elif unit.exists() or script.exists():
            raise NodeError("foreign_health_service")
        if unit.exists() and not unit.read_text().startswith("# managed amnezia-control link health\n"):
            raise NodeError("foreign_health_service")
        if not marker.exists():
            occupied = self.runner.run(["ss", "-H", "-lntu", "sport", "=", str(VLESS_HEALTH_PORT)])
            if occupied.strip():
                raise NodeError("health_port_busy")
        script.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        source = self.source if self.source is not None else Path(__file__).read_bytes()
        write_private(script, source.encode() if isinstance(source, str) else source, 0o644)
        body = ("# managed amnezia-control link health\n[Unit]\nDescription=Private service-link health receiver\n"
                "After=network.target\n[Service]\nUser=amnezia-control\nGroup=amnezia-control\n"
                "ExecStart=/usr/bin/python3 /usr/lib/amnezia-control/link-health.py --vless-health " + node_id + "\n"
                "Restart=always\nRestartSec=3\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n"
                "PrivateTmp=yes\nPrivateDevices=yes\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_INET AF_UNIX\n"
                "[Install]\nWantedBy=multi-user.target\n")
        changed = not unit.exists() or unit.read_text() != body
        write_private(unit, body.encode(), 0o644)
        write_private(marker, canonical({"node_id": node_id}))
        self.runner.run(["systemctl", "daemon-reload"])
        self.runner.run(["systemctl", "enable", "--now", "amnezia-control-link-health.service"])
        if changed:
            self.runner.run(["systemctl", "restart", "amnezia-control-link-health.service"])

    def configure_vless_link(self, node_id, payload):
        local = node_id == "local"
        validate_vless_payload(payload, local)
        role, name = payload["role"], vless_interface(payload["role"])
        directory = self.path(STATE + "/vless/" + role)
        metadata_path = self.path(STATE + "/vless/" + role + ".json")
        old = json.loads(metadata_path.read_text()) if metadata_path.exists() else None
        container = self._owned_vless(node_id, role)
        protected = self.path(STATE + "/bot-egress.json")
        if protected.exists() and json.loads(protected.read_text())["policy"]["exit"] != payload["endpoints"]["exit"]:
            raise NodeError("protected_exit_conflict")
        if not local and payload["server_name"] != "node-" + node_id + ".amnezia.internal":
            raise NodeError("node_identity_mismatch")
        other_role = "link_b" if role == "link_a" else "link_a"
        other = self.path(STATE + "/vless/" + other_role + ".json")
        if other.exists() and json.loads(other.read_text())["uuid_hash"] == digest(payload["uuid"].encode()):
            raise NodeError("independent_service_keys_required")
        if old:
            if (old["endpoints"]["exit"] != payload["endpoints"]["exit"]
                    or old.get("address_mode", "three") != payload.get("address_mode", "three")
                    or old["uuid_hash"] != digest(payload["uuid"].encode())
                    or old["authority"] != digest(payload["ca_certificate"].encode())):
                raise NodeError("protected_service_identity")
        elif directory.exists() and any(directory.iterdir()):
            raise NodeError("foreign_vless_configuration")
        if not local:
            interfaces = json.loads(self.runner.run(["ip", "-j", "address", "show"]))
            present = {entry["local"] for interface in interfaces for entry in interface.get("addr_info", []) if entry.get("family") == "inet"}
            if not set(payload["endpoints"].values()) <= present:
                raise NodeError("protected_exit_missing")
        if container is None:
            ports = (vless_socks_port(role), hy2_probe_port(role), udp_control_port(role)) if local else (payload["port"],)
            for port in ports:
                occupied = self.runner.run(["ss", "-H", "-lnt", "sport", "=", str(port)])
                if occupied.strip():
                    if local or tcp_listener_conflict(occupied, payload["endpoints"][role]):
                        raise NodeError("vless_port_busy")
            if local and self.runner.run(["ip", "link", "show", "dev", name], optional=True) is not None:
                raise NodeError("foreign_vless_interface")
        hy2 = True
        if not local and not (container and old and old.get("hy2")):
            # Hysteria2 shares the TCP port number over UDP. A UDP listener of
            # another program keeps UDP inside VLESS instead of failing the link.
            occupied = self.runner.run(["ss", "-H", "-lnu", "sport", "=", str(payload["port"])], optional=True) or ""
            hy2 = not (occupied.strip() and tcp_listener_conflict(occupied, payload["endpoints"][role]))
        config = vless_config(payload, local=local, hy2=hy2)
        files = {"config.json": canonical(config), "ca.crt": payload["ca_certificate"].encode()}
        if not local:
            files.update({"server.crt": payload["certificate"].encode(), "server.key": payload["key"].encode()})
            if hy2 and "hy2_certificate" in payload:
                files.update({"hy2.crt": payload["hy2_certificate"].encode(), "hy2.key": payload["hy2_key"].encode()})
        checksum = digest(canonical({key: digest(value) for key, value in files.items()}))
        metadata = {"node_id": node_id, "role": role, "endpoints": payload["endpoints"], "port": payload["port"],
                    "server_name": payload["server_name"], "digest": checksum,
                    "uuid_hash": digest(payload["uuid"].encode()), "authority": digest(files["ca.crt"]),
                    "hy2": hy2 and "hy2.crt" in files}
        if "address_mode" in payload:
            metadata["address_mode"] = payload["address_mode"]
        if container and old["digest"] == checksum and container.get("State", {}).get("Running"):
            write_private(metadata_path, canonical(metadata))
            return {"role": role, "transport": "vless", "state": "configured_unverified"}
        if self.runner.run(["docker", "image", "inspect", VLESS_IMAGE], optional=True) is None:
            self.runner.run(["docker", "pull", VLESS_IMAGE], timeout=180)
        with tempfile.TemporaryDirectory(dir=self.state) as staging:
            staged = Path(staging)
            for filename, value in files.items():
                write_private(staged / filename, value)
            if local:
                ssl.create_default_context(cafile=str(staged / "ca.crt"))
            else:
                context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                context.load_cert_chain(str(staged / "server.crt"), str(staged / "server.key"))
                if "hy2.crt" in files:
                    context.load_cert_chain(str(staged / "hy2.crt"), str(staged / "hy2.key"))
            self.runner.run(["docker", "run", "--rm", "-v", str(staged) + ":/etc/sing-box:ro", VLESS_IMAGE,
                             "check", "-c", "/etc/sing-box/config.json"], timeout=60)
        if not local:
            self._vless_health_service(node_id)
        previous = {path.name: path.read_bytes() for path in directory.iterdir()} if directory.exists() else {}
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        try:
            if container:
                self.runner.run(["docker", "rm", "-f", name])
            for filename, value in files.items():
                write_private(directory / filename, value)
            write_private(metadata_path, canonical(metadata))
            self._run_vless(node_id, role, directory, checksum)
            for _ in range(20):
                running = self._owned_vless(node_id, role)
                if running and running.get("State", {}).get("Running"):
                    if not local or self.runner.run(["ip", "link", "show", "dev", name], optional=True) is not None:
                        break
                time.sleep(0.25)
            else:
                raise NodeError("vless_start_failed")
            # While the controller host is rebinding to a new foreign node the
            # other link may not exist yet; activation restores the policy.
            if local and self.path(STATE + "/user-policy.json").exists() and not self.path(STATE + "/" + UNBIND_MARKER).exists():
                self.restore_user_policy()
        except Exception:
            current = self._owned_vless(node_id, role)
            if current:
                self.runner.run(["docker", "rm", "-f", name], optional=True)
            if old:
                for filename, value in previous.items():
                    write_private(directory / filename, value)
                write_private(metadata_path, canonical(old))
                self._run_vless(node_id, role, directory, old["digest"])
            raise
        return {"role": role, "transport": "vless", "state": "configured_unverified"}

    def probe_vless_link(self, role):
        vless_interface(role)
        metadata_path = self.path(STATE + "/vless/" + role + ".json")
        if not metadata_path.exists():
            return {"role": role, "healthy": False, "transport": "vless"}
        metadata = json.loads(metadata_path.read_text())
        container = self._owned_vless("local", role)
        if not container or not container.get("State", {}).get("Running"):
            return {"role": role, "healthy": False, "transport": "vless"}
        expected = metadata["server_name"][5:-len(".amnezia.internal")]
        config = json.loads(self.path(STATE + "/vless/" + role + "/config.json").read_text())
        password = config["inbounds"][1]["users"][0]["password"]
        tcp = udp = False
        try:
            connection = http.client.HTTPConnection("127.0.0.1", VLESS_HEALTH_PORT, timeout=3)
            connection._create_connection = lambda *args, **kwargs: socks_open(vless_socks_port(role), 1, password=password)[0]
            try:
                connection.request("GET", "/health")
                response = connection.getresponse()
                body = json.loads(response.read(1025))
                tcp = response.status == 200 and body.get("node_id") == expected and body.get("source") == metadata["endpoints"]["exit"]
            finally:
                connection.close()
            udp = udp_exchange(vless_socks_port(role), password, expected, metadata["endpoints"]["exit"])
        except (OSError, ValueError, http.client.HTTPException):
            pass
        return {"role": role, "transport": "vless", "healthy": tcp and udp, "tcp": tcp, "udp": udp}

    def _udp_link(self, role):
        """(metadata, config) of a running link that has the Hysteria2 UDP path, else None."""
        metadata_path = self.path(STATE + "/vless/" + role + ".json")
        config_path = self.path(STATE + "/vless/" + role + "/config.json")
        if not metadata_path.exists() or not config_path.exists():
            return None
        config = json.loads(config_path.read_text())
        if "udp-path" not in {item.get("tag") for item in config.get("outbounds", [])}:
            return None  # Configured before Hysteria2; reconfiguring the link adds it.
        container = self._owned_vless("local", role)
        if not container or not container.get("State", {}).get("Running"):
            return None
        return json.loads(metadata_path.read_text()), config

    def probe_hy2_link(self, role):
        link = self._udp_link(role)
        if link is None:
            return None
        metadata, config = link
        try:
            return udp_exchange(hy2_probe_port(role), config["inbounds"][1]["users"][0]["password"],
                                metadata["server_name"][5:-len(".amnezia.internal")], metadata["endpoints"]["exit"])
        except (OSError, ValueError):
            return False

    def probe_udp_paths(self):
        """Hysteria2 path of each link checked like the link itself; None when not monitored."""
        egress = self.path(STATE + "/bot-egress.json")
        if not egress.exists() or not self._vless_enabled():
            return None
        roles = mode_links(policy_mode(json.loads(egress.read_text())["policy"]))
        import concurrent.futures
        def attempts(role):
            for attempt in range(LINK_CHECK_ATTEMPTS):
                if attempt:
                    time.sleep(LINK_RETRY_PAUSE)
                result = self.probe_hy2_link(role)
                if result is None or result is True:
                    return result
            return False
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            checks = {role: pool.submit(attempts, role) for role in roles}
            results = {}
            for role, check in checks.items():
                try:
                    results[role] = check.result(timeout=LINK_CHECK_ATTEMPTS * 20)
                except Exception:
                    results[role] = False
        return results

    def udp_mode(self):
        path = self.path(STATE + "/udp-mode.json")
        try:
            mode = json.loads(path.read_text()).get("mode") if path.exists() else "auto"
        except ValueError:
            mode = "auto"
        return mode if mode in UDP_MODES else "auto"

    def monitor_udp(self, now, results):
        """Pick each link's UDP path from the mode and recent Hysteria2 checks; the lock is held.

        In auto mode UDP moves to Hysteria2 after two good rounds and back inside
        VLESS after three failed ones. The selection is (re)applied every round,
        since a restarted link container starts on its default, VLESS.
        """
        if not results:
            return []
        mode = self.udp_mode()
        path = self.path(STATE + "/udp-monitor.json")
        try:
            saved = json.loads(path.read_text()) if path.exists() else {}
        except ValueError:
            saved = {}
        paths, events = {}, []
        for role, healthy in results.items():
            entry = dict(saved.get("paths", {}).get(role) or {})
            failures, successes = int(entry.get("failures", 0)), int(entry.get("successes", 0))
            down, seen = bool(entry.get("down", True)), bool(entry.get("seen", False))  # unproven until it passes
            if healthy is None:
                paths[role] = {"selected": None, "healthy": None}
                continue
            if healthy:
                failures, successes = 0, min(2, successes + 1)
                if down and successes >= 2:
                    down = False
                    if mode == "auto" and seen:  # the first success after setup is not a recovery
                        events.append({"kind": "udp_restored", "role": role})
                    seen = True
            else:
                failures, successes = min(3, failures + 1), 0
                if not down and failures >= 3:
                    down = True
                    if mode == "auto":
                        events.append({"kind": "udp_fallback", "role": role})
            selected = mode if mode != "auto" else ("vless" if down else "hysteria2")
            applied = self._select_udp(role, selected)
            paths[role] = {"selected": selected if applied else None, "healthy": healthy,
                           "failures": failures, "successes": successes, "down": down, "seen": seen}
        write_private(path, canonical({"mode": mode, "paths": paths, "checked_at": now}))
        if events:
            configuration = json.loads(self.path(STATE + "/bot-egress.json").read_text())
            self._record_link_events(events, now, configuration["policy"]["exit"])
        return events

    def _select_udp(self, role, selected):
        link = self._udp_link(role)
        if link is None:
            return False
        _, config = link
        secret = config["experimental"]["clash_api"]["secret"]
        headers = {"Authorization": "Bearer " + secret, "Content-Type": "application/json"}
        target = UDP_OUTBOUNDS[selected]
        connection = http.client.HTTPConnection("127.0.0.1", udp_control_port(role), timeout=3)
        try:
            connection.request("GET", "/proxies/udp-path", headers=headers)
            response = connection.getresponse()
            current = json.loads(response.read(65536)).get("now") if response.status == 200 else None
            if current == target:
                return True
            connection.request("PUT", "/proxies/udp-path", body=json.dumps({"name": target}), headers=headers)
            response = connection.getresponse()
            response.read(65536)
            return response.status == 204
        except (OSError, ValueError, http.client.HTTPException):
            return False
        finally:
            connection.close()

    def set_udp_mode(self, node_id, payload):
        if node_id != "local" or set(payload) != {"mode"} or payload["mode"] not in UDP_MODES:
            raise NodeError("invalid_udp_mode")
        mode = payload["mode"]
        write_private(self.path(STATE + "/udp-mode.json"), canonical({"mode": mode}))
        path = self.path(STATE + "/udp-monitor.json")
        try:
            saved = json.loads(path.read_text()) if path.exists() else {}
        except ValueError:
            saved = {}
        paths = {}
        for role in LINK_ROLES:
            entry = dict(saved.get("paths", {}).get(role) or {})
            if self._udp_link(role) is None:
                continue
            selected = mode if mode != "auto" else ("vless" if entry.get("down", True) else "hysteria2")
            entry["selected"] = selected if self._select_udp(role, selected) else None
            paths[role] = entry
        write_private(path, canonical(dict(saved, mode=mode, paths=dict(saved.get("paths", {}), **paths))))
        return {"mode": mode, "paths": {role: entry["selected"] for role, entry in paths.items()}}

    def activate_vless_links(self, node_id, payload):
        if (node_id != "local" or set(payload) != {"enabled", "active", "expected_exit"}
                or type(payload["enabled"]) is not bool or payload["active"] not in ("link_a", "link_b")):
            raise NodeError("invalid_vless_activation")
        path = self.path(STATE + "/vless-gateway.json")
        egress_path = self.path(STATE + "/bot-egress.json")
        old_flag = path.read_bytes() if path.exists() else None
        old_egress = egress_path.read_bytes() if egress_path.exists() else None
        if old_egress and json.loads(old_egress)["policy"]["exit"] != payload["expected_exit"]:
            raise NodeError("protected_exit_conflict")
        if payload["enabled"]:
            first = json.loads(self.path(STATE + "/vless/link_a.json").read_text())
            mode = declared_mode(first.get("address_mode"), "endpoint_identity_mismatch")
            entries = [first] + [json.loads(self.path(STATE + "/vless/" + role + ".json").read_text())
                                 for role in mode_links(mode)[1:]]
            endpoints = validate_endpoints(first["endpoints"], mode, "endpoint_identity_mismatch")
            if (any(entry["endpoints"] != endpoints or entry.get("address_mode", "three") != mode for entry in entries)
                    or endpoints["exit"] != payload["expected_exit"]):
                raise NodeError("endpoint_identity_mismatch")
            if payload["active"] not in mode_links(mode):
                raise NodeError("invalid_vless_activation")
            if not self.probe_vless_link(payload["active"])["healthy"]:
                raise NodeError("vless_path_unavailable")
        else:
            if not old_egress:
                raise NodeError("legacy_gateway_missing")
            mode = policy_mode(json.loads(old_egress)["policy"])
            if mode != "three":
                raise NodeError("legacy_gateway_missing")  # AWG links always had three addresses.
            if not self.probe_awg_link("local", {"role": payload["active"]})["healthy"]:
                raise NodeError("legacy_path_unavailable")
            endpoints = {key: json.loads(old_egress)["policy"][key] for key in ("exit", "link_a", "link_b")}
        try:
            write_private(path, canonical({"enabled": payload["enabled"]}))
            policy = dict(endpoints, active=payload["active"])
            if mode != "three":
                policy["address_mode"] = mode
            self.configure_bot_egress("local", policy)
            if self.path(STATE + "/user-policy.json").exists():
                self.restore_user_policy()
        except Exception:
            if old_flag is None:
                unlink_private(path)
            else:
                write_private(path, old_flag)
            if old_egress is not None:
                write_private(egress_path, old_egress)
                self.restore_egress("local", activate=True)
            raise
        unbound = self.path(STATE + "/" + UNBIND_MARKER)
        if payload["enabled"] and unbound.exists():
            unlink_private(unbound)  # Rebinding to the new foreign node is complete.
        return {"transport": "vless" if payload["enabled"] else "awg", "active": payload["active"], "exit": payload["expected_exit"]}

    def probe_link(self, node_id, payload):
        if set(payload) != {"role"} or payload["role"] not in ("link_a", "link_b"):
            raise NodeError("invalid_link")
        role = payload["role"]
        if node_id == "local" and self._vless_enabled():
            return self.probe_vless_link(role)
        return self.probe_awg_link(node_id, payload)

    def probe_awg_link(self, node_id, payload):
        if set(payload) != {"role"} or payload["role"] not in ("link_a", "link_b"):
            raise NodeError("invalid_link")
        role = payload["role"]
        name = "ac-" + role.replace("_", "-")
        raw = self.runner.run(["docker", "inspect", "--type", "container", name], optional=True)
        if not raw:
            return {"role": role, "healthy": False, "reason": "container_missing"}
        container = json.loads(raw)[0]
        labels = container.get("Config", {}).get("Labels", {})
        if labels.get("amnezia-control.node") != node_id or labels.get("amnezia-control.role") != role or container["Config"].get("Image") != IMAGE:
            raise NodeError("foreign_container_conflict")
        if not container.get("State", {}).get("Running"):
            return {"role": role, "healthy": False, "reason": "container_stopped"}
        path = self.path(STATE + "/links/" + name + ".conf")
        config = path.read_text()
        settings = validate_config(config, "ru" if node_id == "local" else "foreign")
        compatible_mount = any(m.get("Source") == str(path) and m.get("Destination") == "/etc/awg/" + name + ".conf" and m.get("RW") is False
                               for m in container.get("Mounts", []))
        if (labels.get("amnezia-control.config") != digest(config.encode()) or not compatible_mount
                or container["Config"].get("Entrypoint") != ["/bin/bash"]
                or container["Config"].get("Cmd") != ["-ec", start_command(name, settings["address"])]
                or container.get("HostConfig", {}).get("NetworkMode") != "host"):
            raise NodeError("incompatible_managed_container")
        interface = ipaddress.IPv4Interface(settings["address"])
        peer = next(address for address in interface.network.hosts() if address != interface.ip)
        result = self.runner.run(["docker", "exec", name, "ping", "-c", "1", "-W", "2", "-I", name, str(peer)], optional=True)
        endpoints = self.runner.run(["docker", "exec", name, "awg", "show", name, "endpoints"], optional=True)
        endpoint = endpoints.split()[1] if endpoints and len(endpoints.split()) == 2 else None
        expected = next((line.split("=", 1)[1].strip() for line in config.splitlines() if line.startswith("Endpoint")), None)
        return {"role": role, "interface": name, "healthy": result is not None and (expected is None or endpoint == expected),
                "peer": str(peer), "endpoint": endpoint, "state": "transport_only"}

    def _iptables_rule(self, table, chain, rule):
        prefix = ["iptables", "-w", "5", "-t", table]
        if self.runner.run(prefix + ["-C", chain] + rule, optional=True) is None:
            self.runner.run(prefix + ["-I", chain, "1"] + rule)

    def _owned_chain(self, table, name, rules):
        previous = self.runner.run(["iptables", "-w", "5", "-t", table, "-S", name], optional=True)
        if previous is not None:
            if any(line.startswith("-A ") and "amnezia-control-egress" not in line for line in previous.splitlines()):
                raise NodeError("foreign_firewall_chain")
            if not self.path(STATE + "/bot-egress.json").exists():
                raise NodeError("foreign_firewall_chain")
        else:
            self.runner.run(["iptables", "-w", "5", "-t", table, "-N", name])
        lines = ["*" + table, "-F " + name]
        lines += ["-A " + name + " " + rule + " -m comment --comment amnezia-control-egress" for rule in rules]
        self.runner.run(["iptables-restore", "--wait", "5", "--noflush"], data=("\n".join(lines) + "\nCOMMIT\n").encode())

    def _egress_baseline(self, mode):
        self._preserve_networkd_routing()
        if mode == "local":
            self._iptables_rule("filter", "OUTPUT", ["-m", "mark", "--mark", str(BOT_MARK), "-m", "comment", "--comment", "amnezia-control-egress-fallback", "-j", "DROP"])
        else:
            for name in ("ac-link-a", "ac-link-b"):
                self._iptables_rule("filter", "FORWARD", ["-i", name, "-m", "comment", "--comment", "amnezia-control-egress-fallback", "-j", "DROP"])

    def _preserve_networkd_routing(self):
        # networkd otherwise removes externally installed rules/routes on restart,
        # including after unattended OS upgrades. Its public addressing stays in
        # its existing .network files; only foreign cleanup is disabled here.
        unit = self.prefix / 'usr/lib/systemd/system/systemd-networkd.service'
        if not unit.exists():
            return False
        target = self.path('/etc/systemd/networkd.conf.d/70-amnezia-routing.conf')
        if target.exists() and not target.read_text().startswith('# managed amnezia-control routing\n'):
            raise NodeError('foreign_networkd_configuration')
        if target.exists() and target.read_text() == NETWORKD_ROUTING:
            return False
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_private(target, NETWORKD_ROUTING.encode(), 0o644)
        # The next daemon restart reads this before foreign cleanup. Never restart
        # the machine's network manager from inside a route transaction.
        return True

    def _egress_context(self, node_id, payload, *, validate_public=True):
        if not isinstance(payload, dict):
            raise NodeError("invalid_egress_policy")
        addresses = policy_mode(payload)
        roles = mode_roles(addresses)
        if (set(payload) != set(roles) | {"active"} | ({"address_mode"} if "address_mode" in payload else set())
                or payload["active"] not in mode_links(addresses)):
            raise NodeError("invalid_egress_policy")
        endpoints = validate_endpoints({role: payload[role] for role in roles}, addresses, "invalid_egress_policy")
        mode = "local" if node_id == "local" else "foreign"
        if addresses != "three" and (mode != "local" or not self._vless_enabled()):
            raise NodeError("single_link_requires_vless")  # AWG links always had three addresses.
        links = {}
        for role in mode_links(addresses):
            if mode == "local" and self._vless_enabled():
                metadata = json.loads(self.path(STATE + "/vless/" + role + ".json").read_text())
                if metadata["endpoints"] != endpoints or metadata.get("address_mode", "three") != addresses:
                    raise NodeError("endpoint_identity_mismatch")
                links[role] = {"name": vless_interface(role), "local": str(ipaddress.IPv4Interface(vless_address(role)).ip)}
                continue
            name = "ac-" + role.replace("_", "-")
            config = self.path(STATE + "/links/" + name + ".conf").read_text()
            settings = validate_config(config, "ru" if mode == "local" else "foreign")
            address = ipaddress.IPv4Interface(settings["address"])
            if mode == "local" and f"Endpoint = {payload[role]}:{settings['port']}" not in config.splitlines():
                raise NodeError("endpoint_identity_mismatch")
            links[role] = {"name": name, "local": str(address.ip),
                           "ru": str(address.ip if mode == "local" else next(ip for ip in address.network.hosts() if ip != address.ip)),
                           "port": settings["port"], "mark": settings["mark"]}
            if settings["mark"] != (44001 if role == "link_a" else 44002):
                raise NodeError("invalid_transport_mark")
        routes = json.loads(self.runner.run(["ip", "-j", "route", "show", "default"]))
        defaults = sorted((route for route in routes if route.get("dst") == "default"), key=lambda route: route.get("metric", 0))
        if (not defaults or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}", defaults[0].get("dev", ""))
                or defaults[0]["dev"] in ("ac-link-a", "ac-link-b", "ac-vless-a", "ac-vless-b")):
            raise NodeError("unsupported_public_route")
        if mode == "foreign" and validate_public:
            interfaces = json.loads(self.runner.run(["ip", "-j", "address", "show"]))
            present = {entry["local"] for interface in interfaces for entry in interface.get("addr_info", []) if entry.get("family") == "inet"}
            if payload["exit"] not in present:
                raise NodeError("protected_exit_missing")
        return mode, links, defaults[0]["dev"]

    def _apply_egress(self, node_id, payload, *, activate):
        mode, links, public = self._egress_context(node_id, payload)
        self._egress_baseline(mode)
        if mode == "local":
            self._owned_chain("filter", "AC_BOT_GUARD", ["-o " + link["name"] + " -j RETURN" for link in links.values()] + ["-j DROP"])
            self._iptables_rule("filter", "OUTPUT", ["-m", "mark", "--mark", str(BOT_MARK), "-j", "AC_BOT_GUARD"])
            rules = json.loads(self.runner.run(["ip", "-j", "rule", "show"]))
            matches = [rule for rule in rules if rule.get("priority") == 1050]
            if any(str(rule.get("table")) != str(BOT_MARK) or int(str(rule.get("fwmark", "0")), 0) != BOT_MARK for rule in matches):
                raise NodeError("foreign_policy_rule")
            if not matches:
                self.runner.run(["ip", "rule", "add", "priority", "1050", "fwmark", str(BOT_MARK), "lookup", str(BOT_MARK)])
            self.runner.run(["ip", "route", "replace", "unreachable", "default", "metric", "32760", "table", str(BOT_MARK)])
            if activate:
                for link in links.values():
                    self.runner.run(["sysctl", "-w", "net.ipv4.conf." + link["name"] + ".rp_filter=2"])
                paths = self._usable_links(payload, links)
                if len(paths) == 1:
                    chosen = links[paths[0]]
                    self.runner.run(["ip", "route", "replace", "default", "dev", chosen["name"], "src", chosen["local"], "metric", "10", "table", str(BOT_MARK)])
                else:
                    # One flow keeps one link (hash of addresses and ports); EXIT is the same on all.
                    self.runner.run(["sysctl", "-w", "net.ipv4.fib_multipath_hash_policy=1"])
                    route = ["ip", "route", "replace", "default", "metric", "10", "table", str(BOT_MARK)]
                    for role in paths:
                        route += ["nexthop", "dev", links[role]["name"], "weight", "1"]
                    self.runner.run(route)
            self.runner.run(["iptables", "-w", "5", "-D", "OUTPUT", "-m", "mark", "--mark", str(BOT_MARK), "-m", "comment", "--comment", "amnezia-control-egress-fallback", "-j", "DROP"], optional=True)
            write_private(self.path(STATE + "/bot-egress-ready.json"), canonical({"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "mark": BOT_MARK, "guarded": True}))
        else:
            self._transport_source_routes(links, payload, public)
            self.runner.run(["sysctl", "-w", "net.ipv4.ip_forward=1"])
            nat, forward, tagging = [], [], []
            for role, link in links.items():
                # The userspace tunnel can otherwise reply from the main IP,
                # causing peer roaming from LINK-B to LINK-A. Only marked outer
                # UDP is bound here; decrypted traffic has a different mark.
                nat.append(f"-m mark --mark {link['mark']} -p udp --sport {link['port']} -o {public} -j SNAT --to-source {payload[role]}:{link['port']}")
                tagging.append(f"-i {link['name']} -s {link['ru']}/32 -j MARK --set-mark 44150")
                nat.append(f"-m mark --mark 44150 -s {link['ru']}/32 -o {public} -j SNAT --to-source {payload['exit']}")
                forward += [f"-i {link['name']} -s {link['ru']}/32 -o {public} -j ACCEPT",
                            f"-o {link['name']} -d {link['ru']}/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
            forward += ["-i ac-link-a -j DROP", "-i ac-link-b -j DROP"]
            self._owned_chain("mangle", "AC_DE_TAG", tagging)
            self._iptables_rule("mangle", "PREROUTING", ["-j", "AC_DE_TAG"])
            self._owned_chain("nat", "AC_DE_NAT", nat)
            self._iptables_rule("nat", "POSTROUTING", ["-j", "AC_DE_NAT"])
            self._owned_chain("filter", "AC_DE_FWD", forward)
            self._iptables_rule("filter", "FORWARD", ["-j", "AC_DE_FWD"])
            for link in links.values():
                self.runner.run(["iptables", "-w", "5", "-D", "FORWARD", "-i", link["name"], "-m", "comment", "--comment", "amnezia-control-egress-fallback", "-j", "DROP"], optional=True)

    def _transport_source_routes(self, links, payload, public):
        routes = json.loads(self.runner.run(["ip", "-j", "route", "show", "default"]))
        routes = sorted((route for route in routes if route.get("dev") == public), key=lambda route: route.get("metric", 0))
        if not routes:
            raise NodeError("unsupported_public_route")
        gateway = routes[0].get("gateway")
        if gateway is not None:
            gateway = str(ipaddress.IPv4Address(gateway))
        rules = json.loads(self.runner.run(["ip", "-j", "rule", "show"]))
        tables = json.loads(self.runner.run(["ip", "-j", "route", "show", "table", "all"]))
        ownership = self.path(STATE + "/transport-routing.json")
        for index, role in enumerate(("link_a", "link_b"), 1):
            mark, priority = links[role]["mark"], 1040 + index
            previous = [rule for rule in rules if rule.get("priority") == priority]
            if not ownership.exists() and (previous or any(str(route.get("table")) == str(mark) for route in tables)):
                raise NodeError("foreign_transport_policy")
            if any(str(rule.get("table")) != str(mark) or int(str(rule.get("fwmark", "0")), 0) != mark for rule in previous):
                raise NodeError("foreign_transport_policy")
        write_private(ownership, canonical({role: payload[role] for role in ("link_a", "link_b")}))
        for index, role in enumerate(("link_a", "link_b"), 1):
            mark, priority = links[role]["mark"], 1040 + index
            route = ["ip", "route", "replace", "default"]
            if gateway:
                route += ["via", gateway]
            route += ["dev", public, "src", payload[role]]
            if routes[0].get("flags") and "onlink" in routes[0]["flags"]:
                route += ["onlink"]
            self.runner.run(route + ["table", str(mark)])
            if not any(rule.get("priority") == priority for rule in rules):
                self.runner.run(["ip", "rule", "add", "priority", str(priority), "fwmark", str(mark), "lookup", str(mark)])

    def configure_bot_egress(self, node_id, payload):
        mode, _, _ = self._egress_context(node_id, payload)
        path = self.path(STATE + "/bot-egress.json")
        if path.exists():
            previous = json.loads(path.read_text())
            if previous.get("node_id") != node_id or previous.get("policy", {}).get("exit") != payload["exit"]:
                raise NodeError("protected_exit_conflict")
        else:
            chains = (("filter", "AC_BOT_GUARD"),) if mode == "local" else (("nat", "AC_DE_NAT"), ("filter", "AC_DE_FWD"), ("mangle", "AC_DE_TAG"))
            for table, chain in chains:
                if self.runner.run(["iptables", "-w", "5", "-t", table, "-S", chain], optional=True) is not None:
                    raise NodeError("foreign_firewall_chain")
            if mode == "local":
                rules = json.loads(self.runner.run(["ip", "-j", "rule", "show"]))
                tables = json.loads(self.runner.run(["ip", "-j", "route", "show", "table", "all"]))
                routes = [route for route in tables if str(route.get("table")) == str(BOT_MARK)]
                if any(rule.get("priority") == 1050 for rule in rules) or routes:
                    raise NodeError("foreign_policy_rule")
        units = {}
        for phase in ("guard", "routes"):
            name = "amnezia-control-egress-" + phase
            unit = ("# managed amnezia-control egress\n[Unit]\nDescription=Managed VPN egress " + phase + "\n"
                    "Wants=network-online.target\nAfter=network-online.target\n" +
                    ("Before=docker.service\n" if phase == "guard" else "After=docker.service amnezia-control-egress-guard.service\nRequires=amnezia-control-egress-guard.service\n") +
                    "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/python3 " + HELPER + " --egress-" + phase + " " + mode +
                    "\n[Install]\nWantedBy=multi-user.target\n")
            target = self.path("/etc/systemd/system/" + name + ".service")
            if target.exists() and not target.read_text().startswith("# managed amnezia-control egress\n"):
                raise NodeError("foreign_egress_service")
            units[target] = unit
        write_private(path, canonical({"version": 1, "node_id": node_id, "policy": payload}))
        self._apply_egress(node_id, payload, activate=True)
        for target, unit in units.items():
            write_private(target, unit.encode(), 0o644)
        self.runner.run(["systemctl", "daemon-reload"])
        self.runner.run(["systemctl", "enable", "amnezia-control-egress-guard.service", "amnezia-control-egress-routes.service"])
        if node_id == 'local':
            self._install_routing_watchdog()
        return {"node_id": node_id, "state": "configured_unverified", "mark": BOT_MARK}

    def _install_routing_watchdog(self):
        unit = self.path('/etc/systemd/system/amnezia-control-routing-watchdog.service')
        if unit.exists() and not unit.read_text().startswith('# managed amnezia-control routing watchdog\n'):
            raise NodeError('foreign_routing_watchdog')
        source = self.source if self.source is not None else Path(__file__).read_bytes()
        body = ('# managed amnezia-control routing watchdog\n# source ' + digest(source) + '\n'
                '[Unit]\nDescription=Restore owned VPN routing independently of Telegram\n'
                'After=docker.service amnezia-control-egress-routes.service\nWants=docker.service\n'
                '[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/python3 ' + HELPER + ' --routing-watch\n'
                'Restart=always\nRestartSec=3\nNoNewPrivileges=yes\nProtectHome=yes\nPrivateTmp=yes\n'
                '[Install]\nWantedBy=multi-user.target\n')
        changed = not unit.exists() or unit.read_text() != body
        if changed:
            write_private(unit, body.encode(), 0o644)
            self.runner.run(['systemctl', 'daemon-reload'])
        self.runner.run(['systemctl', 'enable', '--now', 'amnezia-control-routing-watchdog.service'])
        if changed:
            self.runner.run(['systemctl', 'restart', 'amnezia-control-routing-watchdog.service'])

    def routing_intact(self):
        configuration = json.loads(self.path(STATE + '/bot-egress.json').read_text())
        if configuration.get('node_id') != 'local':
            raise NodeError('node_identity_mismatch')
        required = {1050: BOT_MARK}
        user = self.path(STATE + '/user-policy.json').exists()
        if user:
            required[1051] = USER_MARK
        rules = json.loads(self.runner.run(['ip', '-j', 'rule', 'show']))
        for priority, mark in required.items():
            found = [row for row in rules if row.get('priority') == priority]
            if not any(str(row.get('table')) == str(BOT_MARK) and int(str(row.get('fwmark', '0')), 0) == mark for row in found):
                return False
        _, links, _ = self._egress_context('local', configuration['policy'])
        raw_routes = self.runner.run(['ip', '-j', 'route', 'show', 'table', str(BOT_MARK)], optional=True)
        routes = json.loads(raw_routes or '[]')
        expected = {links[role]['name'] for role in self._usable_links(configuration['policy'], links)}
        def devices(row):
            return {hop.get('dev') for hop in row['nexthops']} if row.get('nexthops') else {row.get('dev')}
        if not any(row.get('dst') == 'default' and row.get('metric') == 10 and row.get('type') != 'unreachable'
                   and devices(row) == expected for row in routes):
            return False
        if not any(row.get('type') == 'unreachable' and row.get('dst') == 'default' for row in routes):
            return False
        if user and (not self._nft_owned('ac_user_routes') or self._nft_owned('ac_user_emergency')):
            return False
        return True

    def reconcile_routing(self, *, check_links=False, now=None):
        # Probes take seconds; run them before taking the operation lock.
        results = self.probe_links() if check_links else None
        udp = None
        if check_links:
            try:
                udp = self.probe_udp_paths()
            except Exception:
                udp = None  # Never blocks link checks or routing repair.
        fd = os.open(self.state / 'operation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return 'busy'
            self.runner.lock_fd = fd
            if results is not None:
                try:
                    self.monitor_links(time.time() if now is None else now, results)
                except Exception:
                    pass  # Monitoring never blocks routing repair.
            if udp:
                try:
                    self.monitor_udp(time.time() if now is None else now, udp)
                except Exception:
                    pass
            try:
                self.reconcile_dns()
            except Exception:
                pass  # DNS steering never blocks routing repair.
            if self.routing_intact():
                return 'healthy'
            self.restore_egress('local', activate=True)
            if not self.routing_intact():
                raise NodeError('routing_repair_incomplete')
            return 'repaired'
        finally:
            self.runner.lock_fd = None
            os.close(fd)

    def set_dns_domains(self, node_id, payload):
        """Domains whose DNS answers send their addresses abroad, or (`direct`) keep them local.

        Two empty lists turn it off.
        """
        if node_id != "local" or set(payload) - {"direct"} != {"domains", "upstream"}:
            raise NodeError("invalid_dns_domains")
        domains, upstream = validate_dns_domains(payload["domains"]), payload["upstream"]
        direct = validate_dns_domains(payload.get("direct", []))
        if (not isinstance(upstream, list) or not 1 <= len(upstream) <= 2
                or not all(isinstance(value, str) for value in upstream)):
            raise NodeError("invalid_dns_domains")
        try:
            upstream = [str(ipaddress.IPv4Address(value)) for value in upstream]
        except ValueError:
            raise NodeError("invalid_dns_domains") from None
        if not all(ipaddress.IPv4Address(value).is_global for value in upstream):
            raise NodeError("invalid_dns_domains")
        unit = self.path("/etc/systemd/system/" + DNS_UNIT + ".service")
        if unit.exists() and not unit.read_text().startswith(DNS_UNIT_MARKER):
            raise NodeError("foreign_dns_service")
        path = self.path(STATE + "/dns-domains.json")
        try:
            previous = json.loads(path.read_text()).get("direct", [])
        except (OSError, ValueError):
            previous = []
        write_private(path, canonical(dict({"domains": domains, "upstream": upstream}, **({"direct": direct} if direct else {}))))
        if not domains and not direct:
            self._dns_redirect(False)
            if unit.exists():
                self.runner.run(["systemctl", "disable", "--now", DNS_UNIT + ".service"], optional=True)
            if direct != previous:
                self._reset_dns_sets()
            return {"domains": 0, "active": False}
        body = (DNS_UNIT_MARKER + "[Unit]\nDescription=DNS answers of selected domains go abroad\n"
                "After=network-online.target\nWants=network-online.target\n"
                "[Service]\nType=simple\nUser=root\nExecStart=/usr/bin/python3 " + HELPER + " --dns-proxy\n"
                "Restart=always\nRestartSec=2\nNoNewPrivileges=yes\nProtectHome=yes\nPrivateTmp=yes\n"
                "[Install]\nWantedBy=multi-user.target\n")
        if not unit.exists() or unit.read_text() != body:
            write_private(unit, body.encode(), 0o644)
            self.runner.run(["systemctl", "daemon-reload"])
        self.runner.run(["systemctl", "enable", DNS_UNIT + ".service"])
        self.runner.run(["systemctl", "restart", DNS_UNIT + ".service"])  # reads the new list
        if direct != previous:
            self._reset_dns_sets()  # After the restart: the old process could add its addresses back.
        for _ in range(20):
            if dns_proxy_healthy():
                self._dns_redirect(True)
                return {"domains": len(domains), "active": True}
            time.sleep(0.25)
        self._dns_redirect(False)  # Fail open: client DNS keeps working, IP lists still apply.
        return {"domains": len(domains), "active": False}

    def _reset_dns_sets(self):
        """Forget addresses learned for the old direct list, or they would keep the old exit for hours."""
        if not self.path(STATE + "/user-policy.json").exists():
            return
        if self.runner.run(["nft", "list", "set", "inet", "ac_user_routes", "direct_dns4"], optional=True) is None:
            self.restore_user_policy()  # Table of an older helper: rebuild it with the new set.
            return
        self.runner.run(["nft", "-f", "-"], data=b"flush set inet ac_user_routes foreign_dns4\n"
                                                 b"flush set inet ac_user_routes direct_dns4\n")

    def _dns_redirect(self, enabled):
        """Send client DNS through the proxy (AWG bridge and host-network protocols)."""
        exists = self._nft_owned("ac_user_dns")
        if not enabled:
            if exists:
                self.runner.run(["nft", "delete", "table", "inet", "ac_user_dns"])
            return
        if exists:
            return
        port = str(DNS_PROXY_PORT)
        script = '''table inet ac_user_dns {
 comment "amnezia-control-user-policy"
 chain prerouting { type nat hook prerouting priority -110; policy accept;
  meta nfproto ipv4 iifname "''' + DNS_AWG_BRIDGE + '''" meta l4proto { udp, tcp } th dport 53 redirect to :''' + port + '''
 }
 chain output { type nat hook output priority -110; policy accept;
  meta mark ''' + str(DNS_MARK) + ''' return
  ip daddr 127.0.0.0/8 return
  meta nfproto ipv4 meta l4proto { udp, tcp } th dport 53 redirect to :''' + port + '''
 }
 chain input { type filter hook input priority -10; policy accept;
  meta l4proto { udp, tcp } th dport ''' + port + ''' ct status dnat accept
  iifname != "lo" meta l4proto { udp, tcp } th dport ''' + port + ''' drop
 }
}
'''
        self.runner.run(["nft", "-c", "-f", "-"], data=script.encode())
        self.runner.run(["nft", "-f", "-"], data=script.encode())

    def reconcile_dns(self):
        """Keep the redirect only while the proxy answers; never leave clients without DNS."""
        path = self.path(STATE + "/dns-domains.json")
        try:
            config = json.loads(path.read_text()) if path.exists() else {}
            wanted = bool(config.get("domains") or config.get("direct"))
        except ValueError:
            wanted = False
        self._dns_redirect(wanted and dns_proxy_healthy())

    def _balance_enabled(self):
        path = self.path(STATE + "/link-balance.json")
        try:
            return path.exists() and json.loads(path.read_text()).get("enabled") is True
        except ValueError:
            return False

    def _usable_links(self, policy, links):
        """Links carrying traffic: every healthy one when balancing, else the active link.

        Health comes from the link monitor; a link it marked down leaves the
        route on its next pass, through the routing integrity check.
        """
        if not self._balance_enabled() or len(links) < 2:
            return [policy["active"]]
        try:
            down = json.loads(self.path(STATE + "/link-monitor.json").read_text()).get("down", {})
        except (OSError, ValueError):
            down = {}
        usable = [role for role in LINK_ROLES if role in links and not down.get(role)]
        return usable if len(usable) > 1 else [policy["active"]]

    def set_link_balance(self, node_id, payload):
        if node_id != "local" or set(payload) != {"enabled"} or type(payload["enabled"]) is not bool:
            raise NodeError("invalid_link_balance")
        path = self.path(STATE + "/link-balance.json")
        previous = path.read_bytes() if path.exists() else None
        write_private(path, canonical({"enabled": payload["enabled"]}))
        try:
            self.restore_egress("local", activate=True)
            if not self.routing_intact():
                raise NodeError("routing_repair_incomplete")
        except Exception:
            if previous is None:
                unlink_private(path)
            else:
                write_private(path, previous)
            try:
                self.restore_egress("local", activate=True)
            except Exception:
                pass  # The watchdog repairs the previous routing on its next pass.
            raise
        configuration = json.loads(self.path(STATE + "/bot-egress.json").read_text())
        _, links, _ = self._egress_context("local", configuration["policy"])
        return {"enabled": payload["enabled"], "paths": self._usable_links(configuration["policy"], links)}

    def probe_links(self):
        """Every service link checked in parallel; None when monitoring does not apply."""
        egress = self.path(STATE + "/bot-egress.json")
        if not egress.exists() or not self._vless_enabled():
            return None
        roles = mode_links(policy_mode(json.loads(egress.read_text())["policy"]))
        import concurrent.futures
        def attempts(role):
            # A single lost packet or slow answer must not count as a failed round.
            for attempt in range(LINK_CHECK_ATTEMPTS):
                if attempt:
                    time.sleep(LINK_RETRY_PAUSE)
                try:
                    if self.probe_vless_link(role).get("healthy") is True:
                        return True
                except Exception:
                    pass
            return False
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            checks = {role: pool.submit(attempts, role) for role in roles}
            results = {}
            for role, check in checks.items():
                try:
                    results[role] = check.result(timeout=LINK_CHECK_ATTEMPTS * 20) is True
                except Exception:
                    results[role] = False
        return results

    def monitor_links(self, now, results):
        """Record one round of link checks and fail over the active link; the lock is held.

        Runs on the controller host without the bot or Telegram. Results and
        events are kept in the node state so the bot can report them later.
        """
        egress = self.path(STATE + "/bot-egress.json")
        if results is None or not egress.exists() or not self._vless_enabled():
            return []
        configuration = json.loads(egress.read_text())
        if configuration.get("node_id") != "local":
            return []
        state_path = self.path(STATE + "/link-monitor.json")
        saved = json.loads(state_path.read_text()) if state_path.exists() else {}
        previous = configuration["policy"]["active"]
        health = LinkHealth(previous, saved, mode_links(policy_mode(configuration["policy"])))
        events = health.observe(results, now)
        if health.active != previous:
            try:
                self._switch_link(health.active)
            except Exception as error:
                health.active, health.last_switch = previous, saved.get("last_switch")
                events = [event for event in events if event["kind"] != "link_switched"]
                events.append({"kind": "link_switch_failed", "active": previous,
                               "error": str(error) if isinstance(error, NodeError) else type(error).__name__})
        write_private(state_path, canonical(dict(health.state(), active=health.active, results=results, checked_at=now)))
        if events:
            self._record_link_events(events, now, configuration["policy"]["exit"])
        return events

    def _switch_link(self, role):
        path = self.path(STATE + "/bot-egress.json")
        old = path.read_bytes()
        configuration = json.loads(old)
        configuration["policy"]["active"] = role
        write_private(path, canonical(configuration))
        try:
            self.restore_egress("local", activate=True)
            if not self.routing_intact():
                raise NodeError("routing_repair_incomplete")
        except Exception:
            write_private(path, old)
            try:
                self.restore_egress("local", activate=True)
            except Exception:
                pass  # The watchdog repairs the previous routing on its next pass.
            raise

    def _record_link_events(self, events, now, exit_address):
        path = self.path(STATE + "/link-events.json")
        try:
            stored = json.loads(path.read_text()) if path.exists() else []
        except ValueError:
            stored = []
        for event in events:
            details = {key: value for key, value in event.items() if key != "kind"}
            details["exit"] = exit_address  # EXIT never changes on a link switch.
            stored.append({"id": str(uuid.uuid4()), "kind": event["kind"], "created_at": now, "details": details})
        write_private(path, canonical(stored[-LINK_EVENTS_KEPT:]), 0o600)

    def restore_egress(self, mode, *, activate):
        self._egress_baseline(mode)
        configuration = json.loads(self.path(STATE + "/bot-egress.json").read_text())
        if (configuration["node_id"] == "local") != (mode == "local"):
            raise NodeError("node_identity_mismatch")
        if activate and mode == "local":
            links = mode_links(policy_mode(configuration["policy"]))
            for _ in range(30):
                interfaces = [(vless_interface(role) if self._vless_enabled() else "ac-link-" + role[-1]) for role in links]
                if all(self.runner.run(["ip", "link", "show", "dev", name], optional=True) is not None for name in interfaces):
                    break
                time.sleep(1)
        self._apply_egress(configuration["node_id"], configuration["policy"], activate=activate)
        if mode == "local" and (self.path(STATE + "/user-policy.json").exists() or self.path(STATE + "/user-policy-pending.json").exists()):
            self.restore_user_policy()

    def _nft_owned(self, name):
        raw = self.runner.run(["nft", "-j", "list", "table", "inet", name], optional=True)
        if raw is None:
            return False
        tables = [entry["table"] for entry in json.loads(raw).get("nftables", []) if "table" in entry]
        if len(tables) != 1 or tables[0].get("comment") != "amnezia-control-user-policy":
            raise NodeError("foreign_user_firewall")
        return True

    def _user_emergency(self):
        exists = self._nft_owned("ac_user_emergency")
        script = ("delete table inet ac_user_emergency\n" if exists else "") + '''table inet ac_user_emergency {
 comment "amnezia-control-user-policy"
 chain output { type filter hook output priority -20; policy accept;
  ct direction reply return
  oifname "lo" return
  meta mark { 44001, 44002, 44050, 44060, 44061 } return
  drop
 }
 chain forward { type filter hook forward priority -20; policy accept;
  ct direction reply return
  meta mark { 44001, 44002, 44050, 44060, 44061 } return
  drop
 }
}
'''
        self.runner.run(["nft", "-f", "-"], data=script.encode())

    def _user_policy_script(self, policy, links):
        foreign = "elements = { " + ", ".join(policy["foreign"]) + " };" if policy["foreign"] else ""
        direct = "elements = { " + ", ".join(policy["direct"]) + " };" if policy["direct"] else ""
        interfaces = json.loads(self.runner.run(["ip", "-j", "address", "show"]))
        local = ", ".join(sorted({str(ipaddress.IPv4Address(entry["local"])) for interface in interfaces
                                  for entry in interface.get("addr_info", []) if entry.get("family") == "inet"}))
        prefix = "delete table inet ac_user_routes\n" if self._nft_owned("ac_user_routes") else ""
        return prefix + '''table inet ac_user_routes {
 comment "amnezia-control-user-policy"
 set foreign4 { type ipv4_addr; flags interval; auto-merge; ''' + foreign + ''' }
 set direct4 { type ipv4_addr; flags interval; auto-merge; ''' + direct + ''' }
 set local4 { type ipv4_addr; elements = { ''' + local + ''' }; }
 set foreign_dns4 { type ipv4_addr; flags timeout; }
 set direct_dns4 { type ipv4_addr; flags timeout; }
 chain classify {
  ct direction reply return
  ip daddr @local4 return
  meta mark { 44001, 44002, 44050, 44060, 44061 } return
  ip daddr @direct4 ct mark set 0 meta mark set 0 return
  ct mark 44051 meta mark set 44051 return
  ct mark 44052 return
  ip daddr @foreign_dns4 ct mark set 44051 meta mark set 44051 return
  ip daddr @direct_dns4 ct mark set 44052 return
  ip daddr @foreign4 ct mark set 44051 meta mark set 44051
 }
 chain prerouting { type filter hook prerouting priority -150; policy accept; jump classify; }
 chain outmark { type route hook output priority -150; policy accept; jump classify; }
 chain guard {
  ct direction reply return
  oifname "lo" return
  meta mark { 44001, 44002, 44060, 44061 } return
  meta nfproto ipv6 drop
  ip daddr @direct4 return
  meta mark != { 44050, 44051 } ct mark 44052 return
  meta mark { 44050, 44051 } oifname != { "ac-link-a", "ac-link-b", "ac-vless-a", "ac-vless-b" } drop
  ip daddr @foreign4 oifname != { "ac-link-a", "ac-link-b", "ac-vless-a", "ac-vless-b" } drop
  ip daddr @foreign_dns4 oifname != { "ac-link-a", "ac-link-b", "ac-vless-a", "ac-vless-b" } drop
 }
 # OUTPUT route hooks can retain the original output device in hook state.
 # POSTROUTING observes the final route for native proxy sockets as well.
 chain postguard { type filter hook postrouting priority 0; policy accept; jump guard; }
 chain forward { type filter hook forward priority -10; policy accept; jump guard; }
 chain postrouting { type nat hook postrouting priority 90; policy accept;
''' + "".join('  meta mark 44051 oifname "ac-link-' + role[-1] + '" snat ip to ' + links[role]["local"] + "\n"
                for role in LINK_ROLES if role in links) + ''' }
}
'''

    def _install_user_policy(self, policy):
        gateway = json.loads(self.path(STATE + "/bot-egress.json").read_text())
        _, links, _ = self._egress_context("local", gateway["policy"])
        script = self._user_policy_script(policy, links).encode()
        self.runner.run(["nft", "-c", "-f", "-"], data=script)
        self._user_emergency()
        rules = json.loads(self.runner.run(["ip", "-j", "rule", "show"]))
        matches = [rule for rule in rules if rule.get("priority") == 1051]
        if any(str(rule.get("table")) != str(BOT_MARK) or int(str(rule.get("fwmark", "0")), 0) != USER_MARK for rule in matches):
            raise NodeError("foreign_user_policy_rule")
        if not matches:
            self.runner.run(["ip", "rule", "add", "priority", "1051", "fwmark", str(USER_MARK), "lookup", str(BOT_MARK)])
        interfaces = ("ac-link-a", "ac-link-b", "ac-vless-a", "ac-vless-b")
        self._owned_chain("filter", "AC_USER_FWD",
                          ["-m mark --mark 44051 -o " + name + " -j ACCEPT" for name in interfaces] +
                          ["-i " + name + " -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT" for name in interfaces])
        self._iptables_rule("filter", "FORWARD", ["-j", "AC_USER_FWD"])
        self.runner.run(["nft", "-f", "-"], data=script)

    def apply_user_policy(self, node_id, payload):
        if node_id != "local" or set(payload) != {"policy", "digest", "expected_previous", "expected_exit"}:
            raise NodeError("invalid_user_policy")
        policy = validate_user_policy(payload["policy"])
        if digest(canonical(policy)) != payload["digest"]:
            raise NodeError("invalid_policy_digest")
        gateway = json.loads(self.path(STATE + "/bot-egress.json").read_text())
        if gateway["policy"]["exit"] != payload["expected_exit"]:
            raise NodeError("protected_exit_conflict")
        path = self.path(STATE + "/user-policy.json")
        pending = self.path(STATE + "/user-policy-pending.json")
        if pending.exists():
            self.restore_user_policy()
        previous = json.loads(path.read_text()) if path.exists() else None
        if previous is None and self.runner.run(["iptables", "-w", "5", "-t", "filter", "-S", "AC_USER_FWD"], optional=True) is not None:
            raise NodeError("foreign_user_firewall")
        if previous and previous["digest"] == payload["digest"]:
            self._install_user_policy(policy)
            self.runner.run(["nft", "delete", "table", "inet", "ac_user_emergency"])
            return {"state": "applied", "digest": payload["digest"]}
        if (previous["digest"] if previous else None) != payload["expected_previous"]:
            raise NodeError("user_policy_changed")
        write_private(pending, canonical({"previous": previous}))
        try:
            self._install_user_policy(policy)
            write_private(path, canonical({"policy": policy, "digest": payload["digest"]}))
            unlink_private(pending)
            self.runner.run(["nft", "delete", "table", "inet", "ac_user_emergency"])
        except Exception:
            self.restore_user_policy()
            raise
        return {"state": "applied", "digest": payload["digest"]}

    def restore_user_policy(self):
        self._user_emergency()
        pending = self.path(STATE + "/user-policy-pending.json")
        path = self.path(STATE + "/user-policy.json")
        selected = json.loads(pending.read_text())["previous"] if pending.exists() else json.loads(path.read_text())
        if selected is None:
            selected = {"policy": {"foreign": [], "direct": [], "ipv6": "blocked", "mode": "selected_foreign"}, "digest": None}
        policy = validate_user_policy(selected["policy"])
        if (selected["digest"] is None and (policy["foreign"] or policy["direct"])) or (selected["digest"] is not None and digest(canonical(policy)) != selected["digest"]):
            raise NodeError("invalid_policy_digest")
        self._install_user_policy(policy)
        write_private(path, canonical(selected))
        if pending.exists():
            unlink_private(pending)
        self.runner.run(["nft", "delete", "table", "inet", "ac_user_emergency"])

    def probe_bot_egress(self, node_id, payload):
        if node_id != "local" or payload:
            raise NodeError("invalid_egress_probe")
        try:
            ready = json.loads(self.path(STATE + "/bot-egress-ready.json").read_text())
        except (OSError, ValueError):
            raise NodeError("egress_guard_unavailable") from None
        if ready != {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "mark": BOT_MARK, "guarded": True}:
            raise NodeError("egress_guard_unavailable")
        def marked_connection(address, timeout, source_address=None):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(timeout)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, BOT_MARK)
                sock.connect(address)
                return sock
            except BaseException:
                sock.close()
                raise
        connection = http.client.HTTPSConnection("api.ipify.org", timeout=10, context=ssl.create_default_context())
        connection._create_connection = marked_connection
        try:
            connection.request("GET", "/")
            response = connection.getresponse()
            body = response.read(65)
            if response.status != 200 or len(body) > 64:
                raise NodeError("egress_probe_failed")
            address = str(ipaddress.IPv4Address(body.decode().strip()))
            return {"address": address, "mark": BOT_MARK}
        except (OSError, ValueError, UnicodeError, http.client.HTTPException):
            raise NodeError("egress_probe_failed") from None
        finally:
            connection.close()

    def configure_agent(self, node_id, payload):
        fields = {"url", "private_key", "certificate", "ca_certificate", "key_password", "protected_exit"}
        if isinstance(payload, dict) and "address_mode" in payload:
            fields |= {"address_mode"}
        if set(payload) != fields or not all(isinstance(v, str) and 0 < len(v) < 32768 for v in payload.values()):
            raise NodeError("invalid_agent_config")
        # With one shared address the EXIT is also the only link: reports leave from it.
        shared = declared_mode(payload.get("address_mode"), "invalid_agent_config") == "one"
        try:
            exit_address = ipaddress.IPv4Address(payload["protected_exit"])
            if not exit_address.is_global or exit_address.is_multicast:
                raise ValueError()
        except ValueError:
            raise NodeError("invalid_protected_exit") from None
        parsed = urllib.parse.urlsplit(payload["url"])
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise NodeError("invalid_controller_url")
        if not self.path("/run/systemd/system").is_dir():
            raise NodeError("systemd_required")
        unit_path = self.path("/etc/systemd/system/amnezia-control-agent.service")
        library = self.path("/usr/lib/amnezia-control")
        directory = self.path("/var/lib/amnezia-control/agent")
        password = self.path("/etc/amnezia-control/agent-key-password")
        ownership = self.state / "agent-installation.json"
        if ownership.exists():
            if ownership.is_symlink() or json.loads(ownership.read_text()).get("node_id") != node_id:
                raise NodeError("agent_installation_conflict")
        elif (unit_path.exists() or (library / "node.py").exists() or password.exists()
              or directory.exists() and any(directory.iterdir())):
            raise NodeError("agent_installation_conflict")
        if unit_path.exists() and not unit_path.read_text().startswith("# managed amnezia-control node agent\n"):
            raise NodeError("agent_service_conflict")
        # Validate in root-owned staging before replacing a live identity. A bad
        # rotation must leave the previous reporting files usable.
        with tempfile.TemporaryDirectory(dir=self.state) as staging:
            staged = Path(staging)
            for name, value in (("ca.crt", payload["ca_certificate"]),
                                ("agent.crt", payload["certificate"]), ("agent.key", payload["private_key"])):
                write_private(staged / name, value.encode())
            context = ssl.create_default_context(cafile=str(staged / "ca.crt"))
            context.load_cert_chain(str(staged / "agent.crt"), str(staged / "agent.key"), password=payload["key_password"])
        account = pwd.getpwnam(SERVICE_USER)
        write_private(ownership, canonical({"version": VERSION, "node_id": node_id}))
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        os.chown(directory, account.pw_uid, account.pw_gid, follow_symlinks=False)
        files = {"agent.key": payload["private_key"], "agent.crt": payload["certificate"],
                 "ca.crt": payload["ca_certificate"],
                 "config.json": json.dumps(dict({"node_id": node_id, "url": payload["url"], "version": VERSION,
                                                 "protected_exit": payload["protected_exit"]},
                                                **({"shared_exit": True} if shared else {})))}
        for name, value in files.items():
            write_private(directory / name, value.encode())
            os.chown(directory / name, account.pw_uid, account.pw_gid, follow_symlinks=False)
        write_private(password, payload["key_password"].encode())
        library.mkdir(mode=0o755, parents=True, exist_ok=True)
        os.chmod(library, 0o755)
        source = self.source if self.source is not None else Path(__file__).read_bytes()
        write_private(library / "node.py", source.encode() if isinstance(source, str) else source, 0o644)
        unit = ("# managed amnezia-control node agent\n[Unit]\nDescription=Managed node address reporting\n"
                "After=network-online.target\nWants=network-online.target\n[Service]\nUser=amnezia-control\n"
                "Group=amnezia-control\nExecStart=/usr/bin/python3 /usr/lib/amnezia-control/node.py --agent\n"
                "LoadCredential=agent-password:/etc/amnezia-control/agent-key-password\n"
                "Restart=always\nRestartSec=10\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n"
                "PrivateTmp=yes\nPrivateDevices=yes\nCapabilityBoundingSet=\n"
                "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n"
                "ReadWritePaths=/var/lib/amnezia-control/agent\n[Install]\nWantedBy=multi-user.target\n")
        write_private(unit_path, unit.encode(), 0o644)
        self.runner.run(["systemctl", "daemon-reload"])
        self.runner.run(["systemctl", "enable", "--now", "amnezia-control-agent.service"])
        self.runner.run(["systemctl", "restart", "amnezia-control-agent.service"])
        self.runner.run(["systemctl", "is-active", "--quiet", "amnezia-control-agent.service"])
        return {"node_id": node_id, "agent": "started_unverified", "version": VERSION}

    # Removal of everything this helper installed. The plan is recomputed from
    # fixed names on every call; callers only confirm it by token and can never
    # name an object themselves.
    def _quiet(self, argv):
        """Read-only probe: a missing tool or object reads as None."""
        try:
            return self.runner.run(argv, optional=True)
        except (NodeError, OSError):
            return None

    def _safe_path(self, path):
        try:
            return self.path(path)
        except (NodeError, OSError):
            return None

    def _purge_container_owned(self, node_id, name, rule):
        raw = self._quiet(["docker", "inspect", "--type", "container", name])
        if raw is None:
            return None
        try:
            container = json.loads(raw)[0]
            config = container.get("Config") or {}
            labels = config.get("Labels") or {}
        except (ValueError, IndexError, TypeError, AttributeError):
            return False
        if rule[0] == "role":
            return labels.get("amnezia-control.node") == node_id and labels.get("amnezia-control.role") == rule[1]
        if rule[0] == "label":
            return labels.get(rule[1]) == rule[2]
        return config.get("Image") == rule[1]

    def _purge_chain_owned(self, table, chain):
        raw = self._quiet(["iptables", "-w", "5", "-t", table, "-S", chain])
        if raw is None:
            return None
        return all("amnezia-control-egress" in line for line in raw.splitlines() if line.startswith("-A "))

    def _purge_rules(self):
        raw = self._quiet(["ip", "-j", "rule", "show"])
        try:
            return json.loads(raw) if raw and raw.strip() else []
        except ValueError:
            return []

    @staticmethod
    def _rule_matches(rule, priority, mark, table):
        try:
            return (rule.get("priority") == priority and str(rule.get("table")) == str(table)
                    and int(str(rule.get("fwmark", "0")), 0) == mark)
        except ValueError:
            return False

    def purge_plan(self, node_id):
        local = node_id == "local"
        items, skipped = [], []

        def record(kind, name, owned):
            if owned is not None:
                (items if owned else skipped).append({"kind": kind, "name": name})

        # 1. Services first: the watchdog and boot units would re-apply routing.
        for name, marker in PURGE_UNITS:
            unit = self._safe_path("/etc/systemd/system/" + name + ".service")
            if unit is None:
                record("unit", name, False)
            elif unit.is_file():
                record("unit", name, unit.read_text(errors="replace").startswith(marker))
        # 2. Policy routing and firewall. These only steer marked traffic
        # (44001/44002/44050/44051); removal returns it to the main table.
        # Unmarked traffic, including management SSH (44060), is unaffected.
        for name in PURGE_NFT_TABLES:
            try:
                owned = self._nft_owned(name) or None
            except NodeError:
                owned = False
            except (OSError, ValueError, KeyError, AttributeError):
                owned = None
            record("nft_table", "inet " + name, owned)
        chains = {chain: self._purge_chain_owned(table, chain) for table, chain in PURGE_CHAINS}
        for table, chain, rule, owner in PURGE_JUMPS:
            if owner is not None and chains.get(owner) is False:
                continue  # The chain is foreign; so is any jump into it.
            if self._quiet(["iptables", "-w", "5", "-t", table, "-C", chain] + rule) is not None:
                record("iptables_rule", " ".join([table, chain] + rule), True)
        for table, chain in PURGE_CHAINS:
            record("iptables_chain", table + " " + chain, chains[chain])
        rules = self._purge_rules()
        routed = set()
        for priority, mark, table in PURGE_RULES:
            matches = [rule for rule in rules if rule.get("priority") == priority]
            if matches:
                owned = any(self._rule_matches(rule, priority, mark, table) for rule in matches)
                if owned:
                    routed.add(table)
                record("ip_rule", "priority %d fwmark %d lookup %d" % (priority, mark, table), owned)
        for table in PURGE_ROUTE_TABLES:
            raw = self._quiet(["ip", "-j", "route", "show", "table", str(table)])
            try:
                routes = json.loads(raw) if raw and raw.strip() else []
            except ValueError:
                routes = []
            if routes:
                marker = "bot-egress.json" if table == BOT_MARK else "transport-routing.json"
                owned = table in routed or ((local or table != BOT_MARK) and (self.state / marker).exists())
                record("route_table", str(table), owned)
        dropin = self._safe_path(NETWORKD_DROPIN)
        if dropin is not None and dropin.is_file():
            record("file", NETWORKD_DROPIN, dropin.read_text(errors="replace").startswith("# managed amnezia-control routing\n"))
        tuning = self._safe_path(TUNING_DROPIN)
        if tuning is not None and tuning.is_file():
            record("file", TUNING_DROPIN, tuning.read_text(errors="replace").startswith(TUNING_HEADER))
        # 3. Containers and their pinned images (fixed names; never a pattern or prune).
        containers = [(name, ("role", role)) for name, role in PURGE_LINK_CONTAINERS]
        if local:
            containers = list(PURGE_VPN_CONTAINERS) + containers
        for name, rule in containers:
            record("container", name, self._purge_container_owned(node_id, name, rule))
        for image in (VLESS_IMAGE, IMAGE) + (("amnezia-awg2",) if local else ()):
            record("image", image, True if self._quiet(["docker", "image", "inspect", image]) is not None else None)
        # 4. Files outside the helper's own access path.
        agent = (self.state / "agent-installation.json").is_file()
        for name in PURGE_FILES:
            target = self._safe_path(name)
            if target is None:
                record("file", name, False)
            elif target.exists():
                if name.endswith(".py"):
                    owned = target.is_file() and target.read_bytes().startswith(b'"""Standalone managed-node executor')
                else:
                    owned = agent
                record("file", name, owned)
        # 5. The access path itself, removed only after the result is returned.
        helper = self._safe_path(HELPER)
        if helper is None or helper.exists():
            record("final", "helper", helper is not None and helper.is_file()
                   and helper.read_bytes().startswith(b'"""Standalone managed-node executor'))
        if self.state.is_dir():
            record("final", "state", True)
        home = self._safe_path(SERVICE_HOME)
        if home is None or home.exists():
            keys = self._safe_path(SERVICE_HOME + "/.ssh/authorized_keys") if home is not None else None
            prefix = f'restrict,command="{FORCED}" ssh-ed25519 '.encode()
            owned = keys is not None and (not keys.exists() or all(
                line.startswith(prefix) for line in keys.read_bytes().splitlines() if line.strip()))
            record("final", "service_home", owned)
        sudoers = self._safe_path(SUDOERS)
        if sudoers is None or sudoers.exists():
            record("final", "sudoers", sudoers is not None and sudoers.is_file()
                   and sudoers.read_bytes() == SUDOERS_RULE.encode())
        account = self._quiet(["getent", "passwd", SERVICE_USER])
        if account and account.strip():
            fields = account.strip().split(":")
            record("final", "service_user", len(fields) == 7 and fields[5] == SERVICE_HOME and fields[6] == "/bin/sh")
        token = digest(canonical({"node_id": node_id, "items": items}))[:16]
        return {"version": VERSION, "node_id": node_id, "items": items, "skipped": skipped, "token": token}

    def _purge_item(self, item):
        kind, name = item["kind"], item["name"]
        if kind == "unit":
            if name not in dict(PURGE_UNITS):
                raise NodeError("invalid_purge_item")
            self.runner.run(["systemctl", "disable", "--now", name + ".service"], optional=True, timeout=120)
            if self._quiet(["systemctl", "is-active", "--quiet", name + ".service"]) is not None:
                raise NodeError("unit_still_active")
            unit = self.path("/etc/systemd/system/" + name + ".service")
            if unit.exists():
                unit.unlink()
        elif kind == "nft_table":
            table = name.split(" ", 1)[-1]
            if table not in PURGE_NFT_TABLES:
                raise NodeError("invalid_purge_item")
            self.runner.run(["nft", "delete", "table", "inet", table])
        elif kind == "iptables_rule":
            match = [(table, chain, rule) for table, chain, rule, _ in PURGE_JUMPS if " ".join([table, chain] + rule) == name]
            if not match:
                raise NodeError("invalid_purge_item")
            table, chain, rule = match[0]
            for _ in range(16):  # Duplicates are removed too; stop once none is left.
                if self._quiet(["iptables", "-w", "5", "-t", table, "-C", chain] + rule) is None:
                    break
                self.runner.run(["iptables", "-w", "5", "-t", table, "-D", chain] + rule)
            else:
                raise NodeError("rule_still_present")
        elif kind == "iptables_chain":
            if tuple(name.split(" ")) not in PURGE_CHAINS:
                raise NodeError("invalid_purge_item")
            table, chain = name.split(" ")
            self.runner.run(["iptables", "-w", "5", "-t", table, "-F", chain])
            # Fails, and is reported, if anything else still jumps into it.
            self.runner.run(["iptables", "-w", "5", "-t", table, "-X", chain])
        elif kind == "ip_rule":
            match = [entry for entry in PURGE_RULES if "priority %d fwmark %d lookup %d" % entry == name]
            if not match:
                raise NodeError("invalid_purge_item")
            priority, mark, table = match[0]
            for _ in range(16):
                if not any(self._rule_matches(rule, priority, mark, table) for rule in self._purge_rules()):
                    break
                self.runner.run(["ip", "rule", "del", "priority", str(priority), "fwmark", str(mark), "lookup", str(table)])
            else:
                raise NodeError("rule_still_present")
        elif kind == "route_table":
            if not name.isdigit() or int(name) not in PURGE_ROUTE_TABLES:
                raise NodeError("invalid_purge_item")
            self.runner.run(["ip", "route", "flush", "table", name])
        elif kind == "container":
            if name not in {entry[0] for entry in PURGE_LINK_CONTAINERS + PURGE_VPN_CONTAINERS}:
                raise NodeError("invalid_purge_item")
            self.runner.run(["docker", "rm", "-f", name], timeout=120)
        elif kind == "image":
            if name not in (VLESS_IMAGE, IMAGE, "amnezia-awg2"):
                raise NodeError("invalid_purge_item")
            # Without force: Docker keeps an image that another container still uses.
            if self.runner.run(["docker", "image", "rm", name], optional=True, timeout=120) is None:
                return "kept_in_use"
        elif kind == "file":
            if name not in PURGE_FILES + (NETWORKD_DROPIN, TUNING_DROPIN):
                raise NodeError("invalid_purge_item")
            target = self.path(name)
            if target.is_dir():
                shutil.rmtree(target)
            elif target.exists():
                target.unlink()
        else:
            raise NodeError("invalid_purge_item")
        return "removed"

    def purge(self, node_id, payload):
        if set(payload) != {"token"} or not isinstance(payload["token"], str):
            raise NodeError("invalid_purge")
        plan = self.purge_plan(node_id)
        if plan["token"] != payload["token"]:
            raise NodeError("purge_preview_changed")
        results, units = [], []
        for item in plan["items"]:
            if item["kind"] == "final":
                continue
            try:
                state = self._purge_item(item)
                if item["kind"] == "unit":
                    units.append(item["name"] + ".service")
                results.append(dict(item, result=state))
            except Exception as error:  # Report it and continue with the next object.
                results.append(dict(item, result="failed",
                                    error=str(error) if isinstance(error, NodeError) else type(error).__name__))
        if units:
            self._quiet(["systemctl", "daemon-reload"])
            self._quiet(["systemctl", "reset-failed"] + units)
        for directory in PURGE_EMPTY_DIRS:
            target = self._safe_path(directory)
            if target is not None and target.is_dir() and not any(target.iterdir()):
                target.rmdir()
        complete = all(entry["result"] in ("removed", "kept_in_use") for entry in results)
        final = [item["name"] for item in plan["items"] if item["kind"] == "final"]
        if not complete:
            # Keep the service access so the controller can retry the failures.
            outcome = {"state": "deferred", "unit": None, "items": final}
        elif not final:
            outcome = {"state": "not_needed", "unit": None, "items": []}
        else:
            outcome = self._schedule_final(final)
        return {"version": VERSION, "node_id": node_id, "token": plan["token"], "results": results,
                "skipped": plan["skipped"], "final": outcome,
                "complete": complete and outcome["state"] in ("scheduled", "already_scheduled", "not_needed")}

    def release(self, db, node_id, request):
        """Free a node whose controller is gone, so another controller can bootstrap it.

        Called with the administrator's root access. Everything bound to the
        previous controller is removed exactly as the purge preview listed it
        (other projects stay), the old service key is revoked and the journal
        forgets its owner. The service account, helper and sudo rule stay and
        are reused by the next bootstrap.
        """
        payload = request["payload"]
        if set(payload) != {"token"} or not isinstance(payload["token"], str):
            raise NodeError("invalid_release")
        if request["fence"] <= db.execute("SELECT fence FROM owner").fetchone()[0]:
            raise NodeError("stale_operation")
        plan = self.purge_plan(node_id)
        if plan["token"] != payload["token"]:
            raise NodeError("purge_preview_changed")
        results, units = [], []
        for item in plan["items"]:
            if item["kind"] in ("final", "image"):
                continue  # Access path and pinned images are reused.
            try:
                state = self._purge_item(item)
                if item["kind"] == "unit":
                    units.append(item["name"] + ".service")
                results.append(dict(item, result=state))
            except Exception as error:
                results.append(dict(item, result="failed",
                                    error=str(error) if isinstance(error, NodeError) else type(error).__name__))
        if units:
            self._quiet(["systemctl", "daemon-reload"])
            self._quiet(["systemctl", "reset-failed"] + units)
        if not all(entry["result"] in ("removed", "kept_in_use") for entry in results):
            return {"version": VERSION, "previous": node_id, "complete": False, "results": results}
        keys = self._safe_path(SERVICE_HOME + "/.ssh/authorized_keys")
        if keys is not None and keys.is_file():
            write_private(keys, b"", 0o644)  # The lost controller's key stops working here.
        for entry in self.state.iterdir():
            if entry.name == "operation.lock" or entry.name.startswith("journal.db"):
                continue
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        db.execute("DELETE FROM operations")
        db.execute("DELETE FROM owner")
        db.commit()
        return {"version": VERSION, "previous": node_id, "complete": True, "results": results}

    # Rebinding the controller host to a replacement foreign node. The local
    # executor normally refuses another EXIT and other link identities; this
    # previewed, token-confirmed operation is the only way to relax that. It
    # removes the local link clients bound to the previous foreign node and
    # moves the protected bot egress binding to the new endpoints. VPN
    # protocol containers, routing rules, guards and user policy stay.
    @staticmethod
    def _unbind_endpoints(endpoints, address_mode=None):
        mode = declared_mode(address_mode, "invalid_unbind")
        return validate_endpoints(endpoints, mode, "invalid_unbind"), mode

    def unbind_plan(self, node_id, endpoints, address_mode=None):
        if node_id != "local":
            raise NodeError("invalid_unbind")
        endpoints, mode = self._unbind_endpoints(endpoints, address_mode)
        items, skipped = [], []
        stale_vless = False
        for name, role in PURGE_LINK_CONTAINERS:
            if name.startswith("ac-vless-"):
                metadata = self.path(STATE + "/vless/" + role + ".json")
                entry = json.loads(metadata.read_text()) if metadata.is_file() else {}
                bound = (entry.get("endpoints"), entry.get("address_mode", "three")) if entry else None
                files = [STATE + "/vless/" + role + ".json", STATE + "/vless/" + role]
            else:
                config = self.path(STATE + "/links/" + name + ".conf")
                bound = None
                if (role in endpoints and mode == "three" and config.is_file()
                        and any(line.startswith("Endpoint = " + endpoints[role] + ":") for line in config.read_text().splitlines())):
                    bound = (endpoints, mode)
                files = [STATE + "/links/" + name + ".conf"]
            if bound == (endpoints, mode) and role in mode_links(mode):
                continue  # Already bound to the replacement node.
            owned = self._purge_container_owned("local", name, ("role", role))
            if owned is not None:
                (items if owned else skipped).append({"kind": "container", "name": name})
            for path in files:
                if self.path(path).exists():
                    items.append({"kind": "file", "name": path})
                    stale_vless = stale_vless or name.startswith("ac-vless-")
        flag = self.path(STATE + "/vless-gateway.json")
        if stale_vless and flag.exists():
            items.append({"kind": "file", "name": STATE + "/vless-gateway.json"})
        egress = self.path(STATE + "/bot-egress.json")
        previous = None
        if egress.exists():
            configuration = json.loads(egress.read_text())
            if configuration.get("node_id") != "local":
                raise NodeError("node_identity_mismatch")
            previous = policy_endpoints(configuration["policy"])
            if previous != endpoints or policy_mode(configuration["policy"]) != mode:
                items.append({"kind": "egress_binding", "name": previous["exit"] + " -> " + endpoints["exit"]})
        token = {"node_id": node_id, "operation": "unbind", "endpoints": endpoints, "previous": previous, "items": items}
        if mode != "three":
            token["address_mode"] = mode
        token = digest(canonical(token))[:16]
        result = {"version": VERSION, "node_id": node_id, "endpoints": endpoints, "previous": previous,
                  "items": items, "skipped": skipped, "token": token}
        if mode != "three":
            result["address_mode"] = mode
        return result

    def unbind_foreign(self, node_id, payload):
        if (not isinstance(payload, dict) or set(payload) - {"address_mode"} != {"token", "endpoints"}
                or not isinstance(payload["token"], str)):
            raise NodeError("invalid_unbind")
        plan = self.unbind_plan(node_id, payload["endpoints"], payload.get("address_mode"))
        mode = plan.get("address_mode", "three")
        if plan["token"] != payload["token"]:
            raise NodeError("unbind_preview_changed")
        if plan["skipped"]:
            # A link name is taken by something this executor did not create.
            raise NodeError("foreign_vless_container")
        allowed = {STATE + "/vless-gateway.json", STATE + "/links/ac-link-a.conf", STATE + "/links/ac-link-b.conf"}
        allowed |= {STATE + "/vless/" + role + suffix for role in ("link_a", "link_b") for suffix in ("", ".json")}
        results = []
        for item in plan["items"]:
            if item["kind"] == "egress_binding":
                continue
            try:
                if item["kind"] == "container":
                    if item["name"] not in {entry[0] for entry in PURGE_LINK_CONTAINERS}:
                        raise NodeError("invalid_unbind")
                    self.runner.run(["docker", "rm", "-f", item["name"]], timeout=120)
                elif item["kind"] == "file":
                    if item["name"] not in allowed:
                        raise NodeError("invalid_unbind")
                    target = self.path(item["name"])
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target)
                    elif target.exists() or target.is_symlink():
                        target.unlink()
                else:
                    raise NodeError("invalid_unbind")
                results.append(dict(item, result="removed"))
            except Exception as error:  # Report it; the binding itself stays until a retry succeeds.
                results.append(dict(item, result="failed",
                                    error=str(error) if isinstance(error, NodeError) else type(error).__name__))
        complete = all(entry["result"] == "removed" for entry in results)
        if complete and plan["items"]:
            write_private(self.path(STATE + "/" + UNBIND_MARKER), canonical({"endpoints": plan["endpoints"]}))
            binding = [item for item in plan["items"] if item["kind"] == "egress_binding"]
            if binding:
                # Only after every old link client is gone does the protected
                # EXIT move to the replacement node. Guards and rules stay, so
                # the bot's marked traffic is dropped until the new links run.
                path = self.path(STATE + "/bot-egress.json")
                active = json.loads(path.read_text())["policy"].get("active", "link_a")
                if active not in mode_links(mode):
                    active = "link_a"  # The replacement node has no LINK-B.
                policy = dict(plan["endpoints"], active=active)
                if mode != "three":
                    policy["address_mode"] = mode
                write_private(path, canonical({"version": 1, "node_id": "local", "policy": policy}))
                results.append(dict(binding[0], result="rebound"))
        return {"version": VERSION, "node_id": node_id, "token": plan["token"], "results": results, "complete": complete}

    def _schedule_final(self, names):
        """Remove the service access after this call has returned its result.

        The running helper holds the journal and operation lock, and its SSH
        session belongs to the service user. A transient systemd timer runs
        outside that session: it revokes sudo first, waits for the session to
        end, then deletes the account, the helper and the state directory.
        """
        script = purge_final_script(names)
        try:
            self.runner.run(["systemd-run", "--unit", PURGE_FINAL_UNIT, "--description",
                             "Remove amnezia-control service access", "--collect",
                             "--on-active=" + str(PURGE_FINAL_DELAY), "--timer-property=AccuracySec=1s",
                             "/bin/sh", "-c", script])
            return {"state": "scheduled", "unit": PURGE_FINAL_UNIT, "items": sorted(names)}
        except (NodeError, OSError):
            pass
        if self._quiet(["systemctl", "is-active", "--quiet", PURGE_FINAL_UNIT + ".timer"]) is not None:
            return {"state": "already_scheduled", "unit": PURGE_FINAL_UNIT, "items": sorted(names)}
        try:
            # Without systemd-run: a detached session that outlives the SSH call.
            self.runner.run(["setsid", "-f", "/bin/sh", "-c", "sleep " + str(PURGE_FINAL_DELAY) + "\n" + script])
            return {"state": "scheduled", "unit": None, "items": sorted(names)}
        except (NodeError, OSError):
            return {"state": "failed", "unit": None, "items": sorted(names)}


def purge_final_script(names):
    """Fixed shell text for the last removal step; no caller input reaches it."""
    names = set(names)
    lines = ["set -u"]
    if "sudoers" in names:
        # Revoke privilege first, so no further helper call can start as root.
        lines.append('if [ "$(cat ' + SUDOERS + ' 2>/dev/null)" = ' + shlex.quote(SUDOERS_RULE.rstrip("\n"))
                     + " ]; then rm -f " + SUDOERS + "; fi")
    # The purge's own SSH session runs as the service user; let it end first.
    lines += ["i=0", "while pgrep -u " + SERVICE_USER + ' >/dev/null 2>&1 && [ "$i" -lt 120 ]; do sleep 1; i=$((i+1)); done']
    if "service_user" in names:
        lines += ["pkill -KILL -u " + SERVICE_USER + " >/dev/null 2>&1 && sleep 1",
                  "if getent passwd " + SERVICE_USER + " | grep -q ':" + SERVICE_HOME + ":/bin/sh$'; then userdel "
                  + SERVICE_USER + "; fi"]
    if "service_home" in names:
        lines.append("rm -rf " + SERVICE_HOME)
    if "helper" in names:
        lines += ["rm -rf " + os.path.dirname(HELPER), "rmdir " + os.path.dirname(os.path.dirname(HELPER)) + " 2>/dev/null"]
    if "state" in names:
        lines.append("rm -rf " + STATE)
    # Anything else there (for example the controller's private root) keeps the parent.
    lines += ["rmdir " + os.path.dirname(STATE) + " 2>/dev/null", "exit 0"]
    return "\n".join(lines) + "\n"


def agent_report(directory=Path("/var/lib/amnezia-control/agent"), *, password_file=None, addresses=None):
    directory = Path(directory)
    config = json.loads((directory / "config.json").read_text())
    node_id = str(uuid.UUID(config["node_id"]))
    if addresses is None:
        interfaces = json.loads(Runner().run(["ip", "-j", "address", "show"]))
        addresses = []
        for interface in interfaces:
            for entry in interface.get("addr_info", []):
                ip = ipaddress.ip_address(entry["local"])
                if ip.version == 4 and ip.is_global and not ip.is_multicast:
                    addresses.append(str(ip))
    sequence_file = directory / "sequence"
    sequence = int(sequence_file.read_text()) + 1 if sequence_file.exists() else 1
    write_private(sequence_file, str(sequence).encode())
    password_file = Path(password_file) if password_file else Path(os.environ["CREDENTIALS_DIRECTORY"]) / "agent-password"
    context = ssl.create_default_context(cafile=str(directory / "ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(directory / "agent.crt"), str(directory / "agent.key"), password=password_file.read_bytes())
    body = {"version": VERSION, "node_id": node_id, "sequence": sequence,
            "addresses": sorted(set(addresses)), "source": "interfaces"}
    endpoint = urllib.parse.urlsplit(config["url"])
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment:
        raise NodeError("invalid_controller_url")
    protected_exit = config.get("protected_exit")
    if protected_exit is None:
        # Older enrollment files keep their previous behavior until re-enrolled.
        # They must not be presented as having verified source independence.
        sources = [None]
    else:
        sources = sorted({str(ipaddress.IPv4Address(value)) for value in addresses
                          if str(ipaddress.IPv4Address(value)) != protected_exit})
        if not sources and config.get("shared_exit") is True and protected_exit in addresses:
            sources = [protected_exit]
        if not sources:
            raise NodeError("no_reporting_link_address")
        preferred_path = directory / "source-address"
        preferred = preferred_path.read_text() if preferred_path.exists() else None
        if preferred in sources:
            sources.remove(preferred)
            sources.insert(0, preferred)
    for source in sources:
        connection = None
        try:
            connection = http.client.HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=10,
                context=context, source_address=(source, 0) if source else None)
            # Direct HTTPS has no ambient proxy and never follows a redirect.
            connection.request("POST", "/node/report", body=canonical(body), headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(16385)
            if len(raw) > 16384:
                raise NodeError("report_response_too_large")
            result = json.loads(raw)
            if response.status == 409:
                value = result.get("next_sequence")
                if type(value) is int and sequence < value < 2 ** 62:
                    write_private(sequence_file, str(value-1).encode())
                raise NodeError("report_sequence_recovered")
            if response.status != 200 or result.get("accepted") is not True or result.get("sequence") != sequence:
                raise NodeError("report_not_accepted")
            if source is not None:
                write_private(directory / "source-address", source.encode())
            return result
        except (OSError, http.client.HTTPException):
            continue  # Retry the same authenticated frame on another local LINK.
        finally:
            if connection is not None:
                connection.close()
    raise NodeError("report_unavailable")


def agent_loop():
    delay = 15
    while True:
        try:
            agent_report()
            delay = 15
        except Exception:
            delay = min(300, max(15, delay * 2))
        time.sleep(delay)


def main():
    try:
        # sudo may consume the first password line, or leave it when credentials
        # are cached. The final JSON line is the only command frame in either case.
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise NodeError("request_too_large")
        request = json.loads(raw.splitlines()[-1])
        node = Node(source=globals().get("__managed_source__"))
        if request.get("operation") == "probe":
            result = node.probe()
        else:
            if os.geteuid() != 0:
                raise NodeError("root_required")
            result = node.execute(request)
        print(json.dumps({"ok": True, "result": result}))
    except Exception as error:
        code = str(error) if isinstance(error, NodeError) else "node_operation_failed"
        print(json.dumps({"ok": False, "error": code}))
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1:] == ['--routing-watch']:
        if os.geteuid() != 0:
            raise SystemExit('root required')
        node = Node()
        previous = None
        checked = 0.0
        while True:
            due = time.monotonic() - checked >= LINK_CHECK_INTERVAL
            try:
                state = node.reconcile_routing(check_links=due)
            except Exception:
                state = 'repair_failed'
            if due and state != 'busy':
                checked = time.monotonic()
            if state == 'repaired' or state != previous:
                print(json.dumps({'routing': state}), flush=True)
            previous = state
            time.sleep(5)
    elif sys.argv[1:] == ["--agent"]:
        agent_loop()
    elif sys.argv[1:] == ["--dns-proxy"]:
        if os.geteuid() != 0:
            raise SystemExit("root required")
        dns_proxy()
    elif len(sys.argv) == 3 and sys.argv[1] == "--vless-health":
        vless_health_server(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] in ("--egress-guard", "--egress-routes") and sys.argv[2] in ("local", "foreign"):
        if os.geteuid() != 0:
            raise SystemExit("root required")
        Node().restore_egress(sys.argv[2], activate=sys.argv[1] == "--egress-routes")
    else:
        main()

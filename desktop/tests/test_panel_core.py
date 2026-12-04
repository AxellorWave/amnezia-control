"""Qt-free core: stores, commands, parsing, release check. No paramiko or PySide6 needed."""
import base64
import hashlib
import io
import json
import os
import re
import shlex

import pytest

from amnezia_panel.core import ansi, commands, help, release
from amnezia_panel.core import status as status_model
from amnezia_panel.core.known_hosts import CHANGED, KNOWN, UNKNOWN, KnownHosts, fingerprint, host_entry
from amnezia_panel.core.secrets import Credentials, SecretStore
from amnezia_panel.core.settings import ServerProfile, Settings, SettingsError, SettingsStore

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ------------------------------------------------------------------ settings
def test_settings_round_trip_without_secrets(panel_home):
    store = SettingsStore()
    settings = Settings()
    profile = settings.upsert(ServerProfile(host="203.0.113.10", port=2222, user="admin", auth="key",
                                            key_path=r"C:\Users\a\.ssh\id_ed25519", remember=True))
    settings.last_server = profile.id
    store.save(settings)
    raw = (panel_home / "settings.json").read_text(encoding="utf-8")
    assert "password" not in raw and "passphrase" not in raw
    loaded = store.load()
    assert loaded.servers == [profile] and loaded.last_server == profile.id
    assert loaded.find(profile.id).title == "admin@203.0.113.10:2222"


def test_settings_validation_and_broken_file(panel_home):
    for bad in (ServerProfile(host=""), ServerProfile(host="http://x"), ServerProfile(host="a b"),
                ServerProfile(host="1.2.3.4", port=0), ServerProfile(host="1.2.3.4", user="Root;rm"),
                ServerProfile(host="1.2.3.4", auth="key")):
        assert bad.validate()
        with pytest.raises(SettingsError):
            Settings().upsert(bad)
    assert ServerProfile(host="vpn.example.com").validate() is None
    (panel_home / "settings.json").write_text("{broken", encoding="utf-8")
    assert SettingsStore().load().servers == []
    (panel_home / "settings.json").write_text(json.dumps({"servers": [{"host": "bad host"}, {"host": "1.2.3.4"}]}))
    assert [server.host for server in SettingsStore().load().servers] == ["1.2.3.4"]


# ------------------------------------------------------------------- secrets
class FakeKeyring:
    def __init__(self, fail=False):
        self.values, self.fail = {}, fail

    def get_password(self, service, account):
        return self.values.get((service, account))

    def set_password(self, service, account, value):
        if self.fail:
            raise RuntimeError("locked")
        self.values[(service, account)] = value

    def delete_password(self, service, account):
        class PasswordDeleteError(Exception):
            pass
        if (service, account) not in self.values:
            raise PasswordDeleteError()
        del self.values[(service, account)]


def test_secrets_only_with_remember_and_never_in_repr():
    keyring = FakeKeyring()
    store = SecretStore(keyring)
    profile = ServerProfile(host="1.2.3.4", remember=False)
    secret = Credentials(password="hunter2-secret")
    assert store.save(profile, secret) and keyring.values == {}
    assert "hunter2" not in repr(secret) and "hunter2" not in str(secret)
    profile.remember = True
    assert store.save(profile, secret)
    assert store.load(profile).password == "hunter2-secret"
    profile.remember = False
    store.save(profile, secret)  # unticking forgets
    assert keyring.values == {}
    assert store.load(profile).password == ""
    profile.remember = True
    assert SecretStore(FakeKeyring(fail=True)).save(profile, secret) is False


# --------------------------------------------------------------- known hosts
def test_fingerprint_matches_openssh_format():
    blob = b"\x00\x00\x00\x0bssh-ed25519" + bytes(range(36))
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert fingerprint(blob) == expected and not expected.endswith("=")


def test_known_hosts_confirm_refuse_changed_and_forget(panel_home):
    hosts = KnownHosts()
    blob, other = b"key-one", b"key-two"
    assert hosts.check("1.2.3.4", 22, "ssh-ed25519", blob) == UNKNOWN
    hosts.add("1.2.3.4", 22, "ssh-ed25519", blob)
    hosts.add("1.2.3.4", 2222, "ssh-ed25519", other)
    assert hosts.check("1.2.3.4", 22, "ssh-ed25519", blob) == KNOWN
    assert hosts.check("1.2.3.4", 22, "ssh-ed25519", other) == CHANGED
    assert hosts.check("1.2.3.4", 2222, "ssh-ed25519", other) == KNOWN
    with pytest.raises(ValueError):
        hosts.add("1.2.3.4", 22, "ssh-ed25519", other)  # never silently replaced
    text = (panel_home / "known_hosts").read_text()
    assert text.splitlines()[0] == "1.2.3.4 ssh-ed25519 " + base64.b64encode(blob).decode()
    assert host_entry("1.2.3.4", 2222) == "[1.2.3.4]:2222"
    hosts.forget("1.2.3.4", 22)
    assert hosts.check("1.2.3.4", 22, "ssh-ed25519", blob) == UNKNOWN
    assert hosts.check("1.2.3.4", 2222, "ssh-ed25519", other) == KNOWN


# ---------------------------------------------------------------------- ansi
def test_strip_ansi_and_terminal_text():
    assert ansi.strip_ansi("\x1b[1m\x1b[36mКонтроллер\x1b[0m\x1b]0;title\x07 ok\x1b(B") == "Контроллер ok"
    terminal = ansi.TerminalText()
    assert terminal.feed("   \x1b[36m?\x1b[0m Выбери пункт: ") == []
    assert terminal.line == "   ? Выбери пункт: "
    assert terminal.feed("8\r\nдальше\n") == ["   ? Выбери пункт: 8", "дальше"]
    terminal.feed("10%\r20%\r30%")
    assert terminal.line == "30%"
    assert terminal.feed("\x1b[3") == [] and terminal.line == "30%"  # split escape held back
    assert terminal.feed("2mкрасный\x1b[0m\r") == [] and terminal.line == "30%красный"
    assert terminal.feed("\nконец\n") == ["30%красный", "конец"]


# ------------------------------------------------------------------ commands
def test_commands_are_fixed_and_quoted():
    assert commands.logs("bot").script == ("cd /opt/amnezia-bot && docker compose logs --no-color --tail 200 bot")
    assert commands.restart("node-controller").script.endswith("docker compose restart node-controller")
    assert commands.restart().script == "cd /opt/amnezia-bot && docker compose restart"
    for bad in ("bot; reboot", "nginx", ""):
        with pytest.raises(ValueError):
            commands.logs(bad)
        with pytest.raises(ValueError):
            commands.restart(bad)
    assert "NONINTERACTIVE=1 bash /opt/amnezia-bot/deploy.sh --update" in commands.update().script
    assert "control_cli backup --send" in commands.backup(True).script
    assert "--send" not in commands.backup(False).script
    assert commands.FLOWS["migrate"].script.endswith("bash /opt/amnezia-bot/deploy.sh --migrate")
    assert commands.FLOWS["executor"].script.endswith("deploy.sh --update-executor")
    assert ("curl -fsSL https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh "
            "-o deploy.sh && bash deploy.sh") in commands.FLOWS["install"].script
    assert commands.FLOWS["replace"].menu_choice == "8" and commands.FLOWS["remove"].menu_choice == "7"


def test_as_root_never_embeds_the_password():
    line = commands.as_root("echo 'x' && true", is_root=False)
    assert line.startswith("sudo -S -p '' bash -c ")
    assert shlex.split(line)[-1] == "echo 'x' && true"
    assert commands.as_root("true", is_root=True) == "bash -c true"
    console = commands.console_line(commands.FLOWS["menu"], is_root=False)
    assert shlex.split(console)[:3] == ["sudo", "-p", commands.SUDO_PROMPT]


def test_parse_backup_validates_paths():
    out = '{"path": "/data/backups/archives/vpnbot-full-20261204.tar.gz", "sent": 2}\nHOST_DATA=/srv/data\n'
    assert commands.parse_backup(out) == ("/data/backups/archives/vpnbot-full-20261204.tar.gz",
                                          "/srv/data/backups/archives/vpnbot-full-20261204.tar.gz", 2)
    _, host, sent = commands.parse_backup('{"path": "/data/backups/archives/a.tar.gz"}\nHOST_DATA=\n')
    assert host == "/opt/amnezia-bot/data/backups/archives/a.tar.gz" and sent is None
    for bad in ('{"path": "/etc/shadow"}', '{"path": "/data/../etc/x.tar.gz"}', '{"path": "/data/a b.tar.gz"}',
                "no json", '{"path": "/data/x.tar.gz"}\nHOST_DATA=/tmp/$(reboot)'):
        with pytest.raises(ValueError):
            commands.parse_backup(bad)
    with pytest.raises(ValueError):
        commands.read_file("/data/../../etc/passwd.tar.gz")
    assert commands.read_file("/opt/amnezia-bot/data/x.tar.gz").script == "cat -- /opt/amnezia-bot/data/x.tar.gz"


# -------------------------------------------------------------------- status
SAMPLE = """@@installed
yes
@@running
true
@@json
{"mode": "active", "users": 13, "devices": 22, "protocols": ["awg", "xray"], "controller_ip": "31.76.0.1", \
"foreign": [{"id": "n1", "name": "Germany", "endpoints": {"exit": "150.0.0.3", "link_a": "150.0.0.1", \
"link_b": "150.0.0.2"}, "reported": true, "report_age": 600, "report_stale": true}], \
"link_monitor": {"active": "link_a", "results": {"link_a": true, "link_b": false}, "checked_at": 1000, \
"down": {"link_a": false, "link_b": true}, "unavailable": false, "last_switch": null}}
@@text
Режим: рабочий
@@monitor
@@services
bot\trunning\tUp 2 hours
worker\texited\tExited (1) 3 minutes ago
@@containers
amnezia-awg2\tUp 3 days
other-project\tUp 1 day
@@code
abc1234 fix (2 days ago)
@@disk
12G
@@end
"""


def test_status_parse_structured_facts():
    state = status_model.parse(SAMPLE.replace("\\t", "\t"))
    assert state.installed == "yes" and state.bot_running and state.facts_available
    assert (state.users, state.devices, state.protocols) == (13, 22, ["awg", "xray"])
    [node] = state.foreign
    assert node.endpoints["link_b"] == "150.0.0.2"
    assert "10 мин назад" in status_model.report_text(node) and "нет свежих" in status_model.report_text(node)
    assert state.services == [("bot", "running", "Up 2 hours"), ("worker", "exited", "Exited (1) 3 minutes ago")]
    assert state.containers == [("amnezia-awg2", "Up 3 days")]
    assert state.code.startswith("abc1234") and state.disk == "12G"
    assert status_model.mode_text(state) == "рабочий"
    rows = status_model.monitor_lines(state.link_monitor, now=1030)
    assert ("Активный канал", "LINK-A", None) in rows
    assert ("LINK-A", "работает", True) in rows
    assert ("LINK-B", "не отвечает (признан недоступным)", False) in rows
    assert ("Последняя проверка", "30 с назад", None) in rows


def test_status_old_server_and_monitor_fallback():
    output = ("@@installed\nyes\n@@running\ntrue\n@@json\nusage: python -m app.control_cli\n"
              "error: unrecognized arguments: --json\n@@text\nРежим: рабочий\n@@monitor\n"
              '{"active": "link_b", "results": {"link_a": false, "link_b": true}, "unavailable": true}\n@@end\n')
    state = status_model.parse(output)
    assert not state.facts_available and state.text == "Режим: рабочий"
    assert "старая версия" in status_model.mode_text(state)
    assert state.link_monitor["active"] == "link_b"
    assert ("Внимание", "оба канала недоступны: зарубежные адреса заблокированы", False) in \
        status_model.monitor_lines(state.link_monitor)
    empty = status_model.parse("@@installed\nno\n@@running\nfalse\n@@end\n")
    assert status_model.mode_text(empty) == "бот не установлен"
    assert status_model.monitor_lines(None)[0][2] is None


def test_status_script_sections_match_parser():
    names = re.findall(r"echo '@@(\w+)'", commands.STATUS_SCRIPT)
    assert names == ["installed", "running", "json", "text", "monitor", "services", "containers", "code", "disk", "end"]
    assert "status --json" in commands.STATUS_SCRIPT and commands.LINK_MONITOR in commands.STATUS_SCRIPT


# ------------------------------------------------------------------- release
def _releases():
    return [
        {"tag_name": "desktop-v0.3.0", "draft": True, "html_url": "https://github.com/AxellorWave/amnezia-control/x"},
        {"tag_name": "desktop-v0.4.0", "prerelease": True, "html_url": "https://github.com/AxellorWave/amnezia-control/y"},
        {"tag_name": "v9.9.9", "html_url": "https://github.com/AxellorWave/amnezia-control/z"},
        {"tag_name": "desktop-v0.2.0", "html_url": "https://github.com/AxellorWave/amnezia-control/releases/tag/desktop-v0.2.0"},
        {"tag_name": "desktop-v0.10.0", "html_url": "https://evil.example/download"},
        {"tag_name": "desktop-v0.1.5", "html_url": "https://github.com/AxellorWave/amnezia-control/releases/tag/desktop-v0.1.5"},
    ]


def test_release_newest_and_comparison():
    newest = release.newest(_releases())
    assert newest.version == "0.2.0" and newest.url.endswith("desktop-v0.2.0")
    assert release.is_newer("0.10.0", "0.9.1") and not release.is_newer("0.1.0", "0.1.0")
    assert not release.is_newer("garbage", "0.1.0")
    assert release.newest({"message": "rate limited"}) is None


def test_release_check_uses_public_api_without_token():
    seen = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(request, timeout):
        seen.append(request)
        return Response(json.dumps(_releases()).encode())

    assert release.check(opener, current="0.1.0").version == "0.2.0"
    assert release.check(opener, current="0.2.0") is None
    assert seen[0].full_url.startswith("https://api.github.com/repos/AxellorWave/amnezia-control/releases")
    assert "Authorization" not in seen[0].headers


# ---------------------------------------------------------------------- help
def test_help_ports_follow_install_docs():
    with open(os.path.join(ROOT, "docs", "install.md"), encoding="utf-8") as handle:
        docs = handle.read()
    table = [line for line in docs.splitlines() if line.startswith("| Россия |") or line.startswith("| Германия |")]
    assert table
    ports_page = help.TOPICS["ports"][1]
    for line in table:
        server, port = [cell.strip() for cell in line.strip("|").split("|")][:2]
        assert port in ports_page, port
    assert "CDN" in help.TOPICS["dns"][1] and "AAAA" in help.TOPICS["dns"][1]
    assert "ssh-keygen -t ed25519" in help.TOPICS["ssh-key"][1]


def test_icon_ships_with_the_package_and_the_exe():
    import os
    from amnezia_panel.ui import app
    assert os.path.isfile(app.ICON)
    ico = os.path.join(os.path.dirname(app.ICON), "icon.ico")
    with open(ico, "rb") as handle:
        assert handle.read(4) == b"\x00\x00\x01\x00"  # ICO header
    spec = open(os.path.join(os.path.dirname(__file__), "..", "amnezia_panel.spec")).read()
    assert "icon.ico" in spec and "icon.png" in spec

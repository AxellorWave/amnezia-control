"""Session against an in-process paramiko SSH server: host key trust, auth, sudo, console."""
import shlex
import socket
import threading
import time

import pytest

paramiko = pytest.importorskip("paramiko")

from amnezia_panel.core import commands  # noqa: E402
from amnezia_panel.core.known_hosts import KnownHosts, fingerprint  # noqa: E402
from amnezia_panel.core.secrets import Credentials  # noqa: E402
from amnezia_panel.core.settings import ServerProfile  # noqa: E402
from amnezia_panel.core.ssh import (ConsoleDriver, HostKeyChanged, HostKeyUnknown, Session, SshError,  # noqa: E402
                                    looks_secret)

PASSWORD = "s3cret-Pass"
ARCHIVE = b"\x1f\x8b binary \x00\xff archive"


class Handler(paramiko.ServerInterface):
    def __init__(self, server):
        self.server = server

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = password == PASSWORD and username in ("root", "admin")
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_exec_request(self, channel, command):
        threading.Thread(target=self.server.respond, args=(channel, command.decode()), daemon=True).start()
        return True


class FakeServer:
    def __init__(self):
        self.key = paramiko.ECDSAKey.generate()
        self.commands = []
        self.stdin = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.transports = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            transport = paramiko.Transport(conn)
            transport.add_server_key(self.key)
            self.transports.append(transport)
            try:
                transport.start_server(server=Handler(self))
            except Exception:
                continue
            self.user = None

    def respond(self, channel, command):
        time.sleep(0.05)  # let the server acknowledge the exec request first
        self.commands.append(command)
        user = channel.get_transport().get_username()
        if command == "id -u":
            channel.sendall(b"0\n" if user == "root" else b"1000\n")
        elif command.startswith("sudo -S"):
            line = b""
            while not line.endswith(b"\n"):
                data = channel.recv(1)
                if not data:
                    break
                line += data
            self.stdin.append(line)
            if line != (PASSWORD + "\n").encode():
                channel.sendall(b"Sorry, try again.\n")
                channel.send_exit_status(1)
                channel.close()
                return
            self._script(channel, shlex.split(command)[-1])
        elif command.startswith("bash -c "):
            self._script(channel, shlex.split(command)[-1])
        elif command.startswith("sudo -p"):
            channel.sendall(commands.SUDO_PROMPT.encode())
            answer = b""
            while not answer.endswith(b"\n"):
                answer += channel.recv(1)
            self.stdin.append(answer)
            channel.sendall("\r\n   1) Обновить бота\r\n   8) Заменить зарубежный сервер\r\n"
                            "   \x1b[36m?\x1b[0m Выбери пункт: ".encode())
            choice = b""
            while not choice.endswith(b"\n"):
                choice += channel.recv(1)
            self.stdin.append(choice)
            channel.sendall(b"\r\n==> done\r\n")
            channel.send_exit_status(0)
            channel.close()
            return
        else:
            channel.send_exit_status(127)
            channel.close()
            return
        channel.send_exit_status(0)
        channel.close()

    def _script(self, channel, script):
        if script.startswith("cat -- "):
            channel.sendall(ARCHIVE)
        elif script == "echo-password":
            channel.sendall(f"oops {PASSWORD} leaked\n".encode())
        else:
            channel.sendall(f"ran: {script}\n".encode())

    def close(self):
        self.sock.close()
        for transport in self.transports:
            transport.close()


@pytest.fixture
def server():
    instance = FakeServer()
    yield instance
    instance.close()


def _session(server, user="root", password=PASSWORD):
    profile = ServerProfile(host="127.0.0.1", port=server.port, user=user)
    return Session(profile, Credentials(password=password), KnownHosts())


def _trust(server):
    KnownHosts().add("127.0.0.1", server.port, server.key.get_name(), server.key.asbytes())


def test_unknown_key_is_shown_then_confirmed(server, panel_home):
    session = _session(server)
    with pytest.raises(HostKeyUnknown) as raised:
        session.connect()
    unknown = raised.value
    assert unknown.fingerprint == fingerprint(server.key.asbytes())
    assert not (panel_home / "known_hosts").exists()  # nothing stored before confirmation
    session.accept_host_key(unknown)
    session.connect()
    try:
        assert session.is_root
        result = session.run_script("echo hi")
        assert result.ok and result.output == "ran: echo hi\n"
        assert server.commands[-1] == "bash -c 'echo hi'"
    finally:
        session.close()


def test_changed_key_is_refused(server):
    other = paramiko.ECDSAKey.generate()
    KnownHosts().add("127.0.0.1", server.port, other.get_name(), other.asbytes())
    with pytest.raises(HostKeyChanged) as raised:
        _session(server).connect()
    assert "не совпадает" in str(raised.value)
    assert fingerprint(server.key.asbytes()) in str(raised.value)
    with pytest.raises(HostKeyChanged):
        _session(server).accept_host_key(HostKeyUnknown("127.0.0.1", server.port, server.key.get_name(),
                                                        server.key.asbytes()))


def test_wrong_password_message_has_no_secret(server):
    _trust(server)
    with pytest.raises(SshError) as raised:
        _session(server, password="wrong-secret-123").connect()
    assert "не принял вход" in str(raised.value)
    assert "wrong-secret-123" not in str(raised.value) and "wrong-secret-123" not in repr(raised.value)


def test_sudo_user_sends_password_on_stdin_only_and_output_is_redacted(server, tmp_path):
    _trust(server)
    session = _session(server, user="admin").connect()
    try:
        assert not session.is_root
        result = session.run(commands.restart("bot"))
        assert result.ok and "docker compose restart bot" in result.output
        assert all(PASSWORD not in command for command in server.commands)
        assert server.stdin and all(line == (PASSWORD + "\n").encode() for line in server.stdin)
        leaked = session.run_script("echo-password")
        assert PASSWORD not in leaked.output and "***" in leaked.output
        target = tmp_path / "copy.tar.gz"
        session.download("/opt/amnezia-bot/data/backups/archives/x.tar.gz", str(target))
        assert target.read_bytes() == ARCHIVE and not (tmp_path / "copy.tar.gz.part").exists()
    finally:
        session.close()


def test_console_answers_sudo_and_menu_item(server):
    _trust(server)
    session = _session(server, user="admin").connect()
    try:
        driver = session.open_console(commands.FLOWS["replace"])
        seen = []
        for _ in range(100):
            result = driver.read(0.2)
            if result is None:
                break
            seen.extend(result[0])
        text = "\n".join(seen)
        assert commands.SUDO_PROMPT not in text and "==> done" in text
        assert "   ? Выбери пункт: " in text or any("Выбери пункт" in line for line in seen)
        assert server.stdin[-2:] == [(PASSWORD + "\n").encode(), b"8\n"]
        assert all(PASSWORD not in line for line in seen)
    finally:
        session.close()


class FakeChannel:
    def __init__(self):
        self.sent = []

    def sendall(self, data):
        self.sent.append(data)


def test_console_driver_types_menu_choice_once_and_only_in_the_installed_menu():
    channel = FakeChannel()
    driver = ConsoleDriver(channel, commands.FLOWS["remove"], sudo_password=None)
    driver.process("На этом сервере бота нет. Что сделать?\r\n   1) Установить\r\n   ? Выбери пункт: ")
    assert channel.sent == []
    driver.process("\r\n   7) Удалить бота с этого сервера\r\n   ? Выбери пункт: ")
    driver.process("\r\n   ? Выбери пункт: ")
    assert channel.sent == [b"7\n"]
    driver.send("да\n")
    assert channel.sent[-1] == "да\n".encode()
    plain = ConsoleDriver(FakeChannel(), commands.FLOWS["menu"], sudo_password="pw")
    lines, current = plain.process(commands.SUDO_PROMPT)
    assert plain.channel.sent == [b"pw\n"] and current == ""
    plain.process(commands.SUDO_PROMPT)  # one attempt only
    assert plain.channel.sent == [b"pw\n"]


def test_secret_prompt_detection():
    assert looks_secret("   ? Токен бота от @BotFather: ")
    assert looks_secret("Пароль root нового сервера: ")
    assert not looks_secret("   ? Выбери пункт: ")

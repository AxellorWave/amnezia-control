"""SSH session to the controller (paramiko), with confirmed host keys only.

Errors are re-raised as SshError with a Russian message built here: paramiko's
own exception text is never shown, so it cannot carry secrets into the UI or logs.
"""
import codecs
import io
import os
import socket
import threading
from dataclasses import dataclass

from . import commands
from .known_hosts import CHANGED, KNOWN, fingerprint, host_entry

CONNECT_TIMEOUT = 15
HOST_KEY_HELP = ("Сверь отпечаток с консолью хостера (раздел сервера: SSH, «Fingerprint» или "
                 "«Отпечаток ключа»; либо в веб-консоли выполни ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub). "
                 "Подтверждай, только если отпечатки совпадают.")


class SshError(Exception):
    """Failure with a message safe to show: no passwords, keys or raw server errors."""


class HostKeyUnknown(SshError):
    def __init__(self, host, port, keytype, blob):
        self.host, self.port, self.keytype, self.blob = host, port, keytype, blob
        self.fingerprint = fingerprint(blob)
        super().__init__(f"Сервер {host}:{port} ещё не подтверждён. Ключ {keytype}, отпечаток {self.fingerprint}.")


class HostKeyChanged(SshError):
    def __init__(self, host, port, presented=None):
        self.host, self.port, self.presented = host, port, presented
        shown = f" Сервер предъявил {presented}." if presented else ""
        super().__init__(
            f"Ключ сервера {host}:{port} не совпадает с подтверждённым ранее. Подключение остановлено.{shown} "
            "Так бывает после переустановки системы, но может означать и подмену сервера. Сверь отпечаток "
            "в консоли хостера; если сервер действительно переустановлен, удали сохранённый ключ в списке "
            "серверов и подключись заново.")


def _paramiko():
    import paramiko
    return paramiko


def _network_error(error):
    if isinstance(error, socket.timeout):
        return SshError("Сервер не ответил вовремя. Проверь адрес, порт SSH и firewall хостера.")
    if isinstance(error, socket.gaierror):
        return SshError("Не удалось найти сервер по этому имени. Проверь адрес.")
    if isinstance(error, ConnectionRefusedError):
        return SshError("Сервер отклонил соединение: на этом порту не работает SSH.")
    return SshError("Нет связи с сервером. Проверь адрес, порт SSH и интернет.")


def probe_host_key(host, port, timeout=CONNECT_TIMEOUT):
    """(keytype, blob) the server presents; nothing is authenticated or stored."""
    paramiko = _paramiko()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as error:
        raise _network_error(error) from None
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return key.get_name(), key.asbytes()
    except (paramiko.SSHException, OSError, EOFError):
        raise SshError("Не удалось начать SSH-сеанс: на этом порту не SSH или соединение оборвалось.") from None
    finally:
        transport.close()


KEY_LIMIT = 1024 * 1024
KEY_FORMAT_HINT = "Нужен закрытый ключ OpenSSH (например id_ed25519), а не .pub и не .ppk."


def key_text(data):
    """Private key text from file bytes saved by any Windows editor.

    Notepad and PowerShell redirection add a BOM, write UTF-16 or CRLF line
    ends; OpenSSH keys themselves are plain ASCII.
    """
    try:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16")
        else:
            text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SshError("Файл ключа не текстовый. " + KEY_FORMAT_HINT) from None
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if text.startswith("PuTTY-User-Key-File"):
        raise SshError("Это ключ PuTTY (.ppk). Сохрани его в формате OpenSSH: PuTTYgen → Conversions → "
                       "Export OpenSSH key, или создай ключ командой ssh-keygen.")
    if text.startswith(("ssh-", "ecdsa-", "sk-")):
        raise SshError("Это открытый ключ (.pub). Укажи файл без .pub — закрытую часть ключа.")
    if not text.startswith("-----BEGIN"):
        raise SshError("В файле нет закрытого ключа. " + KEY_FORMAT_HINT)
    return text + "\n"


def load_private_key(path, passphrase=""):
    paramiko = _paramiko()
    if not path or not os.path.isfile(path):
        raise SshError("Файл ключа не найден.")
    try:
        with open(path, "rb") as handle:
            data = handle.read(KEY_LIMIT + 1)
    except OSError:
        raise SshError("Не удалось открыть файл ключа: проверь права доступа.") from None
    if len(data) > KEY_LIMIT:
        raise SshError("Файл слишком большой для ключа. " + KEY_FORMAT_HINT)
    text = key_text(data)
    secret = passphrase or None
    missing = False
    for kind in ("Ed25519Key", "ECDSAKey", "RSAKey"):
        try:
            return getattr(paramiko, kind).from_private_key(io.StringIO(text), password=secret)
        except paramiko.PasswordRequiredException:
            raise SshError("Ключ защищён паролем (passphrase): введи его.") from None
        except ImportError:
            missing = True  # a crypto module did not make it into the build
        except (paramiko.SSHException, ValueError, TypeError, IndexError, AssertionError):
            continue
    if missing:
        raise SshError("В программе не хватает модуля для этого типа ключа. Сообщи разработчику.")
    if secret:
        raise SshError("Не удалось прочитать ключ: неверный passphrase или неподдерживаемый тип ключа.")
    raise SshError("Не удалось прочитать ключ: неподдерживаемый тип или повреждённый файл. " + KEY_FORMAT_HINT)


@dataclass
class Result:
    code: int
    output: str

    @property
    def ok(self):
        return self.code == 0


class Session:
    def __init__(self, profile, credentials, known_hosts, client_factory=None):
        self.profile, self.credentials, self.known_hosts = profile, credentials, known_hosts
        self._client_factory = client_factory
        self.client = None
        self.is_root = profile.is_root

    # ------------------------------------------------------------ connection
    def connect(self):
        """Connect with a confirmed key; HostKeyUnknown asks the UI to confirm first."""
        paramiko = _paramiko()
        profile = self.profile
        known = self.known_hosts.keys(profile.host, profile.port)
        if not known:
            keytype, blob = probe_host_key(profile.host, profile.port)
            raise HostKeyUnknown(profile.host, profile.port, keytype, blob)
        client = (self._client_factory or paramiko.SSHClient)()
        for keytype, blob in known:
            try:
                client.get_host_keys().add(host_entry(profile.host, profile.port), keytype,
                                           paramiko.PKey.from_type_string(keytype, blob))
            except Exception:
                continue
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        options = dict(hostname=profile.host, port=profile.port, username=profile.user, timeout=CONNECT_TIMEOUT,
                       banner_timeout=CONNECT_TIMEOUT, auth_timeout=CONNECT_TIMEOUT,
                       allow_agent=False, look_for_keys=False)
        if profile.auth == "key":
            options["pkey"] = load_private_key(profile.key_path, self.credentials.passphrase)
        else:
            options["password"] = self.credentials.password
        try:
            client.connect(**options)
        except paramiko.BadHostKeyException as error:
            client.close()
            raise HostKeyChanged(profile.host, profile.port, fingerprint(error.key.asbytes())) from None
        except paramiko.AuthenticationException:
            client.close()
            raise SshError("Сервер не принял вход: проверь имя пользователя и пароль или ключ.") from None
        except paramiko.SSHException:
            client.close()
            # RejectPolicy: the server offered no key of a confirmed type.
            raise HostKeyChanged(profile.host, profile.port) from None
        except OSError as error:
            client.close()
            raise _network_error(error) from None
        self.client = client
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(30)
        self._check_privileges()
        return self

    def accept_host_key(self, unknown):
        """Store a key the administrator confirmed in the dialog."""
        state = self.known_hosts.check(unknown.host, unknown.port, unknown.keytype, unknown.blob)
        if state == CHANGED:
            raise HostKeyChanged(unknown.host, unknown.port, unknown.fingerprint)
        if state != KNOWN:
            self.known_hosts.add(unknown.host, unknown.port, unknown.keytype, unknown.blob)

    def _check_privileges(self):
        uid = self._exec("id -u").output.strip()
        self.is_root = uid == "0"
        if self.is_root:
            return
        if not self.sudo_password:
            if self._exec("sudo -n true").code != 0:
                raise SshError("Пользователю нужен sudo. Для входа по ключу укажи пароль sudo "
                               "или войди как root.")
            return
        if self.run_script("true").code != 0:
            raise SshError("sudo не сработал: неверный пароль или у пользователя нет прав sudo.")

    @property
    def sudo_password(self):
        if self.profile.auth == "password":
            return self.credentials.password
        return self.credentials.sudo

    def close(self):
        client, self.client = self.client, None
        if client is not None:
            client.close()

    @property
    def connected(self):
        transport = self.client.get_transport() if self.client else None
        return bool(transport and transport.is_active())

    # -------------------------------------------------------------- commands
    def _channel(self):
        transport = self.client.get_transport() if self.client else None
        if transport is None or not transport.is_active():
            raise SshError("Соединение с сервером потеряно. Подключись заново.")
        try:
            return transport.open_session(timeout=CONNECT_TIMEOUT)
        except Exception:
            raise SshError("Сервер не открыл канал команды. Подключись заново.") from None

    def _redact(self, text):
        for secret in (self.credentials.password, self.credentials.sudo, self.credentials.passphrase):
            if secret and len(secret) >= 3:
                text = text.replace(secret, "***")
        return text

    def _exec(self, line, *, stdin=None, on_output=None, sink=None, cancel=None):
        channel = self._channel()
        try:
            channel.set_combine_stderr(sink is None)
            channel.exec_command(line)
            if stdin is not None:
                channel.sendall(stdin.encode())
            channel.shutdown_write()
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            parts = []
            channel.settimeout(0.5)
            while True:
                if cancel is not None and cancel.is_set():
                    channel.close()
                    raise SshError("Остановлено.")
                try:
                    data = channel.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    break
                if sink is not None:
                    sink(data)
                    continue
                text = self._redact(decoder.decode(data))
                parts.append(text)
                if on_output and text:
                    on_output(text)
            code = channel.recv_exit_status()
            return Result(code, "".join(parts) + self._redact(decoder.decode(b"", final=True)))
        except SshError:
            raise
        except Exception:  # paramiko.SSHException, OSError, EOFError: no raw text shown
            raise SshError("Соединение оборвалось во время команды.") from None
        finally:
            channel.close()

    def run_script(self, script, *, on_output=None, cancel=None, sink=None):
        line = commands.as_root(script, self.is_root)
        stdin = None if self.is_root or not self.sudo_password else self.sudo_password + "\n"
        return self._exec(line, stdin=stdin, on_output=on_output, cancel=cancel, sink=sink)

    def run(self, command, *, on_output=None, cancel=None):
        return self.run_script(command.script, on_output=on_output, cancel=cancel)

    def download(self, remote_path, local_path, *, on_progress=None, cancel=None):
        """Copy a validated archive to the PC; partial files are removed on failure."""
        command = commands.read_file(remote_path)  # validates the path
        partial = local_path + ".part"
        try:
            with open(partial, "wb") as handle:
                if self.is_root:
                    sftp = self.client.open_sftp()
                    try:
                        sftp.getfo(remote_path, handle, callback=lambda done, total: on_progress and on_progress(done, total))
                    finally:
                        sftp.close()
                else:
                    written = [0]

                    def sink(data):
                        handle.write(data)
                        written[0] += len(data)
                        if on_progress:
                            on_progress(written[0], 0)
                    result = self.run_script(command.script, sink=sink, cancel=cancel)
                    if result.code != 0:
                        raise SshError("Сервер не отдал файл копии.")
            os.replace(partial, local_path)
        except SshError:
            _remove(partial)
            raise
        except (OSError, IOError):
            _remove(partial)
            raise SshError("Не удалось скачать копию: файл недоступен на сервере или нет места на диске.") from None

    def open_console(self, flow, columns=120, rows=40):
        channel = self._channel()
        try:
            channel.get_pty(term="xterm", width=columns, height=rows)
            channel.exec_command(commands.console_line(flow, self.is_root))
        except Exception:
            channel.close()
            raise SshError("Сервер не открыл терминал.") from None
        return ConsoleDriver(channel, flow, sudo_password=None if self.is_root else self.sudo_password,
                             redact=self._redact)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


SECRET_WORDS = ("токен", "парол", "passphrase", "password", "секрет")


def looks_secret(prompt):
    lowered = prompt.lower()
    return any(word in lowered for word in SECRET_WORDS)


class ConsoleDriver:
    """deploy.sh in a PTY: output as plain text, typed answers back.

    Answers the marked sudo prompt itself and, for menu flows, types the menu
    item once when the installed controller's main menu appears.
    """

    def __init__(self, channel, flow, *, sudo_password=None, redact=lambda text: text):
        from .ansi import TerminalText
        self.channel, self.flow = channel, flow
        self.terminal = TerminalText()
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._sudo_password = sudo_password
        self._redact = redact
        self._menu_done = not flow.menu_choice
        self._seen = ""
        self._lock = threading.Lock()
        self.closed = False

    def read(self, timeout=0.2):
        """(finished lines, current line) or None at the end of the session."""
        self.channel.settimeout(timeout)
        try:
            data = self.channel.recv(65536)
        except socket.timeout:
            return [], self.terminal.line
        except OSError:
            data = b""
        if not data:
            self.closed = True
            return None
        return self.process(self._decoder.decode(data))

    def process(self, text):
        if commands.SUDO_PROMPT in text:
            text = text.replace(commands.SUDO_PROMPT, "")
            if self._sudo_password is not None:
                self._send_raw(self._sudo_password + "\n")
                self._sudo_password = None  # one attempt; a wrong password ends sudo
        lines = [self._redact(line) for line in self.terminal.feed(text)]
        current = self._redact(self.terminal.line)
        if not self._menu_done:
            self._seen = (self._seen + "\n".join(lines) + "\n")[-4000:]
            if self.flow.menu_choice and _menu_item(self.flow) in self._seen and commands.MENU_PROMPT in current:
                self._menu_done = True
                self._send_raw(self.flow.menu_choice + "\n")
        return lines, current

    def _send_raw(self, text):
        with self._lock:
            if not self.closed:
                self.channel.sendall(text.encode())

    def send(self, text):
        self._send_raw(text.replace("\r", "").replace("\n", "") + "\n")

    def interrupt(self):
        self._send_raw("\x03")

    def resize(self, columns, rows):
        try:
            self.channel.resize_pty(width=columns, height=rows)
        except Exception:
            pass

    def exit_code(self):
        return self.channel.recv_exit_status() if self.channel.exit_status_ready() else None

    def close(self):
        self.closed = True
        try:
            self.channel.close()
        except Exception:
            pass


_MENU_ITEMS = {"8": "Заменить зарубежный сервер", "7": "Удалить бота с этого сервера"}


def _menu_item(flow):
    return _MENU_ITEMS.get(flow.menu_choice, "")

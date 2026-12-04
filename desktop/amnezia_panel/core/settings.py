"""Server list and preferences in settings.json; passwords never go here."""
import json
import re
import uuid
from dataclasses import asdict, dataclass, field, fields

from .paths import data_dir, write_atomic

AUTH_PASSWORD = "password"
AUTH_KEY = "key"
_HOST = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[?[0-9A-Fa-f:]+\]?|(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)*"
                   r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)$")
_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


class SettingsError(ValueError):
    pass


@dataclass
class ServerProfile:
    host: str
    port: int = 22
    user: str = "root"
    auth: str = AUTH_PASSWORD
    key_path: str = ""
    name: str = ""
    remember: bool = False
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    @property
    def title(self):
        return self.name or f"{self.user}@{self.host}" + (f":{self.port}" if self.port != 22 else "")

    @property
    def is_root(self):
        return self.user == "root"

    def validate(self):
        """Russian message for the first problem, or None."""
        if not self.host or not _HOST.match(self.host):
            return "Укажи адрес сервера: IP или имя, без пробелов и протокола."
        if not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            return "Порт SSH — число от 1 до 65535."
        if not _USER.match(self.user or ""):
            return "Укажи имя пользователя Linux, например root."
        if self.auth not in (AUTH_PASSWORD, AUTH_KEY):
            return "Выбери способ входа: пароль или ключ."
        if self.auth == AUTH_KEY and not self.key_path:
            return "Выбери файл закрытого ключа."
        if len(self.name) > 60:
            return "Название не длиннее 60 символов."
        return None


@dataclass
class Settings:
    servers: list = field(default_factory=list)
    last_server: str = ""
    download_dir: str = ""

    def find(self, server_id):
        return next((server for server in self.servers if server.id == server_id), None)

    def upsert(self, profile):
        error = profile.validate()
        if error:
            raise SettingsError(error)
        for index, server in enumerate(self.servers):
            if server.id == profile.id:
                self.servers[index] = profile
                return profile
        self.servers.append(profile)
        return profile

    def remove(self, server_id):
        self.servers = [server for server in self.servers if server.id != server_id]
        if self.last_server == server_id:
            self.last_server = ""


_PROFILE_FIELDS = {item.name for item in fields(ServerProfile)}


def _profile(raw):
    values = {key: value for key, value in raw.items() if key in _PROFILE_FIELDS}
    values["port"] = int(values.get("port", 22))
    values["remember"] = bool(values.get("remember", False))
    return ServerProfile(**values)


class SettingsStore:
    def __init__(self, path=None):
        self.path = path or data_dir() / "settings.json"

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as handle:
                raw = json.load(handle)
        except FileNotFoundError:
            return Settings()
        except (OSError, ValueError):
            return Settings()  # A broken file is replaced on the next save.
        servers = []
        for item in raw.get("servers", []):
            try:
                profile = _profile(item)
            except (TypeError, ValueError):
                continue
            if profile.validate() is None:
                servers.append(profile)
        return Settings(servers=servers, last_server=str(raw.get("last_server", "")),
                        download_dir=str(raw.get("download_dir", "")))

    def save(self, settings):
        data = {"servers": [asdict(server) for server in settings.servers],
                "last_server": settings.last_server, "download_dir": settings.download_dir}
        write_atomic(self.path, json.dumps(data, ensure_ascii=False, indent=2))

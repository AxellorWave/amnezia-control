"""The status script's output as structured facts and short Russian descriptions."""
import json
import time
from dataclasses import dataclass, field

from .ansi import strip_ansi
from .commands import VPN_CONTAINERS

ROLES = {"exit": "EXIT", "link_a": "LINK-A", "link_b": "LINK-B"}
LINKS = ("link_a", "link_b")
STALE_REPORT = 120


@dataclass
class ForeignNode:
    name: str
    endpoints: dict
    reported: object = None  # None: not tracked, False: no report yet, True: see report_age
    report_age: float = None
    report_stale: bool = None


@dataclass
class Status:
    installed: str = "no"  # yes | partial | no
    bot_running: bool = False
    facts_available: bool = False  # control_cli status --json answered
    mode: str = ""
    users: int = None
    devices: int = None
    protocols: list = None
    controller_ip: str = None
    foreign: list = field(default_factory=list)
    link_monitor: dict = None
    services: list = field(default_factory=list)  # [(service, state, status)]
    containers: list = field(default_factory=list)  # [(name, status)] VPN containers only
    code: str = ""
    disk: str = ""
    text: str = ""  # plain status from control_cli, also the fallback for old servers
    sections: dict = field(default_factory=dict)


def split_sections(output):
    sections, current = {}, None
    for line in strip_ansi(output).splitlines():
        if line.startswith("@@") and line[2:].isidentifier():
            current = line[2:]
            sections[current] = []
        elif current:
            sections[current].append(line)
    return {name: "\n".join(lines).strip() for name, lines in sections.items()}


def _last_json_object(text):
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    return None


def _monitor(value):
    if not isinstance(value, dict):
        return None
    results = value.get("results") if isinstance(value.get("results"), dict) else {}
    return {"active": value.get("active"), "results": {role: results.get(role) for role in LINKS if role in results},
            "checked_at": value.get("checked_at"), "down": value.get("down") or {},
            "unavailable": bool(value.get("unavailable")), "last_switch": value.get("last_switch")}


def parse(output):
    sections = split_sections(output)
    status = Status(sections=sections)
    status.installed = sections.get("installed", "no").strip() or "no"
    status.bot_running = sections.get("running", "").strip().splitlines()[-1:] == ["true"]
    facts = _last_json_object(sections.get("json", ""))
    if facts is not None and "users" in facts:
        status.facts_available = True
        status.mode = facts.get("mode", "")
        status.users, status.devices = facts.get("users"), facts.get("devices")
        status.protocols = facts.get("protocols")
        status.controller_ip = facts.get("controller_ip")
        for node in facts.get("foreign") or []:
            status.foreign.append(ForeignNode(name=str(node.get("name", "")), endpoints=dict(node.get("endpoints") or {}),
                                              reported=node.get("reported"), report_age=node.get("report_age"),
                                              report_stale=node.get("report_stale")))
        status.link_monitor = _monitor(facts.get("link_monitor"))
    if status.link_monitor is None and sections.get("monitor"):
        try:
            status.link_monitor = _monitor(json.loads(sections["monitor"]))
        except ValueError:
            pass
    if status.facts_available or status.bot_running:
        status.text = sections.get("text", "")
    for line in sections.get("services", "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0]:
            status.services.append(tuple(parts))
    for line in sections.get("containers", "").splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0] in VPN_CONTAINERS:
            status.containers.append(tuple(parts))
    status.code = sections.get("code", "")
    status.disk = sections.get("disk", "")
    return status


def ago(seconds):
    if seconds is None:
        return "—"
    if seconds < 90:
        return f"{int(seconds)} с назад"
    if seconds < 5400:
        return f"{int(seconds // 60)} мин назад"
    return f"{seconds / 3600:.1f} ч назад"


def mode_text(status):
    if status.installed == "partial":
        return "установка не завершена"
    if status.installed != "yes":
        return "бот не установлен"
    if not status.bot_running:
        return "контейнер бота не запущен"
    if not status.facts_available:
        return "нет данных (обнови бота: старая версия)"
    return "ожидание (бот не отвечает в Telegram)" if status.mode == "standby" else "рабочий"


def report_text(node):
    if node.reported is None:
        return "отчёты ещё не ведутся"
    if not node.reported:
        return "агент ещё не присылал отчётов"
    text = ago(node.report_age)
    return text + (" — нет свежих отчётов, проверь связь" if node.report_stale else "")


def monitor_lines(monitor, now=None):
    """[(label, text, ok)] for the link monitor; ok is True/False/None (unknown)."""
    if not monitor:
        return [("Проверка каналов", "нет данных: файл проверки ещё не создан или каналы VLESS не включены", None)]
    now = time.time() if now is None else now
    active = monitor.get("active")
    rows = [("Активный канал", ROLES.get(active, active or "—"), None)]
    for role in LINKS:
        result = monitor["results"].get(role)
        down = bool(monitor.get("down", {}).get(role))
        if result is None:
            text, ok = "нет данных", None
        elif result:
            text, ok = "работает", True
        else:
            text, ok = "не отвечает" + (" (признан недоступным)" if down else ""), False
        rows.append((ROLES[role], text, ok))
    if monitor.get("unavailable"):
        rows.append(("Внимание", "оба канала недоступны: зарубежные адреса заблокированы", False))
    checked = monitor.get("checked_at")
    if isinstance(checked, (int, float)):
        rows.append(("Последняя проверка", ago(max(0, now - checked)), None))
    switched = monitor.get("last_switch")
    if isinstance(switched, (int, float)):
        rows.append(("Последнее переключение", ago(max(0, now - switched)), None))
    return rows

"""Fixed server commands: the same operations as deploy.sh, nothing composed from user text.

Only values from closed lists (service names) or validated server answers
(backup path) are inserted, always shell-quoted. The interactive console is
the single place where the administrator types into a shell program, and it
only answers deploy.sh's own prompts.
"""
import re
import shlex
from dataclasses import dataclass

INSTALL_DIR = "/opt/amnezia-bot"
DEPLOY = f"{INSTALL_DIR}/deploy.sh"
BOT_CONTAINER = "amnezia-bot"
NODE_STATE = "/var/lib/amnezia-control/node"
LINK_MONITOR = f"{NODE_STATE}/link-monitor.json"
DEPLOY_URL = "https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh"
VPN_CONTAINERS = ("amnezia-awg2", "vpnbot-xray", "vpnbot-hysteria", "ac-vless-a", "ac-vless-b")

SERVICES = {
    "bot": "Бот",
    "worker": "Фоновые задачи (worker)",
    "node-controller": "Связь с зарубежным сервером (node-controller)",
}
LOG_LINES = 200
SUDO_PROMPT = "AMNEZIA-PANEL-SUDO:"  # marker the console answers with the sudo password
_ARCHIVE = re.compile(r"^/[A-Za-z0-9._/-]+\.tar\.gz$")

_CONTROL_CLI = f"docker exec {BOT_CONTAINER} python -W ignore -m app.control_cli"

# One round trip for the panel. Sections are separated by markers; every part
# may fail on its own (old server, stopped container) without hiding the rest.
STATUS_SCRIPT = f"""
echo '@@installed'; if [ -f {INSTALL_DIR}/.env ] && [ ! -f {INSTALL_DIR}/data/cascade-bootstrap.json ]; then echo yes; \
elif [ -f {INSTALL_DIR}/data/cascade-bootstrap.json ]; then echo partial; else echo no; fi
echo '@@running'; docker container inspect -f '{{{{.State.Running}}}}' {BOT_CONTAINER} 2>/dev/null || echo false
echo '@@json'; {_CONTROL_CLI} status --json 2>&1
echo '@@text'; {_CONTROL_CLI} status 2>&1
echo '@@monitor'; cat {LINK_MONITOR} 2>/dev/null
echo '@@services'; (cd {INSTALL_DIR} 2>/dev/null && docker compose ps --format '{{{{.Service}}}}\t{{{{.State}}}}\t{{{{.Status}}}}' 2>/dev/null)
echo '@@containers'; docker ps --format '{{{{.Names}}}}\t{{{{.Status}}}}' 2>/dev/null
echo '@@code'; git -C {INSTALL_DIR} log -1 --format='%h %s (%cr)' 2>/dev/null
echo '@@disk'; df -h --output=avail {INSTALL_DIR} 2>/dev/null | tail -1 | tr -d ' '
echo '@@end'
""".strip()


@dataclass(frozen=True)
class Command:
    title: str
    script: str
    root: bool = True  # run as root (through sudo when the login user is not root)


def status():
    return Command("Состояние", STATUS_SCRIPT)


def logs(service):
    if service not in SERVICES:
        raise ValueError("unknown service")
    return Command(f"Журнал: {SERVICES[service]}",
                   f"cd {INSTALL_DIR} && docker compose logs --no-color --tail {LOG_LINES} {shlex.quote(service)}")


def backup(send=False):
    # Same as «Резервная копия» in deploy.sh: the archive path inside the container
    # is /data/...; the host path follows DATA_DIR from .env.
    script = (f"set -e; result=\"$({_CONTROL_CLI} backup{' --send' if send else ''})\"; "
              f"data=\"$(sed -n 's/^DATA_DIR=//p' {INSTALL_DIR}/.env | tail -1 | tr -d '\"')\"; "
              f"echo \"$result\"; echo \"HOST_DATA=${{data:-{INSTALL_DIR}/data}}\"")
    return Command("Резервная копия" + (" с отправкой в Telegram" if send else ""), script)


def parse_backup(output):
    """(container path, host path, sent count or None) from backup() output."""
    import json
    result, host_data = None, None
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                result = json.loads(line)
            except ValueError:
                continue
        elif line.startswith("HOST_DATA="):
            host_data = line.split("=", 1)[1].rstrip("/")
    if not isinstance(result, dict) or not isinstance(result.get("path"), str):
        raise ValueError("no backup path in the server answer")
    path = result["path"]
    if not path.startswith("/data/") or ".." in path.split("/") or not _ARCHIVE.match(path):
        raise ValueError("unexpected backup path")
    host = (host_data or f"{INSTALL_DIR}/data") + path[len("/data"):]
    if ".." in host.split("/") or not _ARCHIVE.match(host):
        raise ValueError("unexpected backup path")
    return path, host, result.get("sent")


def read_file(path):
    """Stream a validated archive (used for non-root logins that cannot read it over SFTP)."""
    if ".." in path.split("/") or not _ARCHIVE.match(path):
        raise ValueError("unexpected path")
    return Command("Скачивание копии", f"cat -- {shlex.quote(path)}")


UPDATE_LOG = "/var/log/amnezia-panel-update.log"


def update():
    # Detached from the SSH session: closing the panel or losing the connection
    # does not interrupt deploy.sh halfway. The log is streamed while it runs.
    return Command("Обновление", (
        f"umask 077; : > {UPDATE_LOG}; "
        f"setsid nohup env NONINTERACTIVE=1 bash {DEPLOY} --update > {UPDATE_LOG} 2>&1 < /dev/null & pid=$!; "
        f"tail -n +1 -f --pid=$pid {UPDATE_LOG}; wait $pid"))


def restart(service=None):
    if service is None:
        return Command("Перезапуск всех служб бота", f"cd {INSTALL_DIR} && docker compose restart")
    if service not in SERVICES:
        raise ValueError("unknown service")
    return Command(f"Перезапуск: {SERVICES[service]}",
                   f"cd {INSTALL_DIR} && docker compose restart {shlex.quote(service)}")


@dataclass(frozen=True)
class Flow:
    """An interactive deploy.sh run in the console. `menu_choice` is typed at the
    first «Выбери пункт» prompt of the main menu; everything else is answered by
    the administrator."""
    key: str
    title: str
    script: str
    description: str
    menu_choice: str = ""


_PLAIN = "export COMPOSE_PROGRESS=plain BUILDKIT_PROGRESS=plain; "

FLOWS = {
    "install": Flow("install", "Установить новый каскад",
                    _PLAIN + f"cd ~ && curl -fsSL {DEPLOY_URL} -o deploy.sh && bash deploy.sh",
                    "Скачивает deploy.sh, как в README, и запускает меню на чистом российском сервере. "
                    "Выбери «Установить новый каскад» и отвечай на вопросы мастера."),
    "menu": Flow("menu", "Меню deploy.sh", _PLAIN + f"bash {DEPLOY}",
                 "Обычное меню скрипта на сервере — для всего, чего нет отдельной кнопкой."),
    "migrate": Flow("migrate", "Перенос на другой сервер", _PLAIN + f"bash {DEPLOY} --migrate",
                    "Запускается на старом сервере: ставит бота на новый, переносит данные, "
                    "переключает DNS. Старый бот работает до ввода ДА."),
    "replace": Flow("replace", "Заменить зарубежный сервер", _PLAIN + f"bash {DEPLOY}",
                    "Пункт 8 меню: готовит новый зарубежный VPS и перепривязывает к нему российский сервер.",
                    menu_choice="8"),
    "remove": Flow("remove", "Удалить бота", _PLAIN + f"bash {DEPLOY}",
                   "Пункт 7 меню: остановить бота или полностью удалить проект. Скрипт спросит, что именно.",
                   menu_choice="7"),
    "executor": Flow("executor", "Обновить исполнитель", _PLAIN + f"bash {DEPLOY} --update-executor",
                     "Обновляет служебный исполнитель на этом сервере и, по выбору, на зарубежном."),
}
MENU_PROMPT = "Выбери пункт"


def as_root(script, is_root, *, prompt=""):
    """Shell line for exec: as is for root, otherwise through sudo.

    The sudo password is never part of the line: `sudo -S` reads it from stdin.
    """
    if is_root:
        return f"bash -c {shlex.quote(script)}"
    return f"sudo -S -p {shlex.quote(prompt)} bash -c {shlex.quote(script)}"


def console_line(flow, is_root):
    """Command for a PTY session. Non-root logins get a marked sudo prompt that
    the console answers itself, so the password is never echoed or logged."""
    if is_root:
        return f"bash -c {shlex.quote(flow.script)}"
    return f"sudo -p {shlex.quote(SUDO_PROMPT)} bash -c {shlex.quote(flow.script)}"

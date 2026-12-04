"""Read-only status and backups for the deploy.sh menu.

Runs inside the bot container (docker exec amnezia-bot python -m app.control_cli ...),
so Telegram uses the same guarded Bot API route as the bot itself.
"""
import argparse
import asyncio
import json
import os
import sqlite3
import sys
import time


def _db():
    conn = sqlite3.connect(os.getenv("DB_PATH", "/data/bot.db"), timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _table(conn, name):
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _ago(seconds):
    if seconds < 90:
        return f"{int(seconds)} с назад"
    if seconds < 5400:
        return f"{int(seconds // 60)} мин назад"
    return f"{seconds / 3600:.1f} ч назад"


LINK_MONITOR_FILE = "/egress/link-monitor.json"  # /var/lib/amnezia-control/node on the host, read-only
FOREIGN_ROLES = {"exit": "EXIT", "link_a": "LINK-A", "link_b": "LINK-B"}
STALE_REPORT = 120


def link_monitor(path=None):
    """Last round of the controller's link checks, or None when absent or unreadable."""
    path = path or os.getenv("LINK_MONITOR_FILE", LINK_MONITOR_FILE)
    try:
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(saved, dict):
        return None
    keys = ("active", "results", "checked_at", "down", "failures", "unavailable", "last_switch")
    return {key: saved.get(key) for key in keys}


UDP_MONITOR_FILE = "/egress/udp-monitor.json"
UDP_MODE_NAMES = {"auto": "авто", "vless": "всегда внутри VLESS", "hysteria2": "всегда Hysteria2"}
UDP_PATH_NAMES = {"hysteria2": "Hysteria2", "vless": "внутри VLESS"}


def udp_monitor(path=None):
    """Mode and current UDP path of each service link, or None before the first check."""
    path = path or os.getenv("UDP_MONITOR_FILE", UDP_MONITOR_FILE)
    try:
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(saved, dict) or not isinstance(saved.get("paths"), dict):
        return None
    return {"mode": saved.get("mode"), "checked_at": saved.get("checked_at"),
            "paths": {role: (entry or {}).get("selected") for role, entry in saved["paths"].items()
                      if role in ("link_a", "link_b")}}


BALANCE_FILE = "/egress/link-balance.json"


def balance_enabled(path=None):
    path = path or os.getenv("LINK_BALANCE_FILE", BALANCE_FILE)
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle).get("enabled") is True
    except (OSError, ValueError, AttributeError):
        return False


def udp_line(state):
    if not state or not state["paths"]:
        return None
    paths = ", ".join(f"{FOREIGN_ROLES[role]} — {UDP_PATH_NAMES.get(selected, 'не выбран')}"
                      for role, selected in sorted(state["paths"].items()))
    return f"  UDP ({UDP_MODE_NAMES.get(state['mode'], 'авто')}): {paths}"


def facts(now=None):
    """Controller state as a dict; no secrets. The text status is rendered from it.

    For each foreign node `reported` is None when reports are not tracked yet,
    False before the first report, True with `report_age` in seconds otherwise.
    """
    now = time.time() if now is None else now
    from .controller_migration import standby
    result = {"mode": "standby" if standby() else "active", "users": 0, "devices": 0,
              "protocols": None, "controller_ip": None, "foreign": []}
    with _db() as conn:
        result["users"] = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] if _table(conn, "users") else 0
        result["devices"] = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] if _table(conn, "devices") else 0
        if _table(conn, "protocols"):
            result["protocols"] = [row[0] for row in conn.execute("SELECT id FROM protocols ORDER BY id")]
        if _table(conn, "ssh_hosts"):
            local = conn.execute("SELECT address FROM ssh_hosts WHERE node_id='local'").fetchone()
            if local:
                result["controller_ip"] = local[0]
        if _table(conn, "node_endpoints"):
            from .inventory import not_retired
            reports = _table(conn, "node_reports")
            for node_id, name in conn.execute("SELECT id,name FROM nodes WHERE kind='foreign' AND "
                                              + not_retired(conn, "id") + " ORDER BY name"):
                from .inventory import address_mode, node_roles
                endpoints = node_roles(conn, node_id)
                node = {"id": node_id, "name": name, "address_mode": address_mode(conn, node_id),
                        "endpoints": {role: endpoints[role] for role in FOREIGN_ROLES if role in endpoints},
                        "reported": None, "report_age": None, "report_stale": None}
                if reports:
                    seen = conn.execute("SELECT seen_at FROM node_reports WHERE node_id=?", (node_id,)).fetchone()
                    node["reported"] = bool(seen)
                    if seen:
                        node["report_age"] = now - seen[0]
                        node["report_stale"] = node["report_age"] >= STALE_REPORT
                result["foreign"].append(node)
    return result


def status(now=None):
    """Lines describing the controller; no secrets."""
    state = facts(now)
    lines = [f"Режим: {'ожидание (бот не отвечает в Telegram)' if state['mode'] == 'standby' else 'рабочий'}",
             f"Пользователи: {state['users']}, устройства: {state['devices']}"]
    if state["protocols"] is not None:
        lines.append("Протоколы: " + (", ".join(state["protocols"]) if state["protocols"] else "не установлены"))
    if state["controller_ip"]:
        lines.append(f"IP этого сервера для управления: {state['controller_ip']}")
    for node in state["foreign"]:
        parts = [f"{FOREIGN_ROLES[role]} {address}" for role, address in node["endpoints"].items()]
        mode = {"two": " (два адреса, без резервного канала)",
                "one": " (один адрес: EXIT и LINK-A совпадают, без резервного канала)"}.get(
            node.get("address_mode"), "") if parts else ""
        lines.append(f"Зарубежный сервер «{node['name']}»: " + (", ".join(parts) + mode if parts else "адреса не назначены"))
        if node["reported"]:
            mark = "  ← нет свежих отчётов, проверь связь" if node["report_stale"] else ""
            lines.append(f"  последний отчёт агента: {_ago(node['report_age'])}{mark}")
        elif node["reported"] is False:
            lines.append("  агент ещё не присылал отчётов")
        line = udp_line(udp_monitor())
        if line:
            lines.append(line)
        if balance_enabled():
            lines.append("  балансировка: соединения распределяются по всем рабочим каналам")
    return lines


async def _send(path, caption):
    from aiogram import Bot
    from aiogram.client.default import DefaultBotProperties
    from .backup import send_archive
    from .bot_transport import create_session
    from .config import ADMIN_IDS, BOT_TOKEN
    bot = Bot(BOT_TOKEN, session=create_session(), default=DefaultBotProperties(parse_mode="HTML"))
    sent = 0
    try:
        for admin_id in sorted(set(ADMIN_IDS)):
            try:
                await send_archive(bot, admin_id, path, caption)
                sent += 1
            except Exception:
                pass
    finally:
        await bot.session.close()
    return sent


def backup(send=False):
    from .backup import create_backup
    from .controller_migration import standby
    path = create_backup("full")
    result = {"path": path}
    if send:
        if standby():
            raise SystemExit("Сервер в режиме ожидания: отправка в Telegram отключена, копия сохранена на диске.")
        result["sent"] = asyncio.run(_send(path, "<b>Полная копия</b> по запросу из меню сервера"))
    return result


def _plain(html):
    import html as entities
    import re
    text = re.sub(r"<br\s*/?>|</p>|</h3>|</li>|</blockquote>", "\n", html)
    text = re.sub(r"<[^>]+>", "", text)
    return "\n".join(line.strip() for line in entities.unescape(text).splitlines() if line.strip())


def restore(path, answer=input):
    """Restore users and protocols from a full backup file; 0 on success.

    Same checks and steps as «Восстановить» in the bot. Used while the bot is
    not running yet, for example on a new server after the old one was lost.
    """
    import shutil
    from . import backup as archive
    from .restore_validation import inspect_restore
    directory = archive.new_restore_dir()
    keep = False
    try:
        copy = os.path.join(directory, "archive.tar.gz")
        shutil.copyfile(path, copy)
        try:
            manifest = archive.safe_extract(copy, os.path.join(directory, "data"))
            data = os.path.join(directory, "data")
            plan = inspect_restore(data)
        except Exception as error:
            reason = str(error) if isinstance(error, archive.BackupError) else "не удалось прочитать или проверить файл"
            print("Копия не подходит: " + reason[:500])
            return 1
        if manifest.get("type") != "full":
            print("Нужна полная копия (full): в ней пользователи и устройства.")
            return 1
        busy = archive.conflicts(manifest)
        if busy:
            print("Уже установлено: " + ", ".join(archive.TITLES[p] for p in busy)
                  + ". Поверх не восстанавливаю; удали протокол в админке и повтори.")
            return 1
        print(_plain(archive.describe(manifest, data)))
        for warning in plan["warnings"]:
            print("! " + warning)
        print("Пользователи, устройства, трафик и списки будут взяты из копии; серверы и служебные ключи "
              "этого бота сохранятся. Протоколы поставятся с ключами из копии, поэтому старые конфиги "
              "и подписки продолжат работать после перевода DNS.")
        if answer("Восстановить? Введи ДА: ").strip() != "ДА":
            print("Отменено, ничего не изменилось.")
            return 1
        keep = True  # From here a restart resumes from this directory.
        done = archive.restore("full", data, lambda step: print("   " + step, flush=True),
                               confirmation=plan["confirmation"])
        print("Восстановлено: " + ", ".join(archive.TITLES.get(p, p) for p in done) if done else "Восстановлены данные.")
        return 0
    finally:
        if not keep:
            shutil.rmtree(directory, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m app.control_cli")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("status")
    show.add_argument("--json", action="store_true", help="print the same facts as one JSON object")
    copy = commands.add_parser("backup")
    copy.add_argument("--send", action="store_true", help="also send the archive to administrators")
    recover = commands.add_parser("restore", help="restore a full backup file interactively")
    recover.add_argument("path")
    args = parser.parse_args(argv)
    if args.command == "restore":
        return restore(args.path)
    if args.command == "status" and args.json:
        state = facts()
        state["link_monitor"] = link_monitor()
        state["udp_monitor"] = udp_monitor()
        state["link_balance"] = balance_enabled()
        print(json.dumps(state, ensure_ascii=False))
    elif args.command == "status":
        print("\n".join(status()))
    else:
        print(json.dumps(backup(send=args.send), ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())

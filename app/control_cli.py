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


def status(now=None):
    """Lines describing the controller; no secrets."""
    now = time.time() if now is None else now
    from .controller_migration import standby
    lines = []
    with _db() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] if _table(conn, "users") else 0
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] if _table(conn, "devices") else 0
        lines.append(f"Режим: {'ожидание (бот не отвечает в Telegram)' if standby() else 'рабочий'}")
        lines.append(f"Пользователи: {users}, устройства: {devices}")
        if _table(conn, "protocols"):
            installed = [row[0] for row in conn.execute("SELECT id FROM protocols ORDER BY id")]
            lines.append("Протоколы: " + (", ".join(installed) if installed else "не установлены"))
        if _table(conn, "ssh_hosts"):
            local = conn.execute("SELECT address FROM ssh_hosts WHERE node_id='local'").fetchone()
            if local:
                lines.append(f"IP этого сервера для управления: {local[0]}")
        if _table(conn, "node_endpoints"):
            roles = {"exit": "EXIT", "link_a": "LINK-A", "link_b": "LINK-B"}
            from .inventory import not_retired
            for node_id, name in conn.execute("SELECT id,name FROM nodes WHERE kind='foreign' AND "
                                              + not_retired(conn, "id") + " ORDER BY name"):
                from .inventory import address_mode, node_roles
                endpoints = node_roles(conn, node_id)
                parts = [f"{roles[r]} {endpoints[r]}" for r in roles if r in endpoints]
                mode = {"two": " (два адреса, без резервного канала)",
                        "one": " (один адрес: EXIT и LINK-A совпадают, без резервного канала)"}.get(
                    address_mode(conn, node_id), "") if parts else ""
                lines.append(f"Зарубежный сервер «{name}»: " + (", ".join(parts) + mode if parts else "адреса не назначены"))
                if _table(conn, "node_reports"):
                    seen = conn.execute("SELECT seen_at FROM node_reports WHERE node_id=?", (node_id,)).fetchone()
                    if seen:
                        age = now - seen[0]
                        mark = "" if age < 120 else "  ← нет свежих отчётов, проверь связь"
                        lines.append(f"  последний отчёт агента: {_ago(age)}{mark}")
                    else:
                        lines.append("  агент ещё не присылал отчётов")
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
    commands.add_parser("status")
    copy = commands.add_parser("backup")
    copy.add_argument("--send", action="store_true", help="also send the archive to administrators")
    recover = commands.add_parser("restore", help="restore a full backup file interactively")
    recover.add_argument("path")
    args = parser.parse_args(argv)
    if args.command == "restore":
        return restore(args.path)
    if args.command == "status":
        print("\n".join(status()))
    else:
        print(json.dumps(backup(send=args.send), ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())

"""Mutual-TLS node listener; no bot token, SSH secret or CA signing key required."""
import os
import sqlite3
import asyncio

from aiohttp import web

from .node_pki import server_context
from .node_reports import create_app


def main():
    path = os.getenv("DB_PATH", "bot.db")
    if not os.path.isfile(path):
        raise SystemExit("initialize the database before starting node reporting")
    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA foreign_keys=ON")
    context = server_context(os.environ["SERVER_TLS_DIR"], os.environ["SERVER_TLS_PASSWORD_FILE"])
    app = create_app(conn)
    current = [context]
    context.set_servername_callback(lambda socket, name, initial: setattr(socket, "context", current[0]))
    async def reload_tls():
        while True:
            await asyncio.sleep(60)
            try:
                current[0] = server_context(os.environ["SERVER_TLS_DIR"], os.environ["SERVER_TLS_PASSWORD_FILE"])
            except Exception:
                pass  # Keep the last valid context if a bundle update is incomplete.
    async def lifecycle(app):
        task = asyncio.create_task(reload_tls())
        yield
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    app.cleanup_ctx.append(lifecycle)
    async def close(app):
        conn.close()
    app.on_cleanup.append(close)
    web.run_app(app, host=os.getenv("NODE_CONTROL_LISTEN", "0.0.0.0"),
                port=int(os.getenv("NODE_CONTROL_PORT", "18443")), ssl_context=context, access_log=None)


if __name__ == "__main__":
    main()

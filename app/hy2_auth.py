"""Hysteria 2 authentication hook, served by the worker.

Hysteria asks http://127.0.0.1:HY2_AUTH_PORT/hy2/auth for every new client
connection. The hook only reads the database, so it runs in the worker and
keeps answering while the Telegram bot is stopped or restarting.
"""
import json
import logging
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger(__name__)
MAX_BODY = 4096


def check(db_path, password):
    """'u<chat_id>' for an approved user's Hysteria password, otherwise None."""
    if not isinstance(password, str) or not password or len(password) > 256:
        return None
    conn = sqlite3.connect(db_path, timeout=2)  # SELECT only
    try:
        row = conn.execute("SELECT chat_id FROM users WHERE hy2_pass=? AND status='approved'", (password,)).fetchone()
    finally:
        conn.close()
    return f"u{row[0]}" if row else None


def handler(db_path):
    class Hook(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/hy2/auth":
                return self._reply(404, {"ok": False, "id": ""})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= MAX_BODY:
                    raise ValueError("size")
                data = json.loads(self.rfile.read(length))
                user = check(db_path, data.get("auth") if isinstance(data, dict) else None)
            except Exception:
                user = None  # Fail closed: no detail leaves the hook.
            self._reply(200, {"ok": bool(user), "id": user or ""})

        def _reply(self, status, body):
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass  # Requests carry passwords; never log them.
    return Hook


def start(db_path, port, stop, *, retry=5.0):
    """Serve the hook in a daemon thread; keep retrying while the port is taken."""
    def run():
        warned = False
        while not stop.is_set():
            try:
                server = ThreadingHTTPServer(("127.0.0.1", port), handler(db_path))
            except OSError:
                if not warned:
                    log.warning("Hysteria2 auth port %s is busy; retrying", port)
                    warned = True
                stop.wait(retry)
                continue
            server.daemon_threads = True
            log.info("Hysteria2 auth hook: http://127.0.0.1:%s/hy2/auth", port)
            watcher = threading.Thread(target=lambda: (stop.wait(), server.shutdown()), daemon=True)
            watcher.start()
            try:
                server.serve_forever(poll_interval=0.5)
            finally:
                server.server_close()
            return
    thread = threading.Thread(target=run, name="hy2-auth", daemon=True)
    thread.start()
    return thread

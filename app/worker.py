"""Separate server-management process. Does not connect to Telegram."""
import argparse
import logging
import os
import signal
import threading

from .jobs import JobStore, run_once
from .server_inventory import cleanup_credentials, configured_vault, inventory_handler
from .vault import SecretUnavailable
from .node_setup import migrate as migrate_setup, setup_handler


def main():
    parser = argparse.ArgumentParser(description="Run structured server operations")
    parser.add_argument("--once", action="store_true", help="process at most one queued operation")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    path = os.getenv("DB_PATH", "bot.db")
    if not os.path.isfile(path):
        parser.error("initialize the bot database before starting the worker")
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    store = JobStore(path)
    migrate_setup(store.conn)
    handlers = {"inventory": inventory_handler(), "bootstrap": setup_handler(), "adopt": setup_handler()}
    try:
        while not stop.is_set():
            processed = run_once(store, handlers)
            try:
                cleanup_credentials(store, configured_vault())
            except SecretUnavailable:
                pass  # No secret exception text is emitted.
            if args.once:
                break
            if not processed:
                stop.wait(1)
    finally:
        store.close()


if __name__ == "__main__":
    main()

"""Separate server-management process. Does not connect to Telegram."""
import argparse
import logging
import os
import signal
import threading

from .jobs import JobStore, run_once
from .server_inventory import cleanup_credentials, configured_vault
from .vault import SecretUnavailable
from .ssh import HostTrust, local_public_ipv4
from .node_setup import migrate as migrate_setup, setup_handler
from .node_agent_setup import migrate as migrate_agent, schedule_rotations
from .node_pki import renew_controller_if_needed
from .link_setup import migrate as migrate_links, links_handler
from .bot_egress import migrate as migrate_egress
from .link_checks import migrate as migrate_checks
from .server_routes import migrate as migrate_routes
from .server_route_jobs import routes_dispatch, inventory_dispatch
from .vless_links import migrate as migrate_vless, links_dispatch
from .node_resources import start_sampler
from .migration_jobs import migrate as migrate_transfer_jobs, dispatch as target_dispatch


def follow_address(conn, detect=local_public_ipv4):
    """Keep the controller's own SSH target on its current public IPv4."""
    try:
        address = detect()
        previous = HostTrust(conn).follow_local_address(address) if address else None
    except Exception:
        logging.getLogger(__name__).warning("Controller address check failed; kept the stored address")
        return
    if previous:
        logging.getLogger(__name__).info("Controller public IPv4 changed: %s -> %s", previous, address)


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
    from .controller_migration import standby, local_setup_allowed
    from .cascade_bootstrap import worker_job_ids
    restricted = standby()
    if restricted:
        logging.info('Controller standby: only local setup tasks are allowed; foreign management and certificate maintenance are disabled')
    store = JobStore(path)
    migrate_setup(store.conn)
    migrate_agent(store.conn)
    migrate_links(store.conn)
    migrate_egress(store.conn)
    migrate_checks(store.conn)
    migrate_routes(store.conn)
    migrate_vless(store.conn)
    migrate_transfer_jobs(store.conn)
    sampler = start_sampler(path, stop) if not args.once and not restricted else None
    if not args.once:
        from .config import HY2_AUTH_PORT
        from .hy2_auth import start as start_hy2_auth
        start_hy2_auth(path, HY2_AUTH_PORT, stop)
    from .udp_mode import inventory_dispatch as udp_dispatch
    handlers = {"inventory": udp_dispatch(inventory_dispatch()), "bootstrap": setup_handler(), "adopt": target_dispatch(setup_handler()),
                "configure_links": target_dispatch(links_dispatch()), "apply_routes": routes_dispatch()}
    try:
        rotation_checked = address_checked = 0
        while not stop.is_set():
            # A source can be frozen while this worker is already running.
            restricted = standby()
            bootstrap_jobs = worker_job_ids(store.conn)
            if restricted and bootstrap_jobs is None and not local_setup_allowed():
                if args.once:
                    break
                stop.wait(1)
                continue
            if bootstrap_jobs is not None:
                processed = run_once(store, handlers, job_ids=bootstrap_jobs)
            else:
                processed = (run_once(store, handlers, node_id='local' if restricted else None)
                             if not restricted or local_setup_allowed() else False)
            try:
                vault = configured_vault()
                cleanup_credentials(store, vault)
                if restricted:
                    if args.once:
                        break
                    if not processed:
                        stop.wait(1)
                    continue
                if store.clock() - address_checked > 60:
                    address_checked = store.clock()
                    follow_address(store.conn)
                if store.clock() - rotation_checked > 3600:
                    rotation_checked = store.clock()
                    try:
                        from .service_groups import schedule_refresh
                        schedule_refresh(store, store.clock())
                    except Exception:
                        logging.getLogger(__name__).warning("Daily service list refresh was not queued")
                    schedule_rotations(store, vault)
                    try:
                        from .link_certs import schedule_link_renewal
                        schedule_link_renewal(store, vault)
                    except Exception:
                        logging.getLogger(__name__).warning("Service link certificate renewal was not queued")
                    if os.getenv("SERVER_TLS_DIR") and os.getenv("SERVER_TLS_PASSWORD_FILE"):
                        renew_controller_if_needed(store.conn, vault, os.environ["SERVER_TLS_DIR"], os.environ["SERVER_TLS_PASSWORD_FILE"])
            except SecretUnavailable:
                pass  # No secret exception text is emitted.
            except Exception:
                logging.getLogger(__name__).warning("Node certificate maintenance failed; retained the previous identity")
            if args.once:
                break
            if not processed:
                stop.wait(1)
    finally:
        stop.set()
        if sampler:
            sampler.join(timeout=3)
        store.close()


if __name__ == "__main__":
    main()

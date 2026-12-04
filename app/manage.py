"""Local server-management CLI; secrets are prompted/read locally, never arguments."""
import argparse
import getpass
import json
import os
import tempfile
import time
import uuid
from pathlib import Path

from .jobs import JobStore
from .server_inventory import (approval_details, approve_inventory, configured_vault,
                                enqueue_inventory)
from .vault import SecretUnavailable, SecretVault, _read_private, create_key
from .node_setup import enqueue_setup, preview_details, approve_setup, SetupError
from .node_pki import initialize_controller
from .vless_links import enqueue_vless
from .node_agent_setup import enqueue_agent, revoke_agent, migrate as migrate_agent
from .ssh import HostTrust, Target
from .link_setup import enqueue_links, approve_links, preview_details as links_preview
from .bot_egress import enqueue_egress, approve_egress, preview_details as egress_preview
from .server_purge import PurgeError


def main():
    parser = argparse.ArgumentParser(description="Local server-management operations")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-vault", help="initialize the externally configured vault once")
    inventory = commands.add_parser("inventory", help="queue inventory for a node configured in the bot")
    inventory.add_argument("node_id")
    method = inventory.add_mutually_exclusive_group(required=True)
    method.add_argument("--password", action="store_true", help="prompt locally without echo")
    method.add_argument("--key-file", help="read a private local file with restricted permissions")
    inventory.add_argument("--ask-passphrase", action="store_true")
    inventory.add_argument("--ask-sudo-password", action="store_true")
    operation = inventory.add_mutually_exclusive_group()
    operation.add_argument("--setup", action="store_true", help="prepare a new managed executor, after preview")
    operation.add_argument("--adopt", action="store_true", help="adopt a compatible managed executor, after preview")
    ingress = commands.add_parser("init-ingress", help="prepare the controller host executor without Telegram access")
    ingress.add_argument("--address", required=True)
    ingress.add_argument("--username", required=True)
    ingress.add_argument("--port", type=int, default=22)
    ingress_method = ingress.add_mutually_exclusive_group(required=True)
    ingress_method.add_argument("--password", action="store_true")
    ingress_method.add_argument("--key-file")
    ingress.add_argument("--ask-passphrase", action="store_true")
    ingress.add_argument("--ask-sudo-password", action="store_true")
    ingress.set_defaults(setup=True, adopt=False)
    status = commands.add_parser("status")
    status.add_argument("job_id")
    approve = commands.add_parser("approve")
    approve.add_argument("job_id")
    approve.add_argument("--fingerprint", required=True, help="independently verified SHA256 fingerprint")
    apply_plan = commands.add_parser("approve-setup")
    apply_plan.add_argument("job_id")
    apply_plan.add_argument("--plan-hash", required=True)
    controller = commands.add_parser("init-controller", help="initialize the private node CA and encrypted server TLS bundle")
    controller.add_argument("--hostname", required=True)
    transport = commands.add_parser("service-links", help="prepare, activate or roll back encrypted service links")
    transport.add_argument("node_id")
    transport.add_argument("action", choices=("prepare", "activate", "rollback"))
    transport.add_argument("--active", choices=("link_a", "link_b"), default="link_a")
    transport.add_argument("--port", type=int, default=443)
    refresh = commands.add_parser("service-links-refresh",
                                  help="rewrite both ends of the service links with the current code (adds Hysteria2 UDP); waits for the job")
    refresh.add_argument("node_id", nargs="?", default=None)
    commands.add_parser('migration-network', help='prepare only this standby host and guarded VLESS routes')
    commands.add_parser('migration-protocols', help='restore standby protocols after guarded network preparation')
    wizard = commands.add_parser('migration-wizard', help='guide local standby setup and report durable progress')
    wizard.add_argument('--address', required=True)
    wizard.add_argument('--port', type=int, default=22)
    wizard.add_argument('--username', default='root')
    wizard_auth = wizard.add_mutually_exclusive_group(required=True)
    wizard_auth.add_argument('--password', action='store_true')
    wizard_auth.add_argument('--key-file')
    wizard.add_argument('--ask-passphrase', action='store_true')
    wizard.add_argument('--ask-sudo-password', action='store_true')
    wizard.add_argument('--trusted-fingerprint', action='append',
                        help='SHA256 host-key fingerprint already verified by the operator; repeatable')
    wizard.add_argument('--approve-plan', action='store_true', help='accept the setup plan without a prompt')
    agent = commands.add_parser("agent", help="enroll or rotate a node reporting identity")
    agent.add_argument("node_id")
    agent.add_argument("--controller-url", required=True)
    revoke = commands.add_parser("revoke-agent")
    revoke.add_argument("node_id")
    inspect_backup = commands.add_parser("inspect-backup", help="validate a legacy archive without applying it or printing secrets")
    inspect_backup.add_argument("archive")
    links = commands.add_parser("links", help="queue two independent AWG links after a network preview")
    links.add_argument("node_id")
    links.add_argument("--subnet-a", default="10.252.0.0/30")
    links.add_argument("--subnet-b", default="10.252.0.4/30")
    links.add_argument("--port-a", type=int, default=51821)
    links.add_argument("--port-b", type=int, default=51822)
    confirm_links = commands.add_parser("approve-links")
    confirm_links.add_argument("job_id")
    confirm_links.add_argument("--plan-hash", required=True)
    egress = commands.add_parser("bot-egress", help="prepare a marked, guarded Bot API route through the foreign EXIT")
    egress.add_argument("node_id")
    egress.add_argument("--active", choices=("link_a", "link_b"), default="link_a")
    confirm_egress = commands.add_parser("approve-bot-egress")
    confirm_egress.add_argument("job_id")
    confirm_egress.add_argument("--plan-hash", required=True)
    update = commands.add_parser('node-update', help='reinstall the current executor on a managed node, following progress')
    update.add_argument('node', nargs='?', default=None, help="'local' or a foreign node id; defaults to the only foreign node")
    update_auth = update.add_mutually_exclusive_group(required=True)
    update_auth.add_argument('--password', action='store_true')
    update_auth.add_argument('--key-file')
    update.add_argument('--trusted-fingerprint', action='append')
    update.add_argument('--approve-plan', action='store_true')
    alerts = commands.add_parser('foreign-alerts', help='let the foreign node message administrators when both links are down')
    alerts.add_argument('node_id', nargs='?', default=None)
    commands.add_parser('host-tuning', help='turn on BBR and larger socket buffers on this host and the foreign node')
    for name, text in (("purge-foreign", "remove everything installed on the foreign node, after a preview"),
                       ("purge-local", "remove the host-level parts installed on this controller host, after a preview")):
        purge = commands.add_parser(name, help=text)
        if name == "purge-foreign":
            purge.add_argument("node_id", nargs="?", help="defaults to the only managed foreign node")
        purge_mode = purge.add_mutually_exclusive_group(required=True)
        purge_mode.add_argument("--preview", action="store_true", help="list what would be removed; changes nothing")
        purge_mode.add_argument("--confirm", metavar="TOKEN", help="token printed by --preview for the same list")
    args = parser.parse_args()
    try:
        if args.command == "init-vault":
            directory = Path(os.environ["SERVER_VAULT_DIR"]).absolute()
            key_file = Path(os.environ["SERVER_VAULT_KEY_FILE"]).absolute()
            roots = (Path(__file__).resolve().parent.parent,
                     Path(os.getenv("DB_PATH", "bot.db")).resolve().parent)
            if (any(directory.resolve().is_relative_to(root) or key_file.resolve().is_relative_to(root)
                    for root in roots) or key_file.resolve().is_relative_to(directory.resolve())):
                raise ValueError("unsafe secret location")
            create_key(key_file)
            SecretVault(directory, key_file, forbidden_roots=roots)
            print("Vault initialized. Preserve its encryption key separately.")
            return
        path = os.getenv("DB_PATH", "bot.db")
        if not os.path.isfile(path):
            parser.error("initialize the bot database first")
        store = JobStore(path)
        try:
            if args.command == "inspect-backup":
                from .backup import safe_extract
                from .restore_validation import inspect_restore
                with tempfile.TemporaryDirectory(prefix="amnezia-restore-check-") as temporary:
                    safe_extract(args.archive, temporary)
                    print(json.dumps(inspect_restore(temporary), ensure_ascii=False))
            elif args.command == "init-controller":
                initialize_controller(store.conn, configured_vault(), args.hostname,
                                      os.environ["SERVER_TLS_DIR"], os.environ["SERVER_TLS_PASSWORD_FILE"])
                print("Controller TLS initialized. Preserve the external vault, master key, TLS bundle and separate TLS password.")
            elif args.command == "agent":
                print(enqueue_agent(store, configured_vault(), str(uuid.UUID(args.node_id)), args.controller_url,
                                    request_id=str(uuid.uuid4())))
            elif args.command == "revoke-agent":
                migrate_agent(store.conn)
                revoke_agent(store.conn, str(uuid.UUID(args.node_id)))
                print("Node reporting credentials revoked.")
            elif args.command == "links":
                print(enqueue_links(store, configured_vault(), args.node_id, request_id=str(uuid.uuid4()),
                                    subnet_a=args.subnet_a, subnet_b=args.subnet_b, port_a=args.port_a, port_b=args.port_b))
            elif args.command == "service-links":
                print(enqueue_vless(store, configured_vault(), args.node_id, action=args.action,
                                    active=args.active, port=args.port, request_id=str(uuid.uuid4())))
            elif args.command == "service-links-refresh":
                from .server_purge import foreign_node
                from .vless_links import enqueue_vless
                node_id = foreign_node(store.conn, args.node_id)
                gateway = store.conn.execute("SELECT desired FROM vless_gateways WHERE node_id=?", (node_id,)).fetchone()
                if not gateway:
                    raise ValueError("service links are not configured")
                desired = json.loads(gateway[0])
                port = desired["parameters"]["link_a"]["port"]  # keep the port the links already use
                job_id = enqueue_vless(store, configured_vault(), node_id, action="prepare", port=port,
                                       request_id=str(uuid.uuid4()))
                deadline = time.monotonic() + 600
                while True:
                    job = store.get(job_id)
                    if job["state"] in ("succeeded", "failed", "cancelled") or time.monotonic() > deadline:
                        break
                    time.sleep(2)
                print(json.dumps({"job_id": job_id, "state": job["state"], "error_code": job["error_code"]}))
                if job["state"] != "succeeded":
                    parser.exit(2, "Service links were not refreshed.\n")
            elif args.command in ('migration-network', 'migration-protocols'):
                from .migration_jobs import enqueue_target
                print(enqueue_target(store, args.command.removeprefix('migration-'), request_id=str(uuid.uuid4())))
            elif args.command == 'node-update':
                from .target_wizard import update_node
                update_node(store, args)
            elif args.command == 'migration-wizard':
                from .target_wizard import run
                run(store, args)
            elif args.command == "bot-egress":
                print(enqueue_egress(store, args.node_id, request_id=str(uuid.uuid4()), active=args.active))
            elif args.command == "approve-bot-egress":
                approve_egress(store, str(uuid.UUID(args.job_id)), args.plan_hash)
                print("Bot API egress approved; external EXIT verification will run before success.")
            elif args.command == "approve-links":
                approve_links(store, str(uuid.UUID(args.job_id)), args.plan_hash)
                print("Link plan approved; transport verification will run independently of Telegram.")
            elif args.command in ("inventory", "init-ingress"):
                node_id = "local" if args.command == "init-ingress" else str(uuid.UUID(args.node_id))
                if args.command == "init-ingress":
                    HostTrust(store.conn).configure(node_id, Target(args.address, args.port, args.username))
                if args.password:
                    if args.ask_passphrase:
                        raise ValueError("passphrase is for private keys only")
                    credentials = {"password": getpass.getpass("SSH password: ")}
                else:
                    credentials = {"private_key": _read_private(Path(args.key_file), 65536).decode()}
                    if args.ask_passphrase:
                        credentials["passphrase"] = getpass.getpass("SSH key passphrase: ")
                if args.ask_sudo_password:
                    credentials["sudo_password"] = getpass.getpass("Sudo password: ")
                vault = configured_vault()
                reference = vault.put(node_id, "ssh_bootstrap", credentials)
                try:
                    if args.setup or args.adopt:
                        job_id = enqueue_setup(store, node_id, reference, request_id=str(uuid.uuid4()), adopt=args.adopt)
                    else:
                        job_id = enqueue_inventory(store, node_id, reference, request_id=str(uuid.uuid4()))
                except Exception:
                    vault.delete(reference)
                    raise
                print(job_id)
            elif args.command == "status":
                job = store.get(str(uuid.UUID(args.job_id)))
                if not job:
                    raise ValueError("unknown job")
                print(json.dumps({key: job[key] for key in ("id", "node_id", "state", "step", "progress", "error_code")}))
                if job["state"] == "waiting":
                    details = (egress_preview(store, job["id"]) if job["step"] == "approve_bot_egress" else
                               links_preview(store, job["id"]) if job["step"] == "approve_links" else
                               preview_details(store, job["id"]) if job["step"] == "approve_setup" else approval_details(store, job["id"]))
                    print(json.dumps(details))
            elif args.command == 'foreign-alerts':
                from .config import ADMIN_IDS, BOT_TOKEN
                from .server_purge import configure_alerts, foreign_node
                result = configure_alerts(store, configured_vault(), foreign_node(store.conn, args.node_id), BOT_TOKEN, ADMIN_IDS)
                print(json.dumps(result, ensure_ascii=False))
            elif args.command == 'host-tuning':
                from .server_purge import PurgeError, foreign_node, tune_host
                vault, results = configured_vault(), {}
                for side in ("local", "foreign"):
                    try:
                        logical = "local" if side == "local" else foreign_node(store.conn)
                        results[side] = tune_host(store, vault, logical)
                    except Exception as error:  # One side failing must not hide the other.
                        results[side] = {"error": str(error) if isinstance(error, PurgeError) else type(error).__name__}
                print(json.dumps(results, ensure_ascii=False))
            elif args.command in ("purge-foreign", "purge-local"):
                from .server_purge import foreign_node, preview, purge
                logical = "local" if args.command == "purge-local" else foreign_node(store.conn, args.node_id)
                vault = configured_vault()
                if args.preview:
                    print(json.dumps(preview(store, vault, logical), ensure_ascii=False))
                else:
                    result = purge(store, vault, logical, args.confirm)
                    print(json.dumps(result, ensure_ascii=False))
                    if not result.get("complete"):
                        parser.exit(2, "Purge incomplete; service access kept for a retry. See failed items.\n")
            elif args.command == "approve-setup":
                approve_setup(store, str(uuid.UUID(args.job_id)), args.plan_hash)
                print("Setup plan approved; operation queued.")
            elif args.command == "approve":
                job_id = str(uuid.UUID(args.job_id))
                details = approval_details(store, job_id)
                if args.fingerprint != details["fingerprint"]:
                    raise ValueError("fingerprint mismatch")
                approve_inventory(store, job_id, details["confirmation"])
                print("Host key approved; inventory queued.")
        finally:
            store.close()
    except PurgeError as error:
        parser.exit(1, "Purge refused: " + str(error) + "\n")
    except SetupError:
        parser.exit(1, "Update the node executor through an approved SSH setup plan before agent enrollment.\n")
    except Exception:
        # Never pass key parsing errors or secret input into argparse/log output.
        parser.exit(1, "Operation failed. Check configuration, permissions and identifiers. No secrets are printed.\n")


if __name__ == "__main__":
    main()

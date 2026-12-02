"""Local server-management CLI; secrets are prompted/read locally, never arguments."""
import argparse
import getpass
import json
import os
import uuid
from pathlib import Path

from .jobs import JobStore
from .server_inventory import (approval_details, approve_inventory, configured_vault,
                                enqueue_inventory)
from .vault import SecretUnavailable, SecretVault, _read_private, create_key
from .node_setup import enqueue_setup, preview_details, approve_setup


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
    status = commands.add_parser("status")
    status.add_argument("job_id")
    approve = commands.add_parser("approve")
    approve.add_argument("job_id")
    approve.add_argument("--fingerprint", required=True, help="independently verified SHA256 fingerprint")
    apply_plan = commands.add_parser("approve-setup")
    apply_plan.add_argument("job_id")
    apply_plan.add_argument("--plan-hash", required=True)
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
            if args.command == "inventory":
                node_id = str(uuid.UUID(args.node_id))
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
                    print(json.dumps(preview_details(store, job["id"]) if job["step"] == "approve_setup"
                                     else approval_details(store, job["id"])))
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
    except Exception:
        # Never pass key parsing errors or secret input into argparse/log output.
        parser.exit(1, "Operation failed. Check configuration, permissions and identifiers. No secrets are printed.\n")


if __name__ == "__main__":
    main()

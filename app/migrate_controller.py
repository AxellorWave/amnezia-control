"""Local transfer CLI; usable before configuring the target bot environment."""
import argparse
import getpass
import json
import os

from dotenv import load_dotenv


def main():
    parser = argparse.ArgumentParser(description='Encrypted controller transfer preparation')
    commands = parser.add_subparsers(dest='operation', required=True)
    export = commands.add_parser('export', help='create an encrypted draft from the running controller')
    export.add_argument('package')
    export.add_argument('--include-bot-token', action='store_true')
    inspect = commands.add_parser('inspect', help='validate the package without changing any installation')
    inspect.add_argument('package')
    stage = commands.add_parser('stage', help='prepare a new offline standby directory')
    stage.add_argument('package')
    stage.add_argument('--destination', required=True)
    stage.add_argument('--confirmation', required=True)
    prepare = commands.add_parser('prepare', help='inspect and prepare a new standby in one operation')
    prepare.add_argument('package')
    prepare.add_argument('--destination', required=True)
    for command in (export, inspect, stage, prepare):
        command.add_argument('--password-file', help='optional private 0600 password file; otherwise a hidden prompt')
    args = parser.parse_args()
    load_dotenv()
    # Inspection/staging never instantiate a Telegram client. These placeholders
    # only satisfy legacy configuration imports on a not-yet-configured target.
    if args.operation != 'export':
        os.environ.setdefault('BOT_TOKEN', '1:standby')
        os.environ.setdefault('ADMIN_IDS', '1')
        os.environ.setdefault('VPN_HOST', 'standby.invalid')
    try:
        from .controller_migration import export_package, inspect_package, stage_package
        from .vault import _read_private
        if args.password_file:
            password = _read_private(args.password_file, 4096).decode().rstrip('\n')
        else:
            password = getpass.getpass('Пароль зашифрованного пакета (от 16 символов): ')
            if args.operation == 'export' and getpass.getpass('Повтори пароль: ') != password:
                parser.exit(1, 'Пароли не совпадают.\n')
        if args.operation == 'export':
            from .server_inventory import configured_vault
            result = export_package(args.package, password, configured_vault(), include_token=args.include_bot_token)
        elif args.operation == 'inspect':
            result = inspect_package(args.package, password)
        elif args.operation == 'stage':
            result = stage_package(args.package, password, args.destination, args.confirmation)
        else:
            plan = inspect_package(args.package, password)
            result = stage_package(args.package, password, args.destination, plan['confirmation'])
        print(json.dumps(result, ensure_ascii=False))
    except Exception:
        parser.exit(1, 'Операция не выполнена: проверь версию, состав пакета, пароль и права. Рабочая установка не изменена; секреты не выводятся.\n')


if __name__ == '__main__':
    main()

"""Local transfer CLI; usable before configuring the target bot environment."""
import argparse
import asyncio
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
    export.add_argument('--final', action='store_true', help='require a frozen source with all control services stopped')
    inspect = commands.add_parser('inspect', help='validate the package without changing any installation')
    inspect.add_argument('package')
    stage = commands.add_parser('stage', help='prepare a new offline standby directory')
    stage.add_argument('package')
    stage.add_argument('--destination', required=True)
    stage.add_argument('--confirmation', required=True)
    prepare = commands.add_parser('prepare', help='inspect and prepare a new standby in one operation')
    prepare.add_argument('package')
    prepare.add_argument('--destination', required=True)
    freeze = commands.add_parser('freeze', help='persistently block the source before stopping its control services')
    freeze.add_argument('--target-receipt', required=True)
    ready = commands.add_parser('prepare-handoff', help='bind a final transfer to this prepared installation')
    ready.add_argument('--output', required=True)
    frozen = commands.add_parser('freeze-proof', help='save a signed stop receipt even if final export fails')
    frozen.add_argument('--output', required=True)
    commands.add_parser('status', help='show the current handoff phase without secrets')
    final = commands.add_parser('apply-final', help='synchronize final data into a prepared, stopped controller')
    final.add_argument('package')
    final.add_argument('--confirmation', required=True)
    final.add_argument('--rollback', action='store_true')
    activate = commands.add_parser('activate', help='verify DNS, agent and paths, then enable the prepared controller')
    activate.add_argument('--environment', required=True)
    activate.add_argument('--clients-tested', action='store_true')
    abort = commands.add_parser('abort-target', help='disarm an unused target and write a source-resume receipt')
    abort.add_argument('package')
    abort.add_argument('--output', required=True)
    abort.add_argument('--source-receipt', action='store_true')
    resume = commands.add_parser('resume-source', help='resume only after proof that the unused target was disarmed')
    resume.add_argument('receipt')
    resume.add_argument('--environment', required=True)
    for command in (export, inspect, stage, prepare, final, abort):
        command.add_argument('--password-file', help='optional private 0600 password file; otherwise a hidden prompt')
    args = parser.parse_args()
    load_dotenv()
    # Inspection/staging never instantiate a Telegram client. These placeholders
    # only satisfy legacy configuration imports on a not-yet-configured target.
    if args.operation in ('inspect', 'stage', 'prepare'):
        os.environ.setdefault('BOT_TOKEN', '1:standby')
        os.environ.setdefault('ADMIN_IDS', '1')
        os.environ.setdefault('VPN_HOST', 'standby.invalid')
    try:
        from .controller_migration import MigrationError, export_package, inspect_package, stage_package
        from . import controller_handoff as handoff
        from .vault import _read_private
        if args.operation == 'freeze':
            result = handoff.freeze_source(args.target_receipt)
        elif args.operation == 'prepare-handoff':
            result = handoff.prepare_handoff(args.output)
        elif args.operation == 'freeze-proof':
            result = handoff.freeze_proof(args.output)
        elif args.operation == 'status':
            value = handoff.marker()
            result = {'phase': value['phase'], 'final_data': bool(value.get('final_data')),
                      'finalizing': bool(value.get('finalizing')), 'polling_blocked': value['phase'] != 'active'}
        elif args.operation == 'activate':
            result = asyncio.run(handoff.activate(args.environment, clients_tested=args.clients_tested))
        elif args.operation == 'resume-source':
            result = asyncio.run(handoff.resume_source(args.receipt, args.environment))
        else:
            result = password_operation(args, parser, export_package, inspect_package, stage_package, handoff, _read_private)
        print(json.dumps(result, ensure_ascii=False))
    except MigrationError as error:
        parser.exit(1, str(error) + '\nПеренос не завершён; автоматического включения второго бота нет.\n')
    except Exception:
        parser.exit(1, 'Операция не завершена. Проверь состояние переноса и повтори тот же этап; '
                    'автоматического включения старого или нового бота нет. Секреты не выводятся.\n')


def password_operation(args, parser, export_package, inspect_package, stage_package, handoff, read_private):
    if args.operation == 'abort-target' and args.source_receipt:
        return handoff.abort_target(args.package, None, args.output, source_receipt=True)
    if args.password_file:
        password = read_private(args.password_file, 4096).decode().rstrip('\n')
    else:
        password = getpass.getpass('Пароль зашифрованного пакета (от 16 символов): ')
        if args.operation == 'export' and getpass.getpass('Повтори пароль: ') != password:
            parser.exit(1, 'Пароли не совпадают.\n')
    if args.operation == 'export':
        from .server_inventory import configured_vault
        return export_package(args.package, password, configured_vault(),
                              include_token=args.include_bot_token, final=args.final)
    if args.operation == 'inspect':
        return inspect_package(args.package, password)
    if args.operation == 'stage':
        return stage_package(args.package, password, args.destination, args.confirmation)
    if args.operation == 'apply-final':
        return handoff.apply_final(args.package, password, args.confirmation, rollback=args.rollback)
    if args.operation == 'abort-target':
        return handoff.abort_target(args.package, password, args.output)
    plan = inspect_package(args.package, password)
    return stage_package(args.package, password, args.destination, plan['confirmation'])


if __name__ == '__main__':
    main()

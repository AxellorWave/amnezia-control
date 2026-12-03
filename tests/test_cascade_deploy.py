"""Fresh-cascade preflight must run before host changes or Telegram polling."""
import json
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import uuid

import pytest


ROOT = Path(__file__).resolve().parents[1]


def shell(code, installation, **variables):
    environment = dict(os.environ, DEPLOY_LIB_ONLY='1', CASCADE_LIB_ONLY='1',
                       NONINTERACTIVE='1', INSTALL_DIR=str(installation),
                       CASCADE_PRIVATE_ROOT=str(installation.parent / 'private'))
    environment.update(variables)
    prefix = 'source ' + shlex.quote(str(ROOT / 'cascade-setup.sh')) + '\n'
    return subprocess.run(['bash', '-c', prefix + code], env=environment,
                          capture_output=True, text=True, timeout=30)


def state(installation, *, phase='configuring', database=True):
    data = installation / 'data'
    data.mkdir(parents=True)
    value = {'purpose': 'cascade-bootstrap', 'version': 1, 'id': str(uuid.uuid4()),
             'phase': phase, 'config_digest': 'a' * 64, 'controller_hostname': 'vpn.example.com'}
    (data / 'cascade-bootstrap.json').write_text(json.dumps(value))
    if database:
        with sqlite3.connect(data / 'bot.db') as conn:
            conn.execute('CREATE TABLE cascade_run(singleton INTEGER,id TEXT,config_digest TEXT)')
            conn.execute('INSERT INTO cascade_run VALUES (1,?,?)', (value['id'], value['config_digest']))
    return value


@pytest.mark.parametrize('existing', ['env', 'database', 'unknown-data', 'private'])
def test_unknown_installation_refused_before_os_changes(tmp_path, existing):
    installation = tmp_path / 'install'
    installation.mkdir()
    if existing == 'env':
        (installation / '.env').write_text('BOT_TOKEN=old-secret\n')
    elif existing == 'database':
        (installation / 'data').mkdir()
        (installation / 'data/bot.db').write_bytes(b'old database')
    elif existing == 'unknown-data':
        (installation / 'data').mkdir()
        (installation / 'data/backup.bin').write_bytes(b'old backup')
    else:
        (tmp_path / 'private').mkdir()
    trace = tmp_path / 'host-changes'
    result = shell('''
need_root() { :; }
detect_os() { echo os >> "$TRACE"; }
install_packages() { echo packages >> "$TRACE"; }
install_docker() { echo docker >> "$TRACE"; }
fetch_repo() { echo fetch >> "$TRACE"; }
main --cascade
''', installation, TRACE=str(trace))
    assert result.returncode != 0
    assert not trace.exists()
    if existing == 'env':
        assert (installation / '.env').read_text() == 'BOT_TOKEN=old-secret\n'


def test_unknown_container_or_failed_docker_inventory_stops_preflight(tmp_path):
    installation = tmp_path / 'install'
    result = shell('''
docker() {
  case "$1" in info) return 0 ;; ps) echo vpnbot-xray ;; esac
}
cascade_preflight
''', installation)
    assert result.returncode != 0 and 'VPN-контейнер' in result.stderr
    result = shell('docker() { return 1; }; cascade_preflight', installation)
    assert result.returncode != 0 and 'Docker' in result.stderr


def test_only_valid_owned_unfinished_marker_can_resume(tmp_path):
    installation = tmp_path / 'install'
    value = state(installation)
    result = shell('docker() { return 0; }; cascade_preflight', installation)
    assert result.returncode == 0, result.stderr
    with sqlite3.connect(installation / 'data/bot.db') as conn:
        conn.execute("UPDATE cascade_run SET id='another-controller'")
    assert shell('docker() { return 0; }; cascade_preflight', installation).returncode != 0
    value['phase'] = 'active'
    (installation / 'data/cascade-bootstrap.json').write_text(json.dumps(value))
    assert shell('docker() { return 0; }; cascade_preflight', installation).returncode != 0


def test_owned_active_marker_allows_finishing_an_interrupted_start(tmp_path):
    installation = tmp_path / 'install'
    state(installation, phase='active')
    (installation / '.env').write_text('CONTROLLER_STANDBY=0\nCASCADE_PRIVATE_ROOT=' + str(tmp_path / 'private') + '\n')
    result = shell('docker() { return 0; }; cascade_preflight', installation)
    assert result.returncode == 0, result.stderr


def test_active_retry_does_not_initialize_keys_or_database_again(tmp_path):
    installation = tmp_path / 'install'
    state(installation, phase='active')
    (installation / '.env').write_text('CASCADE_PRIVATE_ROOT=' + str(tmp_path / 'private') + '\n'
                                     'NODE_CONTROL_URL=https://vpn.example.com:18443\n'
                                     'CONTROLLER_STANDBY=0\n')
    trace = tmp_path / 'commands'
    result = shell('''
need_root() { :; }
docker() { echo "$*" >> "$TRACE"; return 0; }
cascade_bootstrap_main
''', installation, TRACE=str(trace))
    assert result.returncode != 0  # The test has no actual egress readiness.
    commands = trace.read_text()
    assert 'app.cascade_wizard init ' not in commands
    assert 'app.cascade_wizard configure' in commands
    assert 'Повторно ключи и базу не инициализирую' in result.stdout


def test_resume_refuses_container_owned_by_another_checkout(tmp_path):
    installation = tmp_path / 'install'
    state(installation)
    result = shell('''
docker() { case "$1" in info) return 0 ;; ps) echo amnezia-bot ;; inspect) echo '/another/project|';; esac; }
cascade_preflight
''', installation)
    assert result.returncode != 0 and 'не принадлежит' in result.stderr


def test_private_keys_cannot_be_placed_inside_checkout_or_data(tmp_path):
    installation = tmp_path / 'install'
    for path in (installation / 'private', installation / 'data/private', installation.parent):
        result = shell('cascade_private_path "$PRIVATE_CANDIDATE"', installation, PRIVATE_CANDIDATE=str(path))
        assert result.returncode != 0 and 'вне репозитория' in result.stderr


def test_cascade_collects_secret_without_bot_api_or_printing_it(tmp_path):
    installation = tmp_path / 'install'
    installation.mkdir()
    output = tmp_path / 'configuration'
    token = '123456:' + 'secret' * 6
    result = shell('''
bootstrap_env="$OUTPUT"
check_token() { echo 'unexpected Bot API call'; return 99; }
cascade_configuration
''', installation, OUTPUT=str(output), BOT_TOKEN=token, ADMIN_IDS='123',
                   VPN_HOST='vpn.example.com', SUB_HOST='sub.example.com')
    assert result.returncode == 0, result.stderr
    assert token not in result.stdout + result.stderr and 'unexpected Bot API' not in result.stdout
    content = output.read_text()
    assert 'BOT_TOKEN=' + token in content
    assert 'CONTROLLER_STANDBY=1' in content and 'SUB_LISTEN=127.0.0.1' in content
    assert 'NODE_CONTROL_URL=https://vpn.example.com:18443' in content
    assert 'HOST_DATA_DIR=' + str(installation / 'data') in content
    assert output.stat().st_mode & 0o777 == 0o600
    assert not (installation / '.env').exists()


def test_invalid_secret_is_never_echoed(tmp_path):
    token = 'invalid-but-still-private'
    result = shell('bootstrap_env="$OUTPUT"; cascade_configuration', tmp_path / 'install',
                   OUTPUT=str(tmp_path / 'configuration'), BOT_TOKEN=token)
    assert result.returncode != 0
    assert token not in result.stdout + result.stderr


def test_fetch_failure_never_continues_using_old_checkout(tmp_path):
    installation = tmp_path / 'install'
    (installation / '.git').mkdir(parents=True)
    result = shell('''
git() { [[ "$*" != *' pull '* ]]; }
mode=cascade
fetch_repo
echo 'must not continue'
''', installation)
    assert result.returncode != 0
    assert 'must not continue' not in result.stdout


def test_ordinary_update_still_continues_after_pull_failure(tmp_path):
    installation = tmp_path / 'install'
    (installation / '.git').mkdir(parents=True)
    result = shell('''
git() { [[ "$*" != *' pull '* ]]; }
mode=update
fetch_repo
echo 'continued'
''', installation)
    assert result.returncode == 0 and 'continued' in result.stdout


def test_failed_build_precedes_settings_and_no_initialization(tmp_path):
    installation = tmp_path / 'install'
    installation.mkdir()
    trace = tmp_path / 'commands'
    result = shell('''
need_root() { :; }
docker() {
  echo "$*" >> "$TRACE"
  case "$1" in info|ps) return 0 ;; build) return 1 ;; *) return 99 ;; esac
}
cascade_bootstrap_main
''', installation, TRACE=str(trace))
    assert result.returncode != 0
    assert 'build -t amnezia-cascade-bootstrap:local' in trace.read_text()
    assert not (installation / '.env').exists()
    assert not (installation / 'data/bot.db').exists()


def test_script_syntax_and_cascade_help():
    for name in ('deploy.sh', 'cascade-setup.sh'):
        subprocess.run(['bash', '-n', str(ROOT / name)], check=True)
    result = subprocess.run(['bash', str(ROOT / 'cascade-setup.sh'), '--help'], capture_output=True, text=True)
    assert result.returncode == 0 and '--cascade' in result.stdout


@pytest.mark.parametrize('initialize_marker', [False, True])
def test_failed_initialization_keeps_settings_only_after_ownership_marker(tmp_path, initialize_marker):
    installation = tmp_path / 'install'
    installation.mkdir()
    payload = tmp_path / 'marker.json'
    payload.write_text(json.dumps({'purpose': 'cascade-bootstrap', 'version': 1,
                                  'id': str(uuid.uuid4()), 'phase': 'initializing',
                                  'config_digest': 'b' * 64, 'controller_hostname': 'vpn.example.com'}))
    trace = tmp_path / 'commands'
    result = shell('''
need_root() { :; }
docker() {
  echo "$*" >> "$TRACE"
  if [[ "$1" == run && "$*" == *' app.cascade_wizard init '* ]]; then
    if [[ "$INITIALIZE_MARKER" == 1 ]]; then
      cp "$MARKER_PAYLOAD" "$INSTALL_DIR/data/cascade-bootstrap.json"
    fi
    return 17
  fi
  return 0
}
cascade_bootstrap_main
''', installation, TRACE=str(trace), MARKER_PAYLOAD=str(payload),
                   INITIALIZE_MARKER='1' if initialize_marker else '0',
                   BOT_TOKEN='123456:' + 'secret' * 6, ADMIN_IDS='123', VPN_HOST='vpn.example.com')
    assert result.returncode != 0
    assert (installation / '.env').exists() is initialize_marker
    commands = trace.read_text()
    assert 'app.cascade_wizard init' in commands
    assert ' up ' not in commands
    assert 'secretsecret' not in result.stdout + result.stderr + commands


@pytest.mark.skipif(Path('/var/lib/amnezia-control/node/bot-egress-ready.json').exists(),
                    reason='this test models an absent egress guard')
def test_fresh_flow_starts_only_management_services_until_egress_ready(tmp_path):
    installation = tmp_path / 'install'
    installation.mkdir()
    trace = tmp_path / 'commands'
    result = shell('''
need_root() { :; }
docker() { echo "$*" >> "$TRACE"; return 0; }
cascade_bootstrap_main
''', installation, TRACE=str(trace), BOT_TOKEN='123456:' + 'secret' * 6,
                   ADMIN_IDS='123', VPN_HOST='vpn.example.com')
    assert result.returncode != 0 and 'Telegram ещё не готов' in result.stderr
    commands = trace.read_text().splitlines()
    initial = next(i for i, command in enumerate(commands) if 'app.cascade_wizard init' in command)
    up = next(i for i, command in enumerate(commands) if ' up -d --no-build ' in command)
    configure = next(i for i, command in enumerate(commands) if command.endswith('app.cascade_wizard configure'))
    status = next(i for i, command in enumerate(commands) if command.endswith('app.cascade_wizard status'))
    assert initial < up < configure < status
    assert commands[up].endswith('worker node-controller')
    assert not any('app.cascade_wizard activate' in command for command in commands)
    assert not any(' up ' in command and ' bot' in command for command in commands)
    assert (installation / '.env').stat().st_mode & 0o777 == 0o600


def test_created_private_parent_stays_traversable_for_service_account(tmp_path):
    installation = tmp_path / 'install'
    installation.mkdir()
    parent = tmp_path / 'state'
    result = shell('''
need_root() { :; }
docker() { return 0; }
cascade_bootstrap_main
''', installation, BOT_TOKEN='123456:' + 'secret' * 6, ADMIN_IDS='123',
                   VPN_HOST='vpn.example.com', CASCADE_PRIVATE_ROOT=str(parent / 'bootstrap'))
    assert result.returncode != 0
    # /var/lib/amnezia-control/service is the SSH home of the service account.
    assert parent.stat().st_mode & 0o777 == 0o755

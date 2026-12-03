"""deploy.sh: синтаксис, проверки ввода и запись .env (функции без побочных эффектов)."""
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "deploy.sh")

pytestmark = pytest.mark.skipif(not shutil.which("bash"), reason="нет bash")


def run(snippet: str, env: dict | None = None) -> subprocess.CompletedProcess:
    e = dict(os.environ, DEPLOY_LIB_ONLY="1", NONINTERACTIVE="1", **(env or {}))
    return subprocess.run(["bash", "-c", f'source "{SCRIPT}"; {snippet}'], env=e,
                          capture_output=True, text=True, timeout=30)


def test_syntax():
    assert subprocess.run(["bash", "-n", SCRIPT]).returncode == 0


def test_executable():
    assert os.access(SCRIPT, os.X_OK)


@pytest.mark.parametrize("func,value,ok", [
    ("valid_token", "123456:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789", True),
    ("valid_token", "123:short", False),
    ("valid_admins", "111,222", True),
    ("valid_admins", "111, 222", False),
    ("valid_host", "vpn.example.com", True),
    ("valid_host", "1.2.3.4", True),
    ("valid_host", "bad host", False),
    ("valid_port", "2096", True),
    ("valid_port", "70000", False),
    ("valid_bool", "1", True),
    ("valid_bool", "2", False),
])
def test_validators(func, value, ok):
    assert (run(f'{func} "{value}"').returncode == 0) is ok


def test_write_env_keeps_comments(tmp_path):
    example = tmp_path / ".env.example"
    example.write_text("# токен\nBOT_TOKEN=123:ABC\nADMIN_IDS=1\n# SUB_HOST=sub.example.com\n"
                       "SUB_PORT=2096\nCUSTOM_EMOJI=1\n")
    out = tmp_path / ".env"
    r = run(f'VALUES[BOT_TOKEN]="9:x"; VALUES[ADMIN_IDS]="5,6"; VALUES[SUB_PORT]="3000"; '
            f'VALUES[EXTRA]="y"; write_env "{example}" "{out}"')
    assert r.returncode == 0, r.stderr
    text = out.read_text()
    assert "# токен" in text and "BOT_TOKEN=9:x" in text and "ADMIN_IDS=5,6" in text
    assert "SUB_PORT=3000" in text and "CUSTOM_EMOJI=1" in text
    assert "# SUB_HOST=sub.example.com" in text and "EXTRA=y" in text
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_initial_value_priority(tmp_path):
    envf = tmp_path / ".env"
    envf.write_text("MAX_DEVICES=9\n")
    assert run(f'initial_value MAX_DEVICES "{envf}"').stdout == "9"
    assert run(f'initial_value MAX_DEVICES "{envf}"', {"MAX_DEVICES": "3"}).stdout == "3"
    assert run(f'initial_value SERVER_NAME "{envf}"').stdout == "vpn"


def test_noninteractive_prompt_fails_on_bad_value():
    r = run('prompt_var ADMIN_IDS "q" "abc"')
    assert r.returncode != 0 and "ADMIN_IDS" in r.stderr
    r = run('prompt_var ADMIN_IDS "q" "42"; echo "${VALUES[ADMIN_IDS]}"')
    assert r.returncode == 0 and r.stdout.strip() == "42"


def test_help():
    r = subprocess.run(["bash", SCRIPT, "-h"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "--update" in r.stdout


def test_handoff_script_syntax_and_help():
    script = os.path.join(ROOT, 'migrate-switch.sh')
    subprocess.run(['bash', '-n', script], check=True)
    result = subprocess.run(['bash', script, '--help'], capture_output=True, text=True, timeout=5)
    assert result.returncode == 0
    assert 'prepare-handoff' in result.stdout and 'resume-source' in result.stdout


LAYERED = ("docker-compose.yml:docker-compose.management.yml:docker-compose.node-control.yml:"
           "docker-compose.server-routes.yml:docker-compose.transfer.yml:docker-compose.egress.yml")


def test_normalize_env_migrates_layered_compose_selection(tmp_path):
    env = tmp_path / ".env"
    env.write_text(f'BOT_TOKEN="1:x"\nCONTROLLER_STANDBY="0"\nSUB_LISTEN="0.0.0.0"\nCOMPOSE_FILE={LAYERED}\n'
                   'MIGRATION_DATA_DIR="/srv/controller/data"\nSERVER_VAULT_HOST_DIR="/v"\n'
                   'NODE_TLS_BUNDLE_DIR="/t"\n')
    r = run("normalize_env", {"INSTALL_DIR": str(tmp_path)})
    assert r.returncode == 0, r.stderr
    text = env.read_text()
    assert "COMPOSE_FILE" not in text and "MIGRATION_DATA_DIR" not in text
    assert 'DATA_DIR="/srv/controller/data"' in text and 'BOT_EGRESS_MARK="44050"' in text
    assert 'CONTROLLER_STANDBY="0"' in text and text.count("CONTROLLER_STANDBY") == 1
    assert (tmp_path / ".env.bak").read_text().count("COMPOSE_FILE") == 1
    assert env.stat().st_mode & 0o777 == 0o600


def test_normalize_env_keeps_unset_transfer_defaults_in_standby(tmp_path):
    env = tmp_path / ".env"
    env.write_text('COMPOSE_FILE="docker-compose.yml:docker-compose.transfer.yml"\n'
                   'MIGRATION_DATA_DIR="/d"\nSERVER_VAULT_HOST_DIR="/v"\nNODE_TLS_BUNDLE_DIR="/t"\n')
    assert run("normalize_env", {"INSTALL_DIR": str(tmp_path)}).returncode == 0
    text = env.read_text()
    assert 'CONTROLLER_STANDBY="1"' in text and 'SUB_LISTEN="127.0.0.1"' in text
    assert "BOT_EGRESS_MARK" not in text


def test_normalize_env_refuses_legacy_single_server_install(tmp_path):
    (tmp_path / ".env").write_text('BOT_TOKEN="1:x"\nVPN_HOST="vpn.example.com"\n')
    r = run("normalize_env", {"INSTALL_DIR": str(tmp_path)})
    assert r.returncode != 0 and "старого бота" in r.stderr


@pytest.mark.parametrize("files,expected", [((), "cascade"), ((".env",), "update"),
                                            ((".env", "data/cascade-bootstrap.json"), "cascade")])
def test_default_mode_installs_cascade_or_updates(tmp_path, files, expected):
    for name in files:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("")
    r = run('need_root() { :; }; cascade_preflight() { echo "MODE=cascade"; exit 0; }; '
            'detect_os() { echo "MODE=$mode"; exit 0; }; main',
            {"INSTALL_DIR": str(tmp_path)})
    assert f"MODE={expected}" in r.stdout, r.stdout + r.stderr


def test_stage_controller_uses_standard_layout(tmp_path):
    install, state = tmp_path / "opt", tmp_path / "state"
    (install / "data").mkdir(parents=True)
    package = tmp_path / "p.acm"
    package.write_bytes(b"x")
    fake = '''docker() {
  if [[ "$*" == *"migrate_controller prepare"* ]]; then
    d="${@: -1}"; mkdir -p "$d/data" "$d/private/credentials" "$d/private/key" "$d/private/tls" "$d/private/tls-password"
    echo db > "$d/data/bot.db"
    printf 'BOT_TOKEN="1:x"\\nDATA_DIR="%s"\\nSERVER_VAULT_HOST_DIR="%s"\\n' "$d/data" "$d/private/credentials" > "$d/controller.env.standby"
  fi
  return 0
}'''
    r = run(fake + f'; stage_controller "{package}"',
            {"INSTALL_DIR": str(install), "STATE_ROOT": str(state)})
    assert r.returncode == 0, r.stderr
    assert (install / "data/bot.db").read_text() == "db\n"
    assert (state / "controller/credentials").is_dir() and state.stat().st_mode & 0o777 == 0o755
    env = (install / ".env").read_text()
    assert "DATA_DIR" not in env and 'BOT_TOKEN="1:x"' in env
    assert f'SERVER_VAULT_HOST_DIR="{state}/controller/credentials"' in env
    assert f'NODE_TLS_PASSWORD_DIR="{state}/controller/tls-password"' in env
    assert (install / ".env").stat().st_mode & 0o777 == 0o600


MENU_STUBS = '''
answers=($ANSWERS); turn=0
choose() { REPLY="${answers[$turn]}"; turn=$((turn + 1)); echo "menu: $1"; }
ask() { REPLY="${answers[$turn]}"; turn=$((turn + 1)); }
exec() { echo "exec: $*"; exit 0; }
show_status() { echo status; }
make_backup() { echo "backup:${1:-local}"; }
show_logs() { echo logs; }
migration_help() { echo migration; }
uninstall() { echo uninstall; }
'''


@pytest.mark.parametrize("layout,answers,expected", [
    ("installed", "1", "exec: bash /x/deploy.sh --update"),
    ("installed", "3", "exec: bash /x/deploy.sh --reconfigure"),
    ("installed", "2 4 2 0", "status\nmenu: Что сделать?\nmenu: Резервная копия\nbackup:send"),
    ("installed", "7", "uninstall"),
    ("bootstrap", "1", "exec: bash /x/deploy.sh --cascade"),
    ("fresh", "1", "exec: bash /x/deploy.sh --cascade"),
    ("fresh", "2 /root/p.acm", "exec: bash /x/deploy.sh --stage-controller /root/p.acm"),
    ("fresh", "0", "menu: На этом сервере бота нет"),
])
def test_menu_routes_choices(tmp_path, layout, answers, expected):
    install = tmp_path / "bot"
    (install / "data").mkdir(parents=True)
    if layout != "fresh":
        (install / ".env").write_text("BOT_TOKEN=x\n")
    if layout == "bootstrap":
        (install / "data" / "cascade-bootstrap.json").write_text("{}")
    result = run(MENU_STUBS + 'run_menu /x/deploy.sh',
                 {"INSTALL_DIR": str(install), "ANSWERS": answers})
    assert result.returncode == 0, result.stderr
    assert expected in result.stdout


def test_choose_rejects_numbers_outside_the_list(tmp_path):
    answers = tmp_path / "answers"
    script = f'''
replies=(9 abc 2); turn=0
have_tty() {{ return 0; }}
ask() {{ REPLY="${{replies[$turn]}}"; turn=$((turn + 1)); }}
TTY=/dev/null
choose "Пункты" "первый" "второй"; echo "chosen=$REPLY"
'''
    result = run(script)
    assert "chosen=2" in result.stdout
    assert result.stderr.count("Введи номер из списка") == 2


def test_no_terminal_keeps_unattended_routing(tmp_path):
    install = tmp_path / "bot"
    (install / "data").mkdir(parents=True)
    (install / ".env").write_text("BOT_TOKEN=x\n")
    result = run('need_root() { :; }; normalize_env() { echo normalized; exit 0; }; '
                 'install_packages() { :; }; install_docker() { :; }; detect_os() { :; }; fetch_repo() { :; }; main',
                 {"INSTALL_DIR": str(install)})
    assert "normalized" in result.stdout

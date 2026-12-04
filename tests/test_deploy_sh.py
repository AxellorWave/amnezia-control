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
uninstall() { echo uninstall; }
full_removal() { echo full_removal; }
replace_foreign() { echo replace_foreign; }
'''


@pytest.mark.parametrize("layout,answers,expected", [
    ("installed", "1", "exec: bash /x/deploy.sh --update"),
    ("installed", "3", "exec: bash /x/deploy.sh --reconfigure"),
    ("installed", "2 4 2 0", "status\nmenu: Что сделать?\nmenu: Резервная копия\nbackup:send"),
    ("installed", "7 1", "uninstall"),
    ("installed", "7 2", "full_removal"),
    ("installed", "6", "exec: bash /x/deploy.sh --migrate"),
    ("installed", "8 0", "replace_foreign\nmenu: Что сделать?"),
    ("bootstrap", "1", "exec: bash /x/deploy.sh --cascade"),
    ("fresh", "1", "exec: bash /x/deploy.sh --cascade"),
    ("fresh", "2", "перепривяжет сервер к себе"),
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


HANDOFF_STUBS = '''
compose_cli() { echo "compose $*"; }
handoff_cli() { echo "cli $*"; [[ "$1" != inspect ]] || echo '{"confirmation": "0123456789abcdef"}'; }
'''


@pytest.mark.parametrize("op,expected", [
    ("export-draft", ["cli export /transfer/draft.acm --include-bot-token --password-file /transfer/package.pass"]),
    ("freeze-export", ["cli freeze --target-receipt /transfer/target-ready.json",
                       "compose stop bot worker node-controller",
                       "cli freeze-proof --output /transfer/source-frozen.json",
                       "cli export /transfer/final.acm --final --include-bot-token --password-file /transfer/package.pass"]),
    ("apply", ["cli inspect /transfer/final.acm --password-file /transfer/package.pass",
               "compose stop bot worker node-controller",
               "cli apply-final /transfer/final.acm --confirmation 0123456789abcdef --password-file /transfer/package.pass",
               "compose up -d --no-build bot worker node-controller"]),
    ("activate", ["cli activate --environment /handoff-install/.env --clients-tested",
                  "compose up -d --no-build bot worker node-controller"]),
    ("abort", ["compose stop bot worker node-controller",
               "cli abort-target /transfer/source-frozen.json --output /transfer/target-aborted.json --source-receipt"]),
    ("resume", ["compose stop bot worker node-controller",
                "cli resume-source /transfer/target-aborted.json --environment /handoff-install/.env",
                "compose up -d --no-build bot worker node-controller"]),
])
def test_handoff_steps_run_in_order(tmp_path, op, expected):
    install = tmp_path / "bot"
    install.mkdir()
    (install / ".env").write_text("BOT_TOKEN=x\n")
    result = run(HANDOFF_STUBS + f"handoff_step {op}",
                 {"INSTALL_DIR": str(install), "TRANSFER_DIR": str(tmp_path / "t")})
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if line.startswith(("cli", "compose stop", "compose up"))]
    assert [line for line in lines if not line.startswith("cli inspect")] == [e for e in expected if not e.startswith("cli inspect")]
    assert (tmp_path / "t").stat().st_mode & 0o777 == 0o700


def test_handoff_abort_uses_final_package_when_present(tmp_path):
    install = tmp_path / "bot"
    install.mkdir()
    (install / ".env").write_text("x=1\n")
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "final.acm").write_text("x")
    result = run(HANDOFF_STUBS + "handoff_step abort", {"INSTALL_DIR": str(install), "TRANSFER_DIR": str(tmp_path / "t")})
    assert "cli abort-target /transfer/final.acm --output /transfer/target-aborted.json --password-file" in result.stdout


def test_dns_pending_requires_both_resolvers(tmp_path):
    script = '''
dig() { case "$*" in *"vpn.example.com @1.1.1.1"*|*"vpn.example.com @8.8.8.8"*) echo 9.9.9.9 ;;
        *"sub.example.com @1.1.1.1"*) echo 9.9.9.9 ;; *) echo 1.1.1.1 ;; esac; }
dns_pending 9.9.9.9 vpn.example.com sub.example.com
'''
    assert run(script).stdout.split() == ["sub.example.com"]


MIGRATE_STUBS = '''
log() { echo "$*" >>"$LOG"; }
installed() { return 0; }
public_ip() { echo 1.1.1.1; }
answers=($ANSWERS); turn=0
ask() { REPLY="${answers[$turn]}"; turn=$((turn + 1)); }
migration_connect() { MIG_FINGERPRINTS=(SHA256:aaa SHA256:bbb); log "connect $1 $2"; }
remote() { log "remote $*"; case "$*" in *"echo busy"*) echo free ;; *migration-wizard*) return ${WIZARD_RC:-0} ;;
  *"--handoff apply"*) return ${APPLY_RC:-0} ;; esac; }
remote_put() { log "put $2"; }
remote_get() { log "get $1"; : >"$2"; }
handoff_step() { log "local $1"; [[ "$1" != freeze-export ]] || : >"$TRANSFER_DIR/final.acm"; }
migration_hosts() { echo vpn.example.com; }
wait_dns() { log "dns $*"; return ${DNS_RC:-0}; }
migration_rollback() { log rollback; }
'''


def _migrate(tmp_path, answers, **env):
    install = tmp_path / "bot"
    install.mkdir()
    (install / ".env").write_text("VPN_HOST=vpn.example.com\n")
    log = tmp_path / "log"
    log.write_text("")
    result = run(MIGRATE_STUBS + "migrate_push", dict({"INSTALL_DIR": str(install), "TRANSFER_DIR": str(tmp_path / "t"),
                                                        "ANSWERS": answers, "LOG": str(log)}, **env))
    return result, log.read_text().splitlines()


def test_migration_happy_path_order_and_cleanup(tmp_path):
    result, log = _migrate(tmp_path, "2.2.2.2 22 ДА")
    assert result.returncode == 0, result.stderr
    order = [next(i for i, line in enumerate(log) if marker in line) for marker in (
        "connect 2.2.2.2 22", "local export-draft", "--stage-controller", "ssh-keygen",
        "migration-wizard", "sed -i", "--handoff prepare", "local freeze-export",
        "put " + str(tmp_path / "t") + "/final.acm", "--handoff apply", "dns 2.2.2.2 vpn.example.com", "--handoff activate")]
    assert order == sorted(order)
    wizard = next(line for line in log if "migration-wizard" in line)
    assert "--trusted-fingerprint SHA256:aaa --trusted-fingerprint SHA256:bbb" in wizard and "--approve-plan" in wizard
    assert not (tmp_path / "t" / "package.pass").exists()
    assert "rollback" not in log


def test_migration_removes_temporary_key_when_wizard_fails(tmp_path):
    result, log = _migrate(tmp_path, "2.2.2.2 22 ДА", WIZARD_RC="1")
    assert result.returncode != 0
    assert any("sed -i" in line and "amnezia-migration-temp" in line for line in log)
    assert not any("freeze-export" in line for line in log)


def test_migration_without_confirmation_keeps_source_running(tmp_path):
    result, log = _migrate(tmp_path, "2.2.2.2 22 нет")
    assert result.returncode == 0
    assert not any("freeze" in line for line in log)


@pytest.mark.parametrize("variables", [{"APPLY_RC": "1"}, {"DNS_RC": "1"}])
def test_migration_failures_after_freeze_roll_back(tmp_path, variables):
    result, log = _migrate(tmp_path, "2.2.2.2 22 ДА", **variables)
    assert "rollback" in log
    assert not any("--handoff activate" in line for line in log)


def test_migration_refuses_own_address_and_standby(tmp_path):
    result, _ = _migrate(tmp_path, "1.1.1.1")
    assert result.returncode != 0 and "IP текущего сервера" in result.stderr
    install = tmp_path / "bot"
    (install / ".env").write_text("CONTROLLER_STANDBY=1\n")
    result = run(MIGRATE_STUBS + "migrate_push", {"INSTALL_DIR": str(install), "LOG": str(tmp_path / "log"), "ANSWERS": ""})
    assert result.returncode != 0 and "режиме ожидания" in result.stderr


def test_unattended_staging_passes_password_file_without_tty(tmp_path):
    install = tmp_path / "bot"
    install.mkdir()
    package = tmp_path / "draft.acm"
    package.write_text("x")
    script = '''
docker() { echo "docker $*" >>"$LOG"; [[ "$1" != run ]] || { mkdir -p "$DEST/data" "$DEST/private"; : >"$DEST/controller.env.standby"; }; }
date() { echo 20260101T000000Z; }
stage_controller "$PKG"
'''
    log = tmp_path / "log"
    state = tmp_path / "state"
    result = run(script, {"INSTALL_DIR": str(install), "STATE_ROOT": str(state), "PKG": str(package), "LOG": str(log),
                          "PACKAGE_PASSWORD_FILE": str(tmp_path / "pass"),
                          "DEST": str(state / "transfer" / "standby-20260101T000000Z")})
    assert result.returncode == 0, result.stderr
    call = next(line for line in log.read_text().splitlines() if line.startswith("docker run"))
    assert " -it " not in call and "--password-file /package.pass" in call
    assert "dst=/package.pass,readonly" in call
    assert "migration-wizard" not in result.stdout


PREVIEW = ('{"node_id": "local", "items": [{"kind": "container", "name": "ac-vless-a"}, '
           '{"kind": "final", "name": "helper"}], "skipped": [{"kind": "container", "name": "gosha-db-1"}], '
           '"token": "0123456789abcdef"}')

PURGE_STUBS = '''
log() { echo "$*" >>"$LOG"; }
answers=($ANSWERS); turn=0
ask() { REPLY="${answers[$turn]}"; turn=$((turn + 1)); }
yes_no() { local a="${answers[$turn]}"; turn=$((turn + 1)); log "yes_no $1 -> $a"; [[ "$a" == y ]]; }
choose() { REPLY="${answers[$turn]}"; turn=$((turn + 1)); }
previews=0
manage_cli() {
  log "manage $*"
  case "$*" in
    *--preview*) echo x >>"$LOG.previews"; previews=$(wc -l <"$LOG.previews")
      if [[ "${NEEDS_UPDATE:-}" == 1 && "$previews" == 1 ]]; then echo "Purge refused: node_update_required"; return 1; fi
      [[ "${NO_FOREIGN:-}" != 1 || "$1" != purge-foreign ]] || { echo "Purge refused: no_managed_foreign_node"; return 1; }
      echo "$PREVIEW" ;;
    *--confirm*) return ${CONFIRM_RC:-0} ;;
  esac
}
update_executor() { log "update $*"; }
'''


def _purge(snippet, **env):
    import tempfile
    log = tempfile.NamedTemporaryFile(delete=False)
    log.close()
    result = run(PURGE_STUBS + snippet, dict({"LOG": log.name, "PREVIEW": PREVIEW}, **env))
    with open(log.name) as f:
        lines = f.read().splitlines()
    os.unlink(log.name)
    if os.path.exists(log.name + ".previews"):
        os.unlink(log.name + ".previews")
    return result, lines


def test_purge_side_shows_list_and_confirms_with_token():
    result, log = _purge("purge_side local", ANSWERS="УДАЛИТЬ")
    assert result.returncode == 0, result.stderr
    assert "контейнер: ac-vless-a" in result.stdout and "не наше, останется: gosha-db-1" in result.stdout
    assert "manage purge-local --confirm 0123456789abcdef" in log


def test_purge_side_updates_old_executor_then_retries():
    result, log = _purge("purge_side foreign", ANSWERS="УДАЛИТЬ", NEEDS_UPDATE="1")
    assert result.returncode == 0, result.stderr
    assert log.index("update foreign") < log.index("manage purge-foreign --confirm 0123456789abcdef")


def test_purge_side_without_word_changes_nothing():
    result, log = _purge("purge_side local || echo declined", ANSWERS="да")
    assert "declined" in result.stdout
    assert not any("--confirm" in line for line in log)


def test_purge_side_skips_missing_foreign_node():
    result, log = _purge("purge_side foreign", NO_FOREIGN="1", ANSWERS="")
    assert result.returncode == 0 and "не подключён" in result.stdout
    assert not any("--confirm" in line for line in log)


def test_full_removal_order_and_paths(tmp_path):
    install = tmp_path / "opt" / "bot"
    (install / "data").mkdir(parents=True)
    private = tmp_path / "custom-secrets"
    (private / "credentials").mkdir(parents=True)
    (install / ".env").write_text(f'SERVER_VAULT_HOST_DIR="{private}/credentials"\n')
    snippet = ('make_backup() { log "backup $1"; }; '
               'compose_cli() { log "compose $*"; }; docker() { log "docker $*"; }; full_removal')
    result, log = _purge(snippet, ANSWERS="y y УДАЛИТЬ УДАЛИТЬ", INSTALL_DIR=str(install),
                         TRANSFER_DIR=str(tmp_path / "transfer"))
    assert result.returncode == 0, result.stderr
    steps = [line for line in log if line.startswith(("backup", "manage purge", "compose down"))]
    assert steps == ["backup send", "manage purge-foreign --preview", "manage purge-foreign --confirm 0123456789abcdef",
                     "manage purge-local --preview", "manage purge-local --confirm 0123456789abcdef",
                     "compose down --remove-orphans"]
    assert not install.exists()
    # Secrets outside /var/lib/amnezia-control are reported, never deleted.
    assert private.exists() and "нестандартном каталоге" in result.stderr + result.stdout


def test_full_removal_stops_when_local_purge_declined(tmp_path):
    install = tmp_path / "opt" / "bot"
    (install / "data").mkdir(parents=True)
    (install / ".env").write_text("X=1\n")
    snippet = 'make_backup() { :; }; compose_cli() { log "compose $*"; }; full_removal'
    result, log = _purge(snippet, ANSWERS="n n нет n", INSTALL_DIR=str(install))
    assert install.exists()
    assert not any(line.startswith("compose down") for line in log)


REPLACE_STUBS = '''
installed() { return 0; }
make_backup() { log "backup $1"; }
replace_cli() {
  log "replace ${*:-run}"
  case "$*" in
    --status) if [[ -f "$LOG.done" ]]; then echo '{"state": "completed", "old_node": "OLD-ID", "new_node": "NEW-ID"}'
              else echo "{\\"state\\": ${OPEN_STATE:-null}}"; fi ;;
    --check) if [[ "${NEEDS_LOCAL:-}" == 1 && ! -f "$LOG.updated" ]]; then echo '{"local_update_required": true}'
             else echo '{"local_update_required": false}'; fi ;;
    --cancel) ;;
    "") [[ "${RUN_RC:-0}" != 0 ]] || : >"$LOG.done"; return "${RUN_RC:-0}" ;;
  esac
}
update_executor() { log "update $*"; : >"$LOG.updated"; }
purge_side() { log "purge_side $*"; return "${PURGE_RC:-0}"; }
'''


def _replace(**env):
    import tempfile
    log = tempfile.NamedTemporaryFile(delete=False)
    log.close()
    result = run(PURGE_STUBS + REPLACE_STUBS + "replace_foreign", dict({"LOG": log.name, "PREVIEW": PREVIEW}, **env))
    with open(log.name) as f:
        lines = [line for line in f.read().splitlines() if not line.startswith("yes_no")]
    for suffix in ("", ".done", ".updated", ".previews"):
        if os.path.exists(log.name + suffix):
            os.unlink(log.name + suffix)
    return result, lines


def test_replace_foreign_backs_up_updates_local_executor_then_purges_old_node():
    result, log = _replace(ANSWERS="y y", NEEDS_LOCAL="1")
    assert result.returncode == 0, result.stderr
    assert log == ["replace --status", "backup send", "replace --check", "update local", "replace --check",
                   "replace run", "replace --status", "purge_side foreign OLD-ID"]


def test_replace_foreign_keeps_old_node_when_purge_declined_or_unreachable():
    result, log = _replace(ANSWERS="n n")
    assert result.returncode == 0 and "purge_side foreign OLD-ID" not in log
    assert "replace run" in log and not any(line.startswith("backup") for line in log)
    result, log = _replace(ANSWERS="n y", PURGE_RC="1")
    assert result.returncode == 0 and "purge_side foreign OLD-ID" in log
    assert "Замена при этом завершена" in result.stderr


def test_replace_foreign_failure_offers_retry_and_skips_purge():
    result, log = _replace(ANSWERS="n", RUN_RC="1")
    assert "повтори «Заменить зарубежный сервер»" in result.stderr
    assert not any(line.startswith("purge_side") for line in log)


def test_replace_foreign_resumes_or_cancels_open_replacement():
    result, log = _replace(ANSWERS="2", OPEN_STATE='"preparing"')
    assert log == ["replace --status", "replace --cancel"]
    result, log = _replace(ANSWERS="1 n", OPEN_STATE='"preparing"')
    assert "replace run" in log and not any(line.startswith("backup") for line in log)


def test_purge_side_targets_explicit_old_node():
    result, log = _purge("purge_side foreign OLD-ID", ANSWERS="УДАЛИТЬ", NEEDS_UPDATE="1")
    assert result.returncode == 0, result.stderr
    assert log[:2] == ["manage purge-foreign OLD-ID --preview", "update foreign OLD-ID"]
    assert "manage purge-foreign OLD-ID --confirm 0123456789abcdef" in log


@pytest.mark.parametrize("output,rc,expected", [
    ("{}", 0, "Уведомления с зарубежного сервера настроены"),
    ("Purge refused: node_update_required", 1, "--update-executor"),
    ("Purge refused: no_managed_foreign_node", 1, ""),
])
def test_sync_foreign_alerts_messages(tmp_path, output, rc, expected):
    (tmp_path / ".env").write_text("SERVER_VAULT_HOST_DIR=/x\n")
    result = run(f'manage_cli() {{ echo "{output}"; return {rc}; }}; sync_foreign_alerts',
                 {"INSTALL_DIR": str(tmp_path)})
    assert result.returncode == 0
    assert expected in result.stdout + result.stderr
    if not expected:
        assert "не настроены" not in result.stdout + result.stderr


def test_sync_foreign_alerts_skips_plain_install(tmp_path):
    (tmp_path / ".env").write_text("BOT_TOKEN=x\n")
    result = run('manage_cli() { echo called; }; sync_foreign_alerts', {"INSTALL_DIR": str(tmp_path)})
    assert result.returncode == 0 and "called" not in result.stdout


def test_env_get_reads_values_quoted_by_controller_migration(tmp_path):
    # Migration writes KEY="value"; "keep the current value" must offer the bare value.
    env = tmp_path / ".env"
    env.write_text('BOT_TOKEN="123456:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789"\n'
                   'SERVER_NAME="My \\"VPN\\""\nADMIN_IDS=1,2\nCUSTOM_EMOJI=\'0\'\n')
    out = run(f'for k in BOT_TOKEN SERVER_NAME ADMIN_IDS CUSTOM_EMOJI; do printf "%s|" "$(env_get {env} $k)"; done; '
              f'valid_token "$(initial_value BOT_TOKEN {env})" && echo ok', env={"BOT_TOKEN": ""})
    assert out.stdout == '123456:ABCdefGHIjklMNOpqrSTUvwxYZ0123456789|My "VPN"|1,2|0|ok\n'

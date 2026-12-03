#!/usr/bin/env bash
# Fresh cascade bootstrap. Existing installations use the migration scripts.
set -euo pipefail

directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == --help ]]; then
  printf '%s\n' 'sudo bash deploy.sh --cascade — новый каскад Россия → Германия.' \
    'Повторный запуск продолжает только собственный незавершённый мастер.' \
    'Для замены российского VPS используй migrate-import.sh, а не этот установщик.'
  exit 0
fi
if [[ "${CASCADE_LIB_ONLY:-0}" != 1 && "${1:-}" != --bootstrap ]]; then
  [[ "$#" == 0 ]] || { printf '%s\n' 'Неизвестный параметр; используй --help.' >&2; exit 1; }
  if [[ -f "$directory/deploy.sh" ]]; then
    exec bash "$directory/deploy.sh" --cascade
  fi
  temporary="$(mktemp -d)"
  trap 'rm -f -- "$temporary/deploy.sh"; rmdir -- "$temporary"' EXIT
  curl -fsSL https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh -o "$temporary/deploy.sh"
  bash "$temporary/deploy.sh" --cascade
  exit
fi

DEPLOY_LIB_ONLY=1 source "$directory/deploy.sh"

cascade_configuration() {
  local envf="$INSTALL_DIR/.env" control domain port
  [[ ! -e "$envf" ]] || { ok "Продолжаю подготовленный мастер; .env не перезаписывается."; return; }
  step "Настройки нового бота"
  info "Токен вводится без эха. Проверка Telegram будет только после настройки выхода через Германию."
  prompt_var BOT_TOKEN "Токен бота от @BotFather" "${BOT_TOKEN:-}" secret
  prompt_var ADMIN_IDS "Твой Telegram ID; несколько — через запятую" "${ADMIN_IDS:-}"
  while true; do
    prompt_var VPN_HOST "Домен VPN с A-записью на российский VPS" "${VPN_HOST:-}"
    ! is_ip "${VALUES[VPN_HOST]}" && break
    have_tty || die "Для каскадного мастера нужен домен VPN."
    warn "Укажи домен, чтобы сохранить клиентские конфиги при смене VPS."
  done
  while true; do
    ask "Домен подписок" "${SUB_HOST:-${VALUES[VPN_HOST]}}"
    if valid_host "$REPLY" && ! is_ip "$REPLY"; then VALUES[SUB_HOST]="$REPLY"; break; fi
    have_tty || die "Нужен корректный домен подписок."
  done
  while true; do
    ask "Адрес управляющей связи с Германией" "${NODE_CONTROL_URL:-https://${VALUES[VPN_HOST]}:18443}"
    control="$REPLY"
    if [[ "$control" =~ ^https://([^/:]+)(:([0-9]+))?/?$ ]]; then
      domain="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-443}"
      if valid_host "$domain" && ! is_ip "$domain" && valid_port "$port"; then
        VALUES[NODE_CONTROL_URL]="https://$domain:$port"; VALUES[NODE_CONTROL_PORT]="$port"
        break
      fi
    fi
    have_tty || die "Нужен HTTPS URL управляющего домена с корректным портом."
    warn "Пример: https://vpn.example.com:18443"
  done
  VALUES[SERVER_NAME]="vpn"
  VALUES[MAX_DEVICES]=10
  VALUES[CUSTOM_EMOJI]=1
  VALUES[SUB_PORT]=2096
  VALUES[HY2_AUTH_PORT]=18081
  VALUES[BACKUP_EVERY_DAYS]=0
  VALUES[BACKUP_KEEP]=7
  VALUES[CONTROLLER_STANDBY]=1
  VALUES[SUB_LISTEN]=127.0.0.1
  VALUES[DB_PATH]=/data/bot.db
  VALUES[HOST_DATA_DIR]="$INSTALL_DIR/data"
  VALUES[CASCADE_PRIVATE_ROOT]="${CASCADE_PRIVATE_ROOT:-/var/lib/amnezia-control/bootstrap}"
  VALUES[SERVER_VAULT_HOST_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/credentials"
  VALUES[SERVER_VAULT_HOST_KEY_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/key"
  VALUES[NODE_TLS_BUNDLE_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/tls"
  VALUES[NODE_TLS_PASSWORD_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/tls-password"
  VALUES[SERVER_VAULT_DIR]=/vault/credentials
  VALUES[SERVER_VAULT_KEY_FILE]=/vault/key/master.key
  VALUES[SERVER_TLS_DIR]=/tls/bundle
  VALUES[SERVER_TLS_PASSWORD_FILE]=/tls/password/key-password
  VALUES[COMPOSE_FILE]='docker-compose.yml:docker-compose.management.yml:docker-compose.node-control.yml:docker-compose.server-routes.yml'
  write_env /dev/null "$bootstrap_env"
  ok "Настройки подготовлены с правами 600. Секреты не показываются."
}

cascade_bootstrap_main() {
need_root --bootstrap
cascade_preflight
step "Сборка установщика"
local image="amnezia-cascade-bootstrap:local" bootstrap_env private_root private_parent private_name control controller_hostname
cascade_pending_env=""
local extra_mounts=() ssh_key_dir="${CASCADE_SSH_KEY_DIR:-/root/.ssh}"
local bootstrap_phase=""
docker build -t "$image" "$INSTALL_DIR"
# Do not leave an ordinary-looking .env if initialization never acquired its
# ownership marker. If initialization progressed, retain inputs for safe retry.
bootstrap_env="$INSTALL_DIR/.env"
if [[ ! -e "$bootstrap_env" ]]; then
  cascade_pending_env="$(mktemp)"
  bootstrap_env="$cascade_pending_env"
fi
trap 'if [[ -n "$cascade_pending_env" && -f "$cascade_pending_env" ]]; then
  if [[ -f "$INSTALL_DIR/data/cascade-bootstrap.json" && ! -L "$INSTALL_DIR/data/cascade-bootstrap.json" && ! -e "$INSTALL_DIR/.env" ]]; then
    install -m 600 "$cascade_pending_env" "$INSTALL_DIR/.env"
  fi
  rm -f -- "$cascade_pending_env"
fi' EXIT
cascade_configuration
private_root="$(env_get "$bootstrap_env" CASCADE_PRIVATE_ROOT)"
cascade_private_path "$private_root"
private_parent="$(dirname -- "$private_root")"
private_name="$(basename -- "$private_root")"
# The default parent also holds the service account home; sshd must traverse it.
# Secrets stay private inside the 0700 root created by initialization.
[[ -d "$private_parent" ]] || install -d -m 755 "$private_parent"
install -d -m 700 "$INSTALL_DIR/data"
local compose=(docker compose --project-directory "$INSTALL_DIR" --env-file "$INSTALL_DIR/.env")
control="$(env_get "$bootstrap_env" NODE_CONTROL_URL)"
controller_hostname="${control#https://}"; controller_hostname="${controller_hostname%%:*}"

step "Подготовка базы и служебных ключей"
if [[ -f "$INSTALL_DIR/data/cascade-bootstrap.json" ]]; then
  bootstrap_phase="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["phase"])' "$INSTALL_DIR/data/cascade-bootstrap.json")"
fi
if [[ "$bootstrap_phase" != active ]]; then
docker run --rm -it --network none --env-file "$bootstrap_env" \
  --env SERVER_VAULT_DIR="/cascade-private-parent/$private_name/credentials" \
  --env SERVER_VAULT_KEY_FILE="/cascade-private-parent/$private_name/key/master.key" \
  --env SERVER_TLS_DIR="/cascade-private-parent/$private_name/tls" \
  --env SERVER_TLS_PASSWORD_FILE="/cascade-private-parent/$private_name/tls-password/key-password" \
  --mount "type=bind,source=$INSTALL_DIR/data,target=/data" \
  --mount "type=bind,source=$private_parent,target=/cascade-private-parent" \
  "$image" python -m app.cascade_wizard init \
  --private-root "/cascade-private-parent/$private_name" --controller-hostname "$controller_hostname"
else
  info "Активация уже записана. Повторно ключи и базу не инициализирую; проверяю завершение запуска."
fi
if [[ -n "$cascade_pending_env" ]]; then
  install -m 600 "$cascade_pending_env" "$INSTALL_DIR/.env"
  rm -f -- "$cascade_pending_env"
  cascade_pending_env=""
fi

step "Запуск служб управления без Telegram polling"
"${compose[@]}" build bot worker node-controller
"${compose[@]}" up -d --no-build worker node-controller
extra_mounts=(--volume "$private_parent:/cascade-private-parent")
if [[ -d "$ssh_key_dir" ]]; then
  [[ "$ssh_key_dir" =~ ^/[A-Za-z0-9_./-]+$ && "$(realpath -m "$ssh_key_dir")" == "$ssh_key_dir" ]] \
    || die "CASCADE_SSH_KEY_DIR должен быть абсолютным простым путём без symlink."
  extra_mounts+=(--volume "$ssh_key_dir:/bootstrap-ssh:ro")
  info "Ключи из $ssh_key_dir доступны мастеру как /bootstrap-ssh (только чтение)."
fi
run_cli() {
  "${compose[@]}" run --rm --no-deps --volume /var/run/docker.sock:/var/run/docker.sock \
    --volume "$INSTALL_DIR:/bootstrap-install" "${extra_mounts[@]}" worker \
    python -m app.cascade_wizard "$@"
}
run_cli configure
run_cli status
step "Проверка перед включением бота"
info "VPN и подписочный домен должны указывать A-записями на российский VPS."
info "AAAA — запись IPv6. Пользовательский IPv6 блокируется; несовместимую AAAA не публикуй."
info "CDN proxy для VPN и управляющего порта не включай. Проверь firewall хостера."
info "Клиентские протоколы и сертификат HTTPS для подписок настраиваются отдельно в админке после запуска бота."
info "Обычную full-копию можно восстановить через админку; перенос управляемого .acm делается migrate-import.sh."
[[ -f /var/lib/amnezia-control/node/bot-egress-ready.json ]] \
  || die "Защищённый выход Telegram ещё не готов. Устрани причину и повтори --cascade."
info "Один BOT_TOKEN должен использоваться только этим экземпляром: останови polling прежнего бота, если он существует."
ask "Подтверждаешь единственный экземпляр бота, роли IP, каналы, DNS и firewall? Введи ДА" ""
[[ "$REPLY" == ДА ]] || { info "Бот не включён. Для продолжения повтори deploy.sh --cascade."; exit 0; }
extra_mounts+=(--cap-add NET_ADMIN --env BOT_EGRESS_MARK=44050 \
  --env BOT_EGRESS_READY_FILE=/egress/bot-egress-ready.json \
  --volume /var/lib/amnezia-control/node/bot-egress-ready.json:/egress/bot-egress-ready.json:ro)
run_cli activate --environment /bootstrap-install/.env --confirmed
"${compose[@]}" up -d --no-build bot worker node-controller
ok "Бот включён. Отправь /start и открой админку."
info "Код: $INSTALL_DIR; данные: $INSTALL_DIR/data; служебные секреты: $private_root."
trap - EXIT
}

if [[ "${CASCADE_LIB_ONLY:-0}" != 1 ]]; then
  cascade_bootstrap_main
fi

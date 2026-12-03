#!/usr/bin/env bash
# Единая точка управления контроллером каскада на российском VPS.
#
#   curl -fsSL https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh -o deploy.sh
#   sudo bash deploy.sh                # меню: установка, обновление, состояние, копии, перенос, удаление
#   sudo bash deploy.sh --update       # обновление без вопросов (для cron и автоматизации)
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/amnezia-bot}"
REPO_URL="${REPO_URL:-https://github.com/AxellorWave/amnezia-control.git}"
BRANCH="${BRANCH:-master}"
NONINTERACTIVE="${NONINTERACTIVE:-0}"
BOT_CONTAINER="amnezia-bot"
# Hash of the running copy: after git pull the same path may already hold newer code.
SELF_HASH="$(sha256sum "$0" 2>/dev/null | cut -d' ' -f1 || true)"

# переменные, которые спрашиваем, и их значения по умолчанию
ASK_VARS=(BOT_TOKEN ADMIN_IDS VPN_HOST SERVER_NAME MAX_DEVICES CUSTOM_EMOJI SUB_PORT
          HWID_REQUIRED BACKUP_EVERY_DAYS BACKUP_KEEP)
declare -A DEFAULTS=([SERVER_NAME]=vpn [MAX_DEVICES]=10 [CUSTOM_EMOJI]=1 [SUB_PORT]=2096
                     [HWID_REQUIRED]=0 [BACKUP_EVERY_DAYS]=0 [BACKUP_KEEP]=7)
declare -A VALUES=()

# ================================================================ вывод ===
if [[ -t 1 ]]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[34m'; C_C=$'\e[36m'; C_0=$'\e[0m'; C_BOLD=$'\e[1m'
else
  C_R=; C_G=; C_Y=; C_B=; C_C=; C_0=; C_BOLD=
fi
step()  { printf '\n%s==>%s %s%s%s\n' "$C_B" "$C_0" "$C_BOLD" "$*" "$C_0"; }
info()  { printf '   %s\n' "$*"; }
ok()    { printf '   %s✔%s %s\n' "$C_G" "$C_0" "$*"; }
warn()  { printf '   %s!%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
die()   { printf '%s✘ %s%s\n' "$C_R" "$*" "$C_0" >&2; exit 1; }

usage() {
  cat <<EOF
Контроллер каскада в ${INSTALL_DIR}.

  bash deploy.sh                меню (без терминала: нет установки — мастер каскада, есть — обновление)
  bash deploy.sh --cascade      установить новый каскад Россия → Германия через SSH-мастер
  bash deploy.sh --update       обновить код и перезапустить без вопросов
  bash deploy.sh --reconfigure  изменить токен, админов и другие настройки .env
  bash deploy.sh --stage-controller PACKAGE.acm  подготовить новый VPS в standby из пакета переноса
  bash deploy.sh --uninstall    остановить и удалить контейнеры бота (VPN-контейнеры не трогаются)
  bash deploy.sh -h             эта справка

Переменные: INSTALL_DIR, REPO_URL, BRANCH, NONINTERACTIVE=1.
EOF
}

# =============================================================== ввод ===
TTY=/dev/tty
have_tty() { [[ "$NONINTERACTIVE" != 1 ]] && { : <"$TTY"; } 2>/dev/null; }

# ask "Вопрос" default -> ответ в REPLY
ask() {
  local q="$1" def="${2:-}" ans
  if ! have_tty; then REPLY="$def"; return; fi
  if [[ -n "$def" ]]; then printf '   %s?%s %s [%s]: ' "$C_C" "$C_0" "$q" "$def" >"$TTY"
  else printf '   %s?%s %s: ' "$C_C" "$C_0" "$q" >"$TTY"; fi
  IFS= read -r ans <"$TTY" || ans=""
  REPLY="${ans:-$def}"
}

ask_secret() {
  local q="$1" def="${2:-}" ans shown=""
  if ! have_tty; then REPLY="$def"; return; fi
  [[ -n "$def" ]] && shown=" [оставить текущий: Enter]"
  printf '   %s?%s %s%s: ' "$C_C" "$C_0" "$q" "$shown" >"$TTY"
  IFS= read -rs ans <"$TTY" || ans=""
  printf '\n' >"$TTY"
  REPLY="${ans:-$def}"
}

# yes_no "Вопрос" y|n
yes_no() {
  local def="$2" hint
  [[ "$def" == y ]] && hint="Д/н" || hint="д/Н"
  if ! have_tty; then [[ "$def" == y ]]; return; fi
  while true; do
    printf '   %s?%s %s [%s]: ' "$C_C" "$C_0" "$1" "$hint" >"$TTY"
    local a; IFS= read -r a <"$TTY" || a=""
    a="${a,,}"; [[ -z "$a" ]] && a="$def"
    case "$a" in y|yes|д|да) return 0 ;; n|no|н|нет) return 1 ;; esac
  done
}

# ========================================================== валидация ===
valid_token()   { [[ "$1" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{30,}$ ]]; }
valid_admins()  { [[ "$1" =~ ^[0-9]+(,[0-9]+)*$ ]]; }
valid_int()     { [[ "$1" =~ ^[0-9]+$ ]]; }
valid_bool()    { [[ "$1" == 0 || "$1" == 1 ]]; }
valid_port()    { valid_int "$1" && (( $1 >= 1 && $1 <= 65535 )); }
valid_days()    { [[ "$1" =~ ^[0-9]+(\.[0-9]+)?$ ]]; }
is_ip()         { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
valid_host()    { is_ip "$1" || [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }
valid_name()    { [[ -n "$1" && "$1" != *$'\n'* && ${#1} -le 40 ]]; }

validate() {   # validate VAR value
  case "$1" in
    BOT_TOKEN) valid_token "$2" ;;
    ADMIN_IDS) valid_admins "$2" ;;
    VPN_HOST) valid_host "$2" ;;
    SERVER_NAME) valid_name "$2" ;;
    MAX_DEVICES|BACKUP_KEEP) valid_int "$2" ;;
    CUSTOM_EMOJI|HWID_REQUIRED) valid_bool "$2" ;;
    SUB_PORT) valid_port "$2" ;;
    BACKUP_EVERY_DAYS) valid_days "$2" ;;
    *) return 0 ;;
  esac
}

# ============================================================ .env ===
env_get() {   # env_get FILE VAR
  [[ -f "$1" ]] || return 0
  sed -n "s/^[[:space:]]*$2=//p" "$1" | tail -n1
}

# Записать .env на основе .env.example: комментарии сохраняются, значения подставляются,
# закомментированные строки "# VAR=..." раскомментируются, если значение задано.
write_env() {   # write_env EXAMPLE OUT
  local example="$1" out="$2" tmp line var seen=" "
  tmp="$(mktemp)"
  if [[ -f "$example" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" =~ ^[[:space:]]*#?[[:space:]]*([A-Z][A-Z0-9_]*)= ]]; then
        var="${BASH_REMATCH[1]}"
        if [[ -n "${VALUES[$var]+x}" && "$seen" != *" $var "* ]]; then
          printf '%s=%s\n' "$var" "${VALUES[$var]}" >>"$tmp"
          seen+="$var "
          continue
        fi
      fi
      printf '%s\n' "$line" >>"$tmp"
    done <"$example"
  fi
  for var in "${!VALUES[@]}"; do
    [[ "$seen" == *" $var "* ]] || printf '%s=%s\n' "$var" "${VALUES[$var]}" >>"$tmp"
  done
  install -m 600 "$tmp" "$out"
  rm -f "$tmp"
}

# =========================================================== сеть ===
public_ip() {
  local ip
  for u in https://api.ipify.org https://ifconfig.me https://icanhazip.com; do
    ip="$(curl -fsS -4 --max-time 6 "$u" 2>/dev/null | tr -d '[:space:]' || true)"
    is_ip "$ip" && { printf '%s' "$ip"; return; }
  done
}

check_token() {   # печатает username бота или пусто
  curl -fsS --max-time 10 "https://api.telegram.org/bot$1/getMe" 2>/dev/null \
    | sed -n 's/.*"username":"\([^"]*\)".*/\1/p'
}

check_domain() {   # check_domain HOST SERVER_IP
  local host="$1" sip="$2" resolved
  is_ip "$host" && return 0
  command -v dig >/dev/null || return 0
  resolved="$(dig +short A "$host" @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | tr '\n' ' ' || true)"
  if [[ -z "$resolved" ]]; then
    warn "Домен $host пока не резолвится (dig @8.8.8.8). Создайте A-запись на ${sip:-IP сервера}."
  elif [[ -n "$sip" && " $resolved" != *" $sip "* ]]; then
    warn "A-запись $host → ${resolved% } , а IP сервера — $sip. Проверьте DNS."
  else
    ok "Домен $host → ${resolved% }"
  fi
}

# ======================================================== система ===
need_root() {
  if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null || die "Запустите от root."
    [[ -f "$0" ]] || die "Запустите от root: sudo bash deploy.sh"
    exec sudo -E bash "$0" "$@"
  fi
}

detect_os() {
  [[ -f /etc/os-release ]] && . /etc/os-release
  case "${ID:-}${ID_LIKE:-}" in
    *debian*|*ubuntu*) ok "Система: ${PRETTY_NAME:-$ID}" ;;
    *) warn "Система ${PRETTY_NAME:-неизвестна} не проверялась — продолжаю как для Debian/Ubuntu." ;;
  esac
}

apt_install() {
  command -v apt-get >/dev/null || die "Нет apt-get — установите вручную: $*"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
}

install_packages() {
  local missing=()
  command -v git >/dev/null || missing+=(git)
  command -v curl >/dev/null || missing+=(curl)
  command -v dig >/dev/null || missing+=(dnsutils)
  command -v ss >/dev/null || missing+=(iproute2)
  if ((${#missing[@]})); then
    info "Ставлю: ${missing[*]}"
    apt_install "${missing[@]}"
  fi
  ok "git, curl, dig на месте"
}

amnezia_present() {
  command -v docker >/dev/null && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q '^amnezia-'
}

install_docker() {
  if command -v docker >/dev/null; then
    ok "Docker уже установлен: $(docker --version 2>/dev/null)"
    amnezia_present && info "Найдены контейнеры Amnezia — Docker не переустанавливаю и не обновляю."
  else
    info "Docker не найден — ставлю официальным скриптом get.docker.com"
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker >/dev/null 2>&1 || true
    ok "Docker установлен"
  fi
  if ! docker compose version >/dev/null 2>&1; then
    info "Ставлю плагин docker compose"
    apt_install docker-compose-plugin 2>/dev/null || apt_install docker-compose-v2 \
      || die "Не удалось поставить docker compose: https://docs.docker.com/compose/install/linux/"
  fi
  ok "$(docker compose version)"
}

fetch_repo() {
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    info "Обновляю код в $INSTALL_DIR"
    git -C "$INSTALL_DIR" fetch -q origin "$BRANCH"
    git -C "$INSTALL_DIR" checkout -q "$BRANCH"
    if ! git -C "$INSTALL_DIR" pull -q --ff-only origin "$BRANCH"; then
      # A new cascade must never initialize from stale code; ordinary updates keep working.
      [[ "${mode:-}" != cascade ]] \
        || die "Код не обновлён. Проверь локальные изменения и связь с GitHub; установка остановлена."
      warn "git pull не прошёл (локальные изменения?) — продолжаю с текущим кодом"
    fi
  elif [[ -e "$INSTALL_DIR" && -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]]; then
    die "$INSTALL_DIR уже существует и это не git-репозиторий. Укажите другой INSTALL_DIR."
  else
    info "Клонирую $REPO_URL → $INSTALL_DIR"
    git clone -q -b "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
  fi
  mkdir -p "$INSTALL_DIR/data"
  ok "Код: $(git -C "$INSTALL_DIR" log -1 --format='%h %s')"
}

# ======================================================= настройка ===
# Значение переменной: окружение > текущий .env > значение по умолчанию.
initial_value() {   # initial_value VAR ENVFILE
  local v="${!1:-}"
  [[ -z "$v" ]] && v="$(env_get "$2" "$1")"
  [[ -z "$v" ]] && v="${DEFAULTS[$1]:-}"
  printf '%s' "$v"
}

prompt_var() {   # prompt_var VAR "Вопрос" default [secret]
  local var="$1" q="$2" def="$3" secret="${4:-}"
  while true; do
    if [[ -n "$secret" ]]; then ask_secret "$q" "$def"; else ask "$q" "$def"; fi
    if validate "$var" "$REPLY"; then VALUES[$var]="$REPLY"; return; fi
    if ! have_tty; then
      [[ -z "$secret" ]] || die "$var: неверное или пустое секретное значение."
      die "$var: неверное или пустое значение «$REPLY»"
    fi
    warn "Неверное значение, попробуйте ещё раз."
  done
}

configure() {
  local envf="$INSTALL_DIR/.env" sip uname
  step "Настройка .env"
  sip="$(public_ip || true)"
  [[ -n "$sip" ]] && info "Внешний IP сервера: $sip"

  info "Токен бота — у @BotFather (/newbot)."
  prompt_var BOT_TOKEN "BOT_TOKEN" "$(initial_value BOT_TOKEN "$envf")" secret
  uname="$(check_token "${VALUES[BOT_TOKEN]}" || true)"
  if [[ -n "$uname" ]]; then ok "Бот: @$uname"; BOT_USERNAME="$uname"
  else warn "Не удалось проверить токен через api.telegram.org (нет связи или неверный токен)."; fi

  info "Ваш Telegram ID — у @userinfobot. Несколько админов — через запятую."
  prompt_var ADMIN_IDS "ADMIN_IDS" "$(initial_value ADMIN_IDS "$envf")"

  info "Адрес сервера. Лучше домен (A-запись на IP сервера): при смене IP достаточно поменять DNS."
  local host_def; host_def="$(initial_value VPN_HOST "$envf")"; host_def="${host_def:-$sip}"
  prompt_var VPN_HOST "VPN_HOST (домен или IP)" "$host_def"
  if is_ip "${VALUES[VPN_HOST]}"; then
    warn "Указан IP: после смены IP конфиги придётся выдавать заново, Hysteria2 — только с самоподписанным сертификатом."
  else
    check_domain "${VALUES[VPN_HOST]}" "$sip"
  fi

  prompt_var SERVER_NAME "Имя сервера в приложениях" "$(initial_value SERVER_NAME "$envf")"
  prompt_var MAX_DEVICES "Лимит устройств на человека" "$(initial_value MAX_DEVICES "$envf")"
  info "Кастомные эмодзи работают, только если у владельца бота есть Telegram Premium (иначе бот сам переключится на обычные)."
  prompt_var CUSTOM_EMOJI "Кастомные эмодзи (1 — да, 0 — нет)" "$(initial_value CUSTOM_EMOJI "$envf")"
  prompt_var SUB_PORT "Порт сервера подписок (TCP)" "$(initial_value SUB_PORT "$envf")"
  prompt_var HWID_REQUIRED "Отдавать подписку только клиентам с HWID (1/0)" "$(initial_value HWID_REQUIRED "$envf")"
  prompt_var BACKUP_EVERY_DAYS "Полная копия админам раз в N дней (0 — выкл.)" "$(initial_value BACKUP_EVERY_DAYS "$envf")"
  prompt_var BACKUP_KEEP "Сколько копий хранить" "$(initial_value BACKUP_KEEP "$envf")"

  # прочие значения из текущего .env не теряем
  if [[ -f "$envf" ]]; then
    local line var
    while IFS= read -r line; do
      [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || continue
      var="${BASH_REMATCH[1]}"
      [[ -n "${VALUES[$var]+x}" ]] || VALUES[$var]="${BASH_REMATCH[2]}"
    done <"$envf"
    cp -p "$envf" "$envf.bak"
    info "Старый .env сохранён в .env.bak"
  fi
  write_env "$INSTALL_DIR/.env.example" "$envf"
  ok ".env записан (права 600)"
}

# ========================================================= запуск ===
start_bot() {
  step "Сборка и запуск"
  (cd "$INSTALL_DIR" && docker compose up -d --build)
  info "Жду запуска…"
  local i
  for i in $(seq 1 30); do
    sleep 2
    if docker logs "$BOT_CONTAINER" 2>&1 | grep -qE "Start polling|Run polling|Протоколы:"; then break; fi
  done
  if [[ "$(docker inspect -f '{{.State.Running}}' "$BOT_CONTAINER" 2>/dev/null)" == true ]]; then
    ok "Контейнер $BOT_CONTAINER работает"
  else
    warn "Контейнер $BOT_CONTAINER не запущен — смотрите логи ниже"
  fi
  printf '%s--- последние строки лога ---%s\n' "$C_C" "$C_0"
  docker logs --tail 20 "$BOT_CONTAINER" 2>&1 || true
}

summary() {
  local uname="${BOT_USERNAME:-}" data
  data="$(env_get "$INSTALL_DIR/.env" DATA_DIR | tr -d '"')"; data="${data:-$INSTALL_DIR/data}"
  [[ -z "$uname" ]] && uname="$(check_token "$(env_get "$INSTALL_DIR/.env" BOT_TOKEN)" || true)"
  step "Готово"
  [[ -n "$uname" ]] && info "Откройте бота: ${C_BOLD}https://t.me/${uname}${C_0} и отправьте /start"
  cat <<EOF

   Состояние:   cd $INSTALL_DIR && docker compose ps
   Логи:        cd $INSTALL_DIR && docker compose logs -f
   Обновление:  sudo bash $INSTALL_DIR/deploy.sh --update
   Настройки:   sudo bash $INSTALL_DIR/deploy.sh --reconfigure
   Данные:      $data
                $INSTALL_DIR/.env (токен — никому не передавайте)
EOF
}

uninstall() {
  step "Удаление бота"
  info "VPN-контейнеры (amnezia-*, vpnbot-*) не трогаются — VPN продолжит работать."
  yes_no "Остановить и удалить контейнер $BOT_CONTAINER?" n || { info "Отменено."; exit 0; }
  if [[ -f "$INSTALL_DIR/docker-compose.yml" ]]; then
    (cd "$INSTALL_DIR" && docker compose down) || true
  fi
  docker rm -f "$BOT_CONTAINER" >/dev/null 2>&1 || true
  ok "Контейнер бота удалён"
  if [[ -d "$INSTALL_DIR" ]] && yes_no "Удалить и $INSTALL_DIR вместе с данными (база, копии, .env)?" n; then
    if yes_no "Точно? Это необратимо — сначала сохраните data/ и .env" n; then
      rm -rf "$INSTALL_DIR" && ok "$INSTALL_DIR удалён"
    fi
  else
    info "Данные остались в $INSTALL_DIR"
  fi
}

# ============================================================ main ===
cascade_private_path() {
  local path="$1"
  [[ "$path" =~ ^/[A-Za-z0-9_./-]+$ && "$path" != / && "$(realpath -m "$path")" == "$path" ]] \
    || die "CASCADE_PRIVATE_ROOT: нужен абсолютный простой путь без symlink."
  [[ "$path" != "$INSTALL_DIR" && "$path" != "$INSTALL_DIR/"* && "$INSTALL_DIR" != "$path/"* ]] \
    || die "Служебные секреты должны находиться вне репозитория и каталога данных."
}

cascade_preflight() {
  local marker="$INSTALL_DIR/data/cascade-bootstrap.json" resume=0 name labels private_hint
  [[ "$INSTALL_DIR" =~ ^/[A-Za-z0-9_./-]+$ && "$(realpath -m "$INSTALL_DIR")" == "$INSTALL_DIR" ]] \
    || die "INSTALL_DIR должен быть абсолютным путём без symlink; допустимы латинские буквы, цифры, _, -, / и точка."
  [[ "$(realpath -m "$INSTALL_DIR/data")" == "$INSTALL_DIR/data" ]] \
    || die "Каталог data не должен быть symlink."
  private_hint="${CASCADE_PRIVATE_ROOT:-/var/lib/amnezia-control/controller}"
  if [[ -f "$marker" && -f "$INSTALL_DIR/.env" && ! -L "$INSTALL_DIR/.env" ]]; then
    private_hint="$(env_get "$INSTALL_DIR/.env" CASCADE_PRIVATE_ROOT)"
  fi
  cascade_private_path "$private_hint"
  if [[ -e "$marker" ]]; then
    command -v python3 >/dev/null || die "Для проверки существующего мастера нужен python3."
    [[ -f "$marker" && ! -L "$marker" && ! -L "$INSTALL_DIR/.env" ]] \
      || die "Повреждено состояние мастера; существующая установка не изменена."
    python3 -c '
import json, pathlib, sys, uuid
p=pathlib.Path(sys.argv[1]); v=json.loads(p.read_text())
assert v.get("purpose")=="cascade-bootstrap" and v.get("version")==1
uuid.UUID(v["id"])
assert v.get("phase") in ("initializing","configuring","ready","active")
assert len(v["config_digest"])==64 and isinstance(v["controller_hostname"],str)
if v["phase"]=="active":
    assert (p.parent/"bot.db").is_file() and (p.parent.parent/".env").is_file()
' "$marker" >/dev/null 2>&1 || die "Это не незавершённый мастер каскада. Для работающего бота используй обновление или перенос."
    if [[ -f "$INSTALL_DIR/data/bot.db" ]]; then
      python3 -c '
import json, pathlib, sqlite3, sys
p=pathlib.Path(sys.argv[1]); v=json.loads(p.read_text())
with sqlite3.connect((p.parent/"bot.db").as_uri()+"?mode=ro",uri=True) as db:
    table=db.execute("SELECT 1 FROM sqlite_master WHERE name=\"cascade_run\"").fetchone()
    row=db.execute("SELECT id,config_digest FROM cascade_run WHERE singleton=1").fetchone() if table else None
    assert (row==(v["id"],v["config_digest"])) or (row is None and v["phase"]=="initializing")
' "$marker" >/dev/null 2>&1 || die "База не принадлежит незавершённому мастеру; установка остановлена."
    fi
    resume=1
  else
    [[ ! -L "$marker" ]] || die "Недопустимый symlink состояния мастера."
    [[ ! -e "$INSTALL_DIR/.env" && ! -L "$INSTALL_DIR/.env" \
       && ! -e "$INSTALL_DIR/data/bot.db" && ! -L "$INSTALL_DIR/data/bot.db" ]] \
      || die "Найдена существующая установка. --cascade не ставит поверх неё; для переезда используй migrate-import.sh."
    [[ ! -d "$INSTALL_DIR/data" || -z "$(ls -A "$INSTALL_DIR/data")" ]] \
      || die "Каталог data не пуст; нужна инвентаризация, данные не изменены."
    [[ ! -e "${CASCADE_PRIVATE_ROOT:-/var/lib/amnezia-control/controller}" \
       && ! -L "${CASCADE_PRIVATE_ROOT:-/var/lib/amnezia-control/controller}" ]] \
      || die "Каталог служебных секретов уже существует и не принадлежит этому мастеру."
  fi
  if command -v docker >/dev/null 2>&1; then
    docker info >/dev/null 2>&1 || die "Не удалось проверить Docker. Восстанови связь с демоном до установки."
    local containers
    containers="$(docker ps -a --format '{{.Names}}')" || die "Не удалось проверить контейнеры."
    while IFS= read -r name; do
      case "$name" in
        amnezia-bot|amnezia-awg|amnezia-awg2|vpnbot-xray|vpnbot-hysteria|ac-vless-a|ac-vless-b|ac-link-a|ac-link-b)
          [[ "$resume" == 1 ]] || die "Найден существующий VPN-контейнер $name. Автоматическая установка поверх запрещена."
          labels="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "amnezia-control.node"}}' "$name")" \
            || die "Не удалось проверить владельца контейнера $name."
          [[ "$labels" == "$INSTALL_DIR|"* || "$labels" == *'|local' ]] \
            || die "Контейнер $name не принадлежит подготовленной установке."
          ;;
      esac
    done <<<"$containers"
  fi
}

# ===================================================== мастер каскада ===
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
  VALUES[CASCADE_PRIVATE_ROOT]="${CASCADE_PRIVATE_ROOT:-/var/lib/amnezia-control/controller}"
  VALUES[SERVER_VAULT_HOST_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/credentials"
  VALUES[SERVER_VAULT_HOST_KEY_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/key"
  VALUES[NODE_TLS_BUNDLE_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/tls"
  VALUES[NODE_TLS_PASSWORD_DIR]="${VALUES[CASCADE_PRIVATE_ROOT]}/tls-password"
  VALUES[SERVER_VAULT_DIR]=/vault/credentials
  VALUES[SERVER_VAULT_KEY_FILE]=/vault/key/master.key
  VALUES[SERVER_TLS_DIR]=/tls/bundle
  VALUES[SERVER_TLS_PASSWORD_FILE]=/tls/password/key-password
  write_env /dev/null "$bootstrap_env"
  ok "Настройки подготовлены с правами 600. Секреты не показываются."
}

cascade_bootstrap_main() {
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
[[ "$REPLY" == ДА ]] || { info "Бот не включён. Для продолжения повтори deploy.sh и выбери продолжение установки."; exit 0; }
extra_mounts+=(--cap-add NET_ADMIN --env BOT_EGRESS_MARK=44050 \
  --env BOT_EGRESS_READY_FILE=/egress/bot-egress-ready.json \
  --volume /var/lib/amnezia-control/node/bot-egress-ready.json:/egress/bot-egress-ready.json:ro)
run_cli activate --environment /bootstrap-install/.env --confirmed
"${compose[@]}" up -d --no-build bot worker node-controller
ok "Бот включён. Отправь /start и открой админку."
info "Код: $INSTALL_DIR; данные: $INSTALL_DIR/data; служебные секреты: $private_root."
trap - EXIT
}

# Earlier releases selected layered Compose files in .env. Rewrite such a file
# once for the single docker-compose.yml, keeping the modes those files implied.
normalize_env() {
  local envf="$INSTALL_DIR/.env" files data tmp
  [[ -f "$envf" ]] || return 0
  files="$(env_get "$envf" COMPOSE_FILE | tr -d '"')"
  data="$(env_get "$envf" MIGRATION_DATA_DIR | tr -d '"')"
  if [[ -n "$files$data" ]]; then
    step "Перевод .env на единый docker-compose.yml"
    cp -p "$envf" "$envf.bak"
    tmp="$(mktemp)"
    grep -vE '^[[:space:]]*(COMPOSE_FILE|MIGRATION_DATA_DIR)=' "$envf" >"$tmp" || true
    [[ -z "$data" ]] || printf 'DATA_DIR="%s"\n' "$data" >>"$tmp"
    if [[ ":$files:" == *":docker-compose.egress.yml:"* && -z "$(env_get "$envf" BOT_EGRESS_MARK)" ]]; then
      printf 'BOT_EGRESS_MARK="44050"\n' >>"$tmp"
    fi
    if [[ ":$files:" == *":docker-compose.transfer.yml:"* ]]; then
      # The transfer overlay defaulted to standby when these were unset.
      [[ -n "$(env_get "$envf" CONTROLLER_STANDBY)" ]] || printf 'CONTROLLER_STANDBY="1"\n' >>"$tmp"
      [[ -n "$(env_get "$envf" SUB_LISTEN)" ]] || printf 'SUB_LISTEN="127.0.0.1"\n' >>"$tmp"
    fi
    install -m 600 "$tmp" "$envf"
    rm -f "$tmp"
    ok "Готово; прежний .env сохранён в .env.bak"
  fi
  [[ -n "$(env_get "$envf" SERVER_VAULT_HOST_DIR)" && -n "$(env_get "$envf" NODE_TLS_BUNDLE_DIR)" ]] \
    || die "Это установка старого бота без каскада. Поставь каскад на новом VPS (deploy.sh --cascade) и перенеси данные через админку: «Резервные копии» → восстановление full-копии."
}

stage_controller() {
  local package="$1" state="${STATE_ROOT:-/var/lib/amnezia-control}" work destination private envf="$INSTALL_DIR/.env" tmp
  private="$state/controller"
  [[ -f "$package" && ! -L "$package" ]] || die "Нет обычного файла пакета: $package"
  package="$(realpath "$package")"
  [[ ! -e "$private" && ! -L "$private" ]] || die "$private уже существует; поверх чужих секретов не устанавливаю."
  [[ ! -d "$INSTALL_DIR/data" || -z "$(ls -A "$INSTALL_DIR/data")" ]] || die "$INSTALL_DIR/data не пуст; данные не изменены."
  # The parent also holds the service account home; sshd must traverse it.
  [[ -d "$state" ]] || install -d -m 755 "$state"
  work="$state/transfer"
  install -d -m 700 "$work"
  destination="$work/standby-$(date -u +%Y%m%dT%H%M%SZ)"
  [[ ! -e "$destination" ]] || die "Каталог назначения уже существует"
  step "Проверка зашифрованного пакета и подготовка standby"
  (cd "$INSTALL_DIR" && docker build -t amnezia-control:local .)
  docker run --rm -it --mount "type=bind,src=$package,dst=/migration-package.acm,readonly" \
    --mount "type=bind,src=$work,dst=$work" amnezia-control:local \
    python -m app.migrate_controller prepare /migration-package.acm --destination "$destination"
  [[ ! -e "$envf" ]] || die "Во время подготовки появился .env; существующую установку не перезаписываю"
  # Standard layout: data next to the code (it is what backups contain), secrets in /var/lib.
  rmdir "$INSTALL_DIR/data" 2>/dev/null || true
  mv "$destination/data" "$INSTALL_DIR/data"
  mv "$destination/private" "$private"
  tmp="$(mktemp)"
  grep -vE '^(DATA_DIR|SERVER_VAULT_HOST_DIR|SERVER_VAULT_HOST_KEY_DIR|NODE_TLS_BUNDLE_DIR|NODE_TLS_PASSWORD_DIR)=' \
    "$destination/controller.env.standby" >"$tmp" || true
  printf '%s="%s"\n' SERVER_VAULT_HOST_DIR "$private/credentials" SERVER_VAULT_HOST_KEY_DIR "$private/key" \
    NODE_TLS_BUNDLE_DIR "$private/tls" NODE_TLS_PASSWORD_DIR "$private/tls-password" >>"$tmp"
  install -m 600 "$tmp" "$envf"
  rm -f "$tmp" "$destination/controller.env.standby"
  (cd "$INSTALL_DIR" && docker compose up -d --build bot worker node-controller)
  step "Standby запущен; Telegram polling выключен"
  info "Данные: $INSTALL_DIR/data; служебные секреты: $private."
  info "Для локальной подготовки выполни в каталоге $INSTALL_DIR:"
  info "docker compose exec worker python -m app.manage migration-wizard --address НОВЫЙ_РОССИЙСКИЙ_IP --password"
  info "Мастер предложит проверку SSH-отпечатка и покажет прогресс. Для ключа вместо --password укажи --key-file /путь/в/контейнере."
  info "Старый VPS и DNS пока не меняй. После тестов нужен отдельный финальный снимок и переход."
}

# ============================================================ меню ===
# choose "Заголовок" "пункт 1" "пункт 2" ... → номер в REPLY (0 — выход)
choose() {
  local title="$1" i; shift
  printf '\n%s%s%s\n' "$C_BOLD" "$title" "$C_0" >"$TTY"
  i=1
  for item in "$@"; do printf '   %s%d)%s %s\n' "$C_C" "$i" "$C_0" "$item" >"$TTY"; i=$((i + 1)); done
  printf '   %s0)%s Выход\n' "$C_C" "$C_0" >"$TTY"
  while true; do
    ask "Выбери пункт" ""
    [[ "$REPLY" =~ ^[0-9]+$ ]] && (( REPLY <= $# )) && return 0
    warn "Введи номер из списка."
  done
}

installed() { [[ -f "$INSTALL_DIR/.env" && ! -f "$INSTALL_DIR/data/cascade-bootstrap.json" ]]; }

bot_cli() {   # bot_cli ARGS... — команда внутри работающего контейнера бота
  docker container inspect -f '{{.State.Running}}' "$BOT_CONTAINER" 2>/dev/null | grep -qx true \
    || die "Контейнер $BOT_CONTAINER не запущен. Выбери «Обновить», чтобы поднять службы."
  docker exec "$BOT_CONTAINER" python -W ignore -m app.control_cli "$@"
}

show_status() {
  local envf="$INSTALL_DIR/.env" sip host
  step "Состояние"
  (cd "$INSTALL_DIR" && docker compose ps --format 'table {{.Service}}\t{{.Status}}') || true
  docker ps --format '{{.Names}}\t{{.Status}}' | grep -E '^(amnezia-awg2|vpnbot-xray|vpnbot-hysteria|ac-vless-a|ac-vless-b)\b' \
    | sed 's/^/   /' || true
  printf '\n'
  bot_cli status | sed 's/^/   /' || true
  sip="$(public_ip || true)"
  printf '\n'; [[ -z "$sip" ]] || info "Внешний IP: $sip"
  for host in "$(env_get "$envf" VPN_HOST | tr -d '"')" "$(env_get "$envf" SUB_HOST | tr -d '"')"; do
    [[ -n "$host" ]] && check_domain "$host" "$sip"
  done | sort -u
  info "Код: $(git -C "$INSTALL_DIR" log -1 --format='%h %s' 2>/dev/null)"
  info "Свободно на диске: $(df -h --output=avail "$INSTALL_DIR" | tail -1 | tr -d ' ')"
}

make_backup() {
  local send="${1:-}" result path data
  step "Полная копия"
  info "В копию входят база, протоколы и .env без токена. Секреты каскада не входят — для переезда есть перенос."
  result="$(bot_cli backup ${send:+--send})" || die "Копию сделать не удалось."
  path="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["path"])' "$result")"
  data="$(env_get "$INSTALL_DIR/.env" DATA_DIR | tr -d '"')"; data="${data:-$INSTALL_DIR/data}"
  ok "Копия: $data/${path#/data/}"
  [[ -z "$send" ]] || ok "Отправлено админам: $(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("sent", 0))' "$result")"
}

show_logs() {
  choose "Журналы" "Бот" "Фоновые задачи (worker)" "Связь с зарубежным сервером (node-controller)"
  case "$REPLY" in
    1) (cd "$INSTALL_DIR" && docker compose logs --tail 80 bot) ;;
    2) (cd "$INSTALL_DIR" && docker compose logs --tail 80 worker) ;;
    3) (cd "$INSTALL_DIR" && docker compose logs --tail 80 node-controller) ;;
  esac
}

migration_help() {
  step "Перенос на другой российский сервер"
  info "Сейчас перенос идёт в несколько команд; автоматический перенос из этого меню — в работе."
  info "Подробно: $INSTALL_DIR/docs/migration.md"
  if yes_no "Создать черновой зашифрованный пакет переноса сейчас? Бот продолжит работать" n; then
    bash "$INSTALL_DIR/migrate-export.sh" --include-bot-token
  fi
}

run_menu() {
  local self="$1"
  if installed; then
    while true; do
      choose "Что сделать?" "Обновить бота" "Состояние" "Настройки (токен, админы, лимиты)" \
        "Резервная копия" "Журналы" "Перенос на другой сервер" "Удалить бота с этого сервера"
      case "$REPLY" in
        0) return 0 ;;
        1) exec bash "$self" --update ;;
        2) show_status ;;
        3) exec bash "$self" --reconfigure ;;
        4) choose "Резервная копия" "Сохранить на сервере" "Сохранить и отправить админам в Telegram"
           case "$REPLY" in 1) make_backup ;; 2) make_backup send ;; esac ;;
        5) show_logs ;;
        6) migration_help ;;
        7) uninstall; return 0 ;;
      esac
    done
  elif [[ -f "$INSTALL_DIR/data/cascade-bootstrap.json" ]]; then
    choose "Найдена незавершённая установка каскада" "Продолжить установку"
    [[ "$REPLY" == 1 ]] && exec bash "$self" --cascade
  else
    choose "На этом сервере бота нет. Что сделать?" \
      "Установить новый каскад (этот сервер + зарубежный)" \
      "Принять перенос бота с другого сервера (пакет .acm)"
    case "$REPLY" in
      1) exec bash "$self" --cascade ;;
      2) ask "Путь к пакету .acm" ""; exec bash "$self" --stage-controller "$REPLY" ;;
    esac
  fi
}

main() {
  local mode="" package=""
  case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    --update) mode=update ;;
    --reconfigure) mode=reconfigure ;;
    --uninstall) mode=uninstall ;;
    --stage-controller) mode=stage; package="${2:-}" ;;
    --cascade) mode=cascade; [[ "$#" == 1 ]] || die "У --cascade нет дополнительных аргументов." ;;
    "") ;;
    *) usage; die "Неизвестный параметр: $1" ;;
  esac
  need_root "$@"
  if [[ -z "$mode" ]]; then
    if have_tty; then
      printf '%s%sКонтроллер каскада amnezia-control%s\n' "$C_BOLD" "$C_C" "$C_0"
      run_menu "$(realpath "$0")"
      return
    fi
    # Without a terminal: a new host gets the cascade wizard, an installed one is updated.
    if installed; then mode=update; else mode=cascade; fi
  fi
  [[ "$mode" != cascade ]] || cascade_preflight
  if [[ "$mode" == stage ]]; then
    [[ -n "$package" && -f "$package" ]] || die "Укажи путь к зашифрованному пакету .acm"
    package="$(realpath "$package")"
    [[ ! -e "$INSTALL_DIR/.env" && ! -e "$INSTALL_DIR/data/bot.db" ]] || die "На этом хосте уже есть установка. Для переезда нужен новый каталог/чистый VPS; данные не изменены."
    if command -v docker >/dev/null 2>&1 && docker container inspect "$BOT_CONTAINER" >/dev/null 2>&1; then
      die "Найден существующий контейнер бота. Сначала нужна инвентаризация, установка поверх запрещена."
    fi
  fi

  [[ "${DEPLOY_REEXEC:-0}" == 1 ]] || printf '%s%sКонтроллер каскада amnezia-control%s\n' "$C_BOLD" "$C_C" "$C_0"
  [[ "$mode" == uninstall ]] && { uninstall; exit 0; }

  if [[ "${DEPLOY_REEXEC:-0}" != 1 ]]; then
    step "Система"
    detect_os
    install_packages
    install_docker

    step "Код бота"
    fetch_repo
    # Continue with the script from the code just fetched, not the copy already running.
    if [[ -f "$INSTALL_DIR/deploy.sh" && "$(sha256sum "$INSTALL_DIR/deploy.sh" | cut -d' ' -f1)" != "$SELF_HASH" ]]; then
      local args=("--$mode"); [[ "$mode" != stage ]] || args=(--stage-controller "$package")
      exec env DEPLOY_REEXEC=1 bash "$INSTALL_DIR/deploy.sh" "${args[@]}"
    fi
  fi
  [[ "$mode" != cascade ]] || { cascade_bootstrap_main; return; }
  [[ "$mode" != stage ]] || { stage_controller "$package"; return; }

  local envf="$INSTALL_DIR/.env"
  [[ -f "$envf" ]] || die "Нет $envf — для новой установки запусти deploy.sh и выбери установку каскада"
  normalize_env
  if [[ "$mode" == update ]]; then
    NONINTERACTIVE=1
  else
    configure
  fi
  start_bot
  summary
}

if [[ "${DEPLOY_LIB_ONLY:-0}" != 1 ]]; then
  { main "$@"; exit $?; }
fi

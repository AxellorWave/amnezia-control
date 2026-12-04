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
  bash deploy.sh --migrate      перенести бота на другой российский сервер (запускать на старом)
  bash deploy.sh --update-executor  обновить служебный исполнитель на серверах (после обновлений кода узлов)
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
  local v
  v="$(sed -n "s/^[[:space:]]*$2=//p" "$1" | tail -n1)"
  # Controller migration writes KEY="value" (Compose accepts both forms): drop the quotes.
  if [[ ${#v} -ge 2 && "${v:0:1}" == '"' && "${v: -1}" == '"' ]]; then
    v="${v:1:${#v}-2}"; v="${v//\\\"/\"}"; v="${v//\\\\/\\}"
  elif [[ ${#v} -ge 2 && "${v:0:1}" == "'" && "${v: -1}" == "'" ]]; then
    v="${v:1:${#v}-2}"
  fi
  printf '%s' "$v"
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
  # The default route's source first: web checks may leave through the foreign
  # exit when the server policy sends their addresses there.
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)"
  if is_ip "$ip" && ! [[ "$ip" =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.) ]]; then
    printf '%s' "$ip"; return
  fi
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
  sync_foreign_alerts
  sync_host_tuning
}

# Зарубежный сервер сам пишет админам, если оба канала легли (только отправка, без polling).
sync_foreign_alerts() {
  [[ -n "$(env_get "$INSTALL_DIR/.env" SERVER_VAULT_HOST_DIR)" ]] || return 0
  local out
  if out="$(manage_cli foreign-alerts 2>&1)"; then
    ok "Уведомления с зарубежного сервера настроены"
  elif [[ "$out" == *node_update_required* ]]; then
    info "Чтобы зарубежный сервер сам сообщал о падении обоих каналов, обнови его исполнитель:"
    info "sudo bash $INSTALL_DIR/deploy.sh --update-executor (ответь «да» на вопрос о зарубежном сервере)."
  elif [[ "$out" != *no_managed_foreign_node* ]]; then
    warn "Уведомления с зарубежного сервера не настроены: $(printf '%s' "$out" | tail -1)"
  fi
  return 0
}

# BBR, fq и большие буферы сокетов на обоих серверах: быстрее TCP через границу.
sync_host_tuning() {
  [[ -n "$(env_get "$INSTALL_DIR/.env" SERVER_VAULT_HOST_DIR)" ]] || return 0
  local out side state name
  out="$(manage_cli host-tuning 2>&1)" || { warn "Настройка сети не выполнена: $(printf '%s' "$out" | tail -1)"; return 0; }
  for side in local foreign; do
    state="$(printf '%s\n' "$out" | python3 -c 'import json,sys
side = sys.argv[1]
for line in reversed(sys.stdin.read().splitlines()):
    try: data = json.loads(line)[side]
    except (ValueError, KeyError, TypeError): continue
    print(data.get("congestion") or "error:" + str(data.get("error"))); break' "$side" 2>/dev/null || true)"
    [[ "$side" == local ]] && name="этом сервере" || name="зарубежном сервере"
    case "$state" in
      bbr) ok "Сеть на $name настроена (BBR)" ;;
      error:no_managed_foreign_node|"") ;;
      error:node_update_required) info "Чтобы настроить сеть на $name, обнови исполнитель: sudo bash $INSTALL_DIR/deploy.sh --update-executor" ;;
      error:*) warn "Сеть на $name не настроена: ${state#error:}" ;;
      *) info "Сеть на $name настроена, но ядро без BBR (сейчас $state)" ;;
    esac
  done
  return 0
}

# Каналы, настроенные до Hysteria2: один раз переписать оба конца, чтобы UDP шёл через QUIC.
sync_udp_links() {
  local cfg=/var/lib/amnezia-control/node/vless/link_a/config.json out
  [[ -f "$cfg" ]] || return 0
  grep -q '"udp-path"' "$cfg" && return 0
  info "Каналы до зарубежного сервера можно перевести на UDP через Hysteria2: звонки, игры и QUIC"
  info "перестанут ждать потерянные TCP-пакеты. Нужен открытый UDP-порт каналов (обычно 443/UDP)"
  info "на LINK-адресах зарубежного сервера; если UDP закрыт, бот сам оставит UDP внутри VLESS."
  info "Оба конца каналов перезапустятся: текущие соединения прервутся на несколько секунд."
  if ! yes_no "Перенастроить каналы сейчас?" n; then
    info "Позже: sudo bash $INSTALL_DIR/deploy.sh --update-executor и ответ «да» на этот вопрос."
    return 0
  fi
  if out="$(manage_cli service-links-refresh 2>&1)"; then
    ok "Каналы перенастроены; путь UDP виден в «Состоянии» и в боте: Серверы → Германия → Каналы и UDP"
  else
    warn "Каналы не перенастроены: $(printf '%s' "$out" | tail -1). Прежняя связь сохранена."
  fi
  return 0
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
  step "Остановка бота"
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
      || die "Найдена существующая установка. --cascade не ставит поверх неё; для переезда запусти deploy.sh на старом сервере и выбери «Перенос на другой сервер»."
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
if [[ "$bootstrap_phase" != active ]] && yes_no "Восстановить пользователей из полной копии (файл .tar.gz на этом сервере)?" n; then
  while :; do
    ask "Путь к файлу копии" ""
    if [[ -f "$REPLY" ]]; then
      "${compose[@]}" run --rm --no-deps --volume "$(realpath -- "$REPLY"):/restore/archive.tar.gz:ro" bot \
        python -m app.control_cli restore /restore/archive.tar.gz && break
    else
      warn "Нет файла $REPLY."
    fi
    yes_no "Попробовать другой файл?" y || { info "Копию можно будет загрузить в бота после запуска."; break; }
  done
fi
step "Проверка перед включением бота"
info "VPN и подписочный домен должны указывать A-записями на российский VPS."
info "AAAA — запись IPv6. Пользовательский IPv6 блокируется; несовместимую AAAA не публикуй."
info "CDN proxy для VPN и управляющего порта не включай. Проверь firewall хостера."
info "Клиентские протоколы и сертификат HTTPS для подписок настраиваются отдельно в админке после запуска бота."
info "Полную копию можно восстановить и позже через админку; переезд с другого сервера запускается на старом сервере из меню deploy.sh."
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
sync_foreign_alerts
sync_host_tuning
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
  # Unattended transfer: the source server supplies a random one-time password file.
  local tty_args=(-it)
  [[ -z "${PACKAGE_PASSWORD_FILE:-}" ]] || tty_args=()
  docker run --rm "${tty_args[@]}" --mount "type=bind,src=$package,dst=/migration-package.acm,readonly" \
    --mount "type=bind,src=$work,dst=$work" ${PACKAGE_PASSWORD_FILE:+--mount "type=bind,src=$PACKAGE_PASSWORD_FILE,dst=/package.pass,readonly"} \
    amnezia-control:local python -m app.migrate_controller prepare /migration-package.acm --destination "$destination" \
    ${PACKAGE_PASSWORD_FILE:+--password-file /package.pass}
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
  [[ -z "${PACKAGE_PASSWORD_FILE:-}" ]] || return 0
  info "Для локальной подготовки выполни в каталоге $INSTALL_DIR:"
  info "docker compose exec worker python -m app.manage migration-wizard --address НОВЫЙ_РОССИЙСКИЙ_IP --password"
  info "Мастер предложит проверку SSH-отпечатка и покажет прогресс. Для ключа вместо --password укажи --key-file /путь/в/контейнере."
  info "Старый VPS и DNS пока не меняй. После тестов нужен отдельный финальный снимок и переход."
}

# ========================================================= перенос ===
# Перенос контроллера ведёт старый сервер: он ставит новый по SSH, передаёт
# зашифрованные пакеты и переключает. Этапы на обеих сторонах — `--handoff`.
TRANSFER_DIR="${TRANSFER_DIR:-/root/amnezia-controller-transfer}"
HANDOFF_MOUNTS=()
MIG_SSH=()
MIG_FINGERPRINTS=()

compose_cli() { docker compose --project-directory "$INSTALL_DIR" --env-file "$INSTALL_DIR/.env" "$@"; }

handoff_cli() {
  compose_cli run --rm --no-deps --volume /var/run/docker.sock:/var/run/docker.sock \
    --volume "$INSTALL_DIR:/handoff-install" --volume "${TRANSFER_DIR:?}:/transfer" "${HANDOFF_MOUNTS[@]}" \
    worker python -m app.migrate_controller "$@"
}

json_field() {   # json_field KEY < output — поле из последней JSON-строки вывода
  python3 -c 'import json,sys
for line in reversed(sys.stdin.read().splitlines()):
    try:
        print(json.loads(line)[sys.argv[1]]); break
    except (ValueError, KeyError, TypeError):
        pass' "$1"
}

# Один этап переноса без вопросов: подтверждения собирает ведущий сервер.
handoff_step() {
  local op="$1" out confirmation pass=(--password-file /transfer/package.pass)
  [[ -f "$INSTALL_DIR/.env" ]] || die "Нет установки в $INSTALL_DIR."
  install -d -m 700 "${TRANSFER_DIR:?}"
  case "$op" in
    export-draft)
      compose_cli build worker >/dev/null
      handoff_cli export /transfer/draft.acm --include-bot-token "${pass[@]}" ;;
    prepare)
      compose_cli build bot worker node-controller >/dev/null
      handoff_cli prepare-handoff --output /transfer/target-ready.json ;;
    freeze-export)
      compose_cli build bot worker node-controller >/dev/null
      handoff_cli freeze --target-receipt /transfer/target-ready.json
      compose_cli stop bot worker node-controller
      handoff_cli freeze-proof --output /transfer/source-frozen.json
      handoff_cli export /transfer/final.acm --final --include-bot-token "${pass[@]}" ;;
    apply)
      out="$(handoff_cli inspect /transfer/final.acm "${pass[@]}")"
      confirmation="$(printf '%s\n' "$out" | json_field confirmation)"
      [[ "$confirmation" =~ ^[0-9a-f]{16}$ ]] || die "Финальный пакет не прошёл проверку."
      compose_cli stop bot worker node-controller
      handoff_cli apply-final /transfer/final.acm --confirmation "$confirmation" "${pass[@]}"
      compose_cli up -d --no-build bot worker node-controller ;;
    activate)
      HANDOFF_MOUNTS=(--cap-add NET_ADMIN --env BOT_EGRESS_MARK=44050
        --env BOT_EGRESS_READY_FILE=/egress/bot-egress-ready.json
        --volume /var/lib/amnezia-control/node/bot-egress-ready.json:/egress/bot-egress-ready.json:ro)
      handoff_cli activate --environment /handoff-install/.env --clients-tested
      compose_cli up -d --no-build bot worker node-controller ;;
    abort)
      compose_cli stop bot worker node-controller
      if [[ -f "${TRANSFER_DIR:?}/final.acm" ]]; then
        handoff_cli abort-target /transfer/final.acm --output /transfer/target-aborted.json "${pass[@]}"
      else
        handoff_cli abort-target /transfer/source-frozen.json --output /transfer/target-aborted.json --source-receipt
      fi ;;
    resume)
      compose_cli stop bot worker node-controller
      handoff_cli resume-source /transfer/target-aborted.json --environment /handoff-install/.env
      compose_cli up -d --no-build bot worker node-controller ;;
    status) handoff_cli status ;;
    *) die "Неизвестный этап переноса: $op" ;;
  esac
}

remote() { "${MIG_SSH[@]}" "$@"; }
remote_put() { remote "umask 077; cat > '$2'" <"$1"; }   # remote_put LOCAL REMOTE
remote_get() { remote "cat '$1'" >"$2"; }                 # remote_get REMOTE LOCAL

# Открыть одно проверенное SSH-соединение к новому серверу; дальше оно переиспользуется.
migration_connect() {
  local address="$1" port="$2" dir fingerprints key
  dir="${TRANSFER_DIR:?}/ssh"
  install -d -m 700 "$dir"
  ssh-keyscan -T 10 -p "$port" "$address" 2>/dev/null >"$dir/known_hosts" || true
  [[ -s "$dir/known_hosts" ]] || die "Новый сервер $address:$port не отвечает по SSH."
  fingerprints="$(ssh-keygen -lf "$dir/known_hosts" -E sha256 | awk '{print $2"  "$NF}' | sort -u)"
  step "Отпечаток SSH нового сервера"
  printf '%s\n' "$fingerprints" | sed 's/^/   /'
  info "Сверь его с консолью хостера нового сервера (или с выводом ssh-keygen -lf там)."
  yes_no "Отпечаток совпадает?" n || die "Перенос отменён до каких-либо изменений."
  mapfile -t MIG_FINGERPRINTS < <(printf '%s\n' "$fingerprints" | awk '{print $1}')
  MIG_SSH=(ssh -p "$port" -o UserKnownHostsFile="$dir/known_hosts" -o StrictHostKeyChecking=yes
    -o ControlMaster=auto -o ControlPath="$dir/cm-%C" -o ControlPersist=2h -o ServerAliveInterval=15
    -o ConnectTimeout=15)
  choose "Как входить на новый сервер под root?" "Пароль" "SSH-ключ с этого сервера"
  case "$REPLY" in
    1) command -v sshpass >/dev/null || apt_install sshpass
       ask_secret "Пароль root нового сервера" ""
       # The password only opens the shared control connection; later calls reuse it.
       SSHPASS="$REPLY" sshpass -e "${MIG_SSH[@]}" -o PreferredAuthentications=password,keyboard-interactive \
         -o PubkeyAuthentication=no "root@$address" true || die "Вход по паролю не удался."
       REPLY=""
       MIG_SSH+=("root@$address") ;;
    2) ask "Путь к приватному ключу" "/root/.ssh/id_ed25519"; key="$REPLY"
       [[ -f "$key" ]] || die "Нет файла $key."
       MIG_SSH+=(-i "$key" -o IdentitiesOnly=yes -o BatchMode=yes "root@$address")
       remote true || die "Вход по ключу не удался." ;;
    *) die "Перенос отменён." ;;
  esac
  ok "Соединение с новым сервером установлено"
}

dns_pending() {   # dns_pending IP HOST... — печатает хосты, которые ещё не указывают на IP
  local ip="$1" host resolver; shift
  for host in "$@"; do
    for resolver in 1.1.1.1 8.8.8.8; do
      dig +short A "$host" "@$resolver" 2>/dev/null | grep -qx "$ip" || { printf '%s\n' "$host"; break; }
    done
  done
}

wait_dns() {   # wait_dns NEW_IP HOST... — 1, если администратор отменил
  local ip="$1" pending answer; shift
  step "DNS"
  info "Поменяй у DNS-провайдера A-записи на ${C_BOLD}$ip${C_0}:"
  printf '%s\n' "$@" | sed 's/^/     /'
  info "AAAA-записи для них не нужны. Скрипт проверяет DNS сам каждые 15 секунд."
  info "Enter — проверить сейчас, «отмена» — вернуть работу старому серверу."
  while true; do
    pending="$(dns_pending "$ip" "$@")"
    [[ -n "$pending" ]] || { ok "Все записи указывают на $ip"; return 0; }
    info "Ещё не обновились: $(printf '%s' "$pending" | tr '\n' ' ')"
    answer=""
    IFS= read -r -t 15 answer <"$TTY" || true
    [[ "${answer,,}" != отмена ]] || return 1
  done
}

migration_rollback() {
  local own_ip="$1" tries=0
  step "Возврат работы старому серверу"
  remote "bash /opt/amnezia-bot/deploy.sh --handoff abort" \
    || die "Новый сервер не удалось отключить. Старый остаётся замороженным; ничего не включай вручную. Состояние: deploy.sh --handoff status на обоих."
  remote_get "${TRANSFER_DIR:?}/target-aborted.json" "${TRANSFER_DIR:?}/target-aborted.json"
  info "Если A-записи уже переводил — верни их на ${own_ip:-старый IP}; старый сервер проверит DNS перед включением."
  until handoff_step resume; do
    tries=$((tries + 1))
    ((tries < 20)) || die "Старый сервер не включился. Проверь DNS и повтори: deploy.sh --handoff resume"
    warn "Не получилось (скорее всего DNS ещё указывает на новый сервер). Повтор через 30 секунд…"
    sleep 30
  done
  ok "Старый сервер снова работает. Новый заблокирован для включения."
}

migration_hosts() {   # домены, которые должны указывать на контроллер
  local envf="$INSTALL_DIR/.env" value seen=" "
  for value in "$(env_get "$envf" VPN_HOST)" "$(env_get "$envf" SUB_HOST)" \
      "$(env_get "$envf" NODE_CONTROL_URL | sed -E 's#^"?https://([^:/"]+).*#\1#')"; do
    value="${value//\"/}"
    [[ -z "$value" || "$seen" == *" $value "* ]] && continue
    seen+="$value "
    printf '%s\n' "$value"
  done
}

migrate_push() {
  local address port own_ip fp prepared=0 fp_args="" hosts=()
  local t="${TRANSFER_DIR:?}"
  installed || die "На этом сервере нет установленного бота."
  [[ "$(env_get "$INSTALL_DIR/.env" CONTROLLER_STANDBY | tr -d '"')" != 1 ]] \
    || die "Этот сервер в режиме ожидания: переносить можно только работающий контроллер."
  step "Перенос бота на другой российский сервер"
  info "Новый сервер должен быть чистым: Ubuntu или Debian, вход под root. Зарубежный сервер не меняется,"
  info "пользователи и их конфиги остаются прежними. Бот будет недоступен несколько минут на переключение."
  while true; do ask "IP нового сервера" ""; is_ip "$REPLY" && break; warn "Нужен IPv4-адрес."; done
  address="$REPLY"
  own_ip="$(public_ip || true)"
  [[ "$address" != "$own_ip" ]] || die "Это IP текущего сервера."
  while true; do ask "SSH-порт нового сервера" "22"; valid_port "$REPLY" && break; done
  port="$REPLY"
  migration_connect "$address" "$port"
  [[ "$(remote 'test -e /opt/amnezia-bot/.env -o -e /var/lib/amnezia-control/controller && echo busy || echo free')" == free ]] \
    || die "На новом сервере уже есть установка бота. Нужен чистый сервер."

  step "1/5 Пакет с данными"
  install -d -m 700 "$t"
  rm -f "$t/draft.acm" "$t/final.acm" "$t/target-ready.json" "$t/source-frozen.json" "$t/target-aborted.json"
  (umask 077; head -c 48 /dev/urandom | base64 | tr -d '\n=+/' >"$t/package.pass")
  handoff_step export-draft >/dev/null
  ok "Зашифрованный пакет готов (одноразовый пароль, удаляется после переноса)"

  step "2/5 Установка на новый сервер"
  remote "install -d -m 700 $t"
  remote_put "$INSTALL_DIR/deploy.sh" "$t/deploy.sh"
  remote_put "$t/draft.acm" "$t/draft.acm"
  remote_put "$t/package.pass" "$t/package.pass"
  remote "INSTALL_DIR=/opt/amnezia-bot PACKAGE_PASSWORD_FILE=$t/package.pass NONINTERACTIVE=1 BRANCH=$BRANCH bash $t/deploy.sh --stage-controller $t/draft.acm" \
    || die "Установка на новом сервере не удалась. Старый сервер работает как прежде; новый можно переустановить."

  step "3/5 Каналы до зарубежного сервера и протоколы на новом сервере"
  for fp in "${MIG_FINGERPRINTS[@]}"; do fp_args+=" --trusted-fingerprint $fp"; done
  remote "set -e; umask 077; mkdir -p /root/.ssh; rm -f $t/setup-key $t/setup-key.pub
    ssh-keygen -q -t ed25519 -N '' -C amnezia-migration-temp -f $t/setup-key
    cat $t/setup-key.pub >> /root/.ssh/authorized_keys"
  remote "cd /opt/amnezia-bot && docker compose run --rm --no-deps -v $t/setup-key:/setup/key:ro worker python -m app.manage migration-wizard --address $address --port $port --username root --key-file /setup/key --approve-plan$fp_args" \
    && prepared=1
  # The temporary key only bootstrapped the local executor; remove it in any case.
  remote "sed -i '/ amnezia-migration-temp\$/d' /root/.ssh/authorized_keys; rm -f $t/setup-key $t/setup-key.pub" || true
  ((prepared)) || die "Подготовка нового сервера не завершилась. Старый сервер работает как прежде; перенос можно повторить на чистый сервер."
  ok "Новый сервер готов и ждёт переключения"

  step "4/5 Переключение"
  info "Сейчас старый бот остановится, данные синхронизируются на новый сервер, затем нужно будет поменять DNS."
  info "Клиенты VPN на старом сервере продолжат работать до смены DNS."
  ask "Начать переключение? Введи ДА" ""
  [[ "$REPLY" == ДА ]] || { info "Переключение не начато. Новый сервер остаётся в ожидании; повтори перенос позже."; return 0; }
  remote "bash /opt/amnezia-bot/deploy.sh --handoff prepare" >/dev/null
  remote_get "$t/target-ready.json" "$t/target-ready.json"
  if ! handoff_step freeze-export >/dev/null; then
    [[ -f "$t/source-frozen.json" ]] || die "Остановка старого бота не выполнена; он продолжает работу."
    remote_put "$t/source-frozen.json" "$t/source-frozen.json"
    migration_rollback "$own_ip"
    die "Финальный пакет не создан; работа возвращена старому серверу."
  fi
  remote_put "$t/final.acm" "$t/final.acm"
  if ! remote "bash /opt/amnezia-bot/deploy.sh --handoff apply" >/dev/null; then
    migration_rollback "$own_ip"
    die "Данные не применились на новом сервере; работа возвращена старому."
  fi
  ok "Данные перенесены на новый сервер"

  mapfile -t hosts < <(migration_hosts)
  wait_dns "$address" "${hosts[@]}" || { migration_rollback "$own_ip"; return 1; }

  step "5/5 Включение нового сервера"
  info "Проверяются каналы, EXIT, выход Telegram, DNS и свежий отчёт зарубежного сервера."
  until remote "bash /opt/amnezia-bot/deploy.sh --handoff activate"; do
    choose "Новый сервер не прошёл проверку перед включением" "Повторить проверку" "Вернуть работу старому серверу"
    case "$REPLY" in 1) sleep 10 ;; *) migration_rollback "$own_ip"; return 1 ;; esac
  done
  remote "rm -f $t/package.pass $t/draft.acm $t/final.acm $t/deploy.sh" || true
  rm -f "$t/package.pass" "$t/draft.acm" "$t/final.acm"
  step "Перенос завершён"
  ok "Бот работает на $address. Отправь ему /start."
  info "Этот сервер заморожен и сам не включится. Через несколько дней спокойной работы удали с него бота:"
  info "sudo bash $INSTALL_DIR/deploy.sh → «Удалить бота с этого сервера»."
}

# ======================================================== удаление ===
manage_cli() { compose_cli run --rm --no-deps "${MANAGE_MOUNTS[@]}" worker python -m app.manage "$@"; }
MANAGE_MOUNTS=()

purge_items() {   # печатает список из JSON предпросмотра
  python3 -c 'import json,sys
data = json.loads(sys.stdin.read().strip().splitlines()[-1])
names = {"unit": "служба", "nft_table": "таблица nftables", "iptables_rule": "правило iptables",
         "iptables_chain": "цепочка iptables", "ip_rule": "правило маршрутизации", "route_table": "таблица маршрутов",
         "container": "контейнер", "image": "образ", "file": "файл", "final": "служебный доступ"}
for item in data["items"]:
    print("   - %s: %s" % (names.get(item["kind"], item["kind"]), item["name"]))
for item in data.get("skipped", []):
    print("   ~ не наше, останется: %s" % item["name"])
print("TOKEN=" + data["token"])'
}

# Обновить исполнитель узла до текущей версии (нужно root-доступ один раз).
update_executor() {   # update_executor local|foreign [NODE_ID]
  local side="$1" node="${2:-}" key
  if [[ "$side" == local ]]; then
    # This host: a temporary root key, removed right after the update.
    install -d -m 700 "${TRANSFER_DIR:?}"
    key="${TRANSFER_DIR:?}/local-update-key"
    rm -f "$key" "$key.pub"
    ssh-keygen -q -t ed25519 -N '' -C amnezia-update-temp -f "$key"
    install -d -m 700 /root/.ssh
    cat "$key.pub" >>/root/.ssh/authorized_keys
    MANAGE_MOUNTS=(--volume "$key:/update/key:ro")
    # No stdin: the menu's next answers must stay for the script itself.
    manage_cli node-update local --key-file /update/key --approve-plan </dev/null || true
    sed -i '/ amnezia-update-temp$/d' /root/.ssh/authorized_keys
    rm -f "$key" "$key.pub"
    MANAGE_MOUNTS=()
  else
    info "Для обновления исполнителя на зарубежном сервере нужен вход под root один раз."
    choose "Как входить на зарубежный сервер?" "Пароль root" "SSH-ключ с этого сервера"
    case "$REPLY" in
      1) manage_cli node-update ${node:+"$node"} --password --approve-plan || true ;;
      2) ask "Путь к приватному ключу" "/root/.ssh/id_ed25519"; key="$REPLY"
         [[ -f "$key" ]] || { warn "Нет файла $key."; return 1; }
         MANAGE_MOUNTS=(--volume "$key:/update/key:ro")
         manage_cli node-update ${node:+"$node"} --key-file /update/key --approve-plan </dev/null || true
         MANAGE_MOUNTS=() ;;
      *) return 1 ;;
    esac
  fi
}

purge_side() {   # purge_side local|foreign [NODE_ID] — 0 удалено, 1 отменено/не удалось
  local side="$1" node="${2:-}" command="purge-$1" out list token attempt
  for attempt in 1 2; do
    out="$(manage_cli "$command" ${node:+"$node"} --preview 2>&1)" && break
    if [[ "$out" == *node_update_required* && "$attempt" == 1 ]]; then
      update_executor "$side" ${node:+"$node"} || return 1
      continue
    fi
    [[ "$out" != *no_managed_foreign_node* ]] || { info "Зарубежный сервер не подключён — пропускаю."; return 0; }
    warn "Предпросмотр не получен: $(printf '%s' "$out" | tail -1)"
    return 1
  done
  list="$(printf '%s\n' "$out" | purge_items)" || { warn "Не удалось прочитать предпросмотр."; return 1; }
  token="$(printf '%s\n' "$list" | sed -n 's/^TOKEN=//p')"
  printf '%s\n' "$list" | grep -v '^TOKEN='
  ask "Удалить перечисленное? Введи УДАЛИТЬ" ""
  [[ "$REPLY" == УДАЛИТЬ ]] || { info "Отменено."; return 1; }
  if manage_cli "$command" ${node:+"$node"} --confirm "$token"; then
    ok "Удалено"
  else
    warn "Удалено не всё; служебный доступ сохранён, можно повторить удаление."
    return 1
  fi
}

private_root() {   # каталог секретов каскада из .env
  local vault
  vault="$(env_get "$INSTALL_DIR/.env" SERVER_VAULT_HOST_DIR | tr -d '"')"
  [[ -n "$vault" ]] && dirname -- "$vault"
}

full_removal() {
  local private
  installed || die "Установка не найдена."
  step "Полное удаление проекта с этого сервера"
  warn "Будут удалены бот, база и копии на сервере, VPN-протоколы (у пользователей пропадёт доступ),"
  warn "каналы до зарубежного сервера, серверная маршрутизация и служебные секреты каскада."
  info "Docker и чужие контейнеры не удаляются."
  if yes_no "Сначала сделать полную копию и отправить админам в Telegram?" y; then
    make_backup send || yes_no "Копию сделать не удалось. Продолжить без неё?" n || return 0
  fi
  if yes_no "Удалить проект и с зарубежного сервера? Другие проекты там не трогаются" n; then
    step "Зарубежный сервер"
    purge_side foreign || yes_no "Продолжить удаление на этом сервере?" n || return 0
  fi
  step "Этот сервер"
  purge_side local || yes_no "Не всё удалено исполнителем. Всё равно удалить бота и данные?" n || return 0
  private="$(private_root || true)"
  compose_cli down --remove-orphans || true
  docker image rm amnezia-control:local amnezia-cascade-bootstrap:local >/dev/null 2>&1 || true
  if [[ -n "$private" && "$private" == /var/lib/amnezia-control/* && -d "$private" ]]; then
    rm -rf -- "${private:?}" && ok "Секреты каскада удалены: $private"
  elif [[ -n "$private" ]]; then
    warn "Секреты лежат в нестандартном каталоге $private — удали его вручную, если он больше не нужен."
  fi
  rm -rf -- "${TRANSFER_DIR:?}"
  rmdir /var/lib/amnezia-control 2>/dev/null || true
  [[ "$INSTALL_DIR" == /*/* ]] || die "Странный INSTALL_DIR=$INSTALL_DIR — каталог не удаляю."
  rm -rf -- "${INSTALL_DIR:?}" && ok "$INSTALL_DIR удалён"
  ok "Проект удалён с этого сервера."
}

# ================================================ замена зарубежного ===
WIZARD_MOUNTS=()
replace_cli() { compose_cli run --rm --no-deps "${WIZARD_MOUNTS[@]}" worker python -m app.cascade_wizard replace-foreign "$@"; }

replace_foreign() {
  local out old
  installed || die "Установка не найдена."
  step "Замена зарубежного сервера"
  info "Новый VPS готовится, пока работает прежний. Затем российский сервер перепривязывается к новому:"
  info "на несколько минут бот теряет связь с Telegram, пользователи — сайты из «зарубежного» списка."
  info "Пользователи, их конфиги и VPN-протоколы остаются. Прежний сервер можно очистить в конце."
  WIZARD_MOUNTS=()
  [[ ! -d /root/.ssh ]] || WIZARD_MOUNTS=(--volume /root/.ssh:/bootstrap-ssh:ro)
  out="$(replace_cli --status 2>&1)" || { warn "Состояние замены не получено: $(printf '%s' "$out" | tail -1)"; return 1; }
  if [[ "$(printf '%s\n' "$out" | json_field state)" == preparing ]]; then
    choose "Найдена незавершённая замена (российский сервер ещё не перепривязан)" "Продолжить замену" "Отменить замену"
    case "$REPLY" in
      1) ;;
      2) replace_cli --cancel; return 0 ;;
      *) return 0 ;;
    esac
  elif [[ "$(printf '%s\n' "$out" | json_field state)" =~ ^(None|completed|)$ ]]; then
    if yes_no "Сначала сделать полную копию и отправить админам в Telegram?" y; then
      ( make_backup send ) || yes_no "Копию сделать не удалось. Продолжить без неё?" n || return 0
    fi
  fi
  out="$(replace_cli --check 2>&1)" || { warn "Проверка не прошла: $(printf '%s' "$out" | tail -1)"; return 1; }
  if [[ "$(printf '%s\n' "$out" | json_field local_update_required)" == True ]]; then
    info "Исполнитель на этом сервере старый — сначала обновляю его."
    update_executor local
    out="$(replace_cli --check 2>&1)" || { warn "Проверка не прошла: $(printf '%s' "$out" | tail -1)"; return 1; }
    [[ "$(printf '%s\n' "$out" | json_field local_update_required)" != True ]] \
      || { warn "Исполнитель не обновился; замена не начата."; return 1; }
  fi
  if ! replace_cli; then
    warn "Замена не завершена. Прогресс сохранён: повтори «Заменить зарубежный сервер» в меню."
    return 1
  fi
  sync_foreign_alerts
  sync_host_tuning
  old="$(replace_cli --status 2>/dev/null | json_field old_node || true)"
  [[ -n "$old" && "$old" != None ]] || return 0
  if yes_no "Удалить компоненты проекта со старого зарубежного сервера? Другие проекты там не трогаются" n; then
    step "Старый зарубежный сервер"
    purge_side foreign "$old" \
      || warn "Старый сервер не очищен (недоступен или удаление отменено). Замена при этом завершена; повторить можно позже."
  else
    info "Старый сервер оставлен как есть; бот им больше не пользуется."
  fi
}

recovery_hint() {
  step "Восстановление после потери старого сервера"
  info "Дальше обычная установка. Когда спросят зарубежный сервер, укажи прежний и доступ root к нему:"
  info "бот покажет, что осталось от старого бота, и после подтверждения перепривяжет сервер к себе"
  info "(старый доступ отзывается, другие проекты там не трогаются). Роли IP нужно будет выбрать заново."
  info "Пользователей можно сразу вернуть из полной копии — установщик спросит путь к файлу — или позже"
  info "загрузить копию в бота: «Резервные копии» → «Восстановить»."
}

remove_menu() {
  choose "Удаление" "Остановить бота (данные и VPN остаются)" "Полностью удалить проект с этого сервера"
  case "$REPLY" in
    1) uninstall ;;
    2) full_removal ;;
  esac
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

run_menu() {
  local self="$1"
  if installed; then
    while true; do
      choose "Что сделать?" "Обновить бота" "Состояние" "Настройки (токен, админы, лимиты)" \
        "Резервная копия" "Журналы" "Перенос на другой сервер" "Удалить бота с этого сервера" \
        "Заменить зарубежный сервер"
      case "$REPLY" in
        0) return 0 ;;
        1) exec bash "$self" --update ;;
        2) show_status ;;
        3) exec bash "$self" --reconfigure ;;
        4) choose "Резервная копия" "Сохранить на сервере" "Сохранить и отправить админам в Telegram"
           case "$REPLY" in 1) make_backup ;; 2) make_backup send ;; esac ;;
        5) show_logs ;;
        6) exec bash "$self" --migrate ;;
        7) remove_menu; return 0 ;;
        8) replace_foreign || true ;;
      esac
    done
  elif [[ -f "$INSTALL_DIR/data/cascade-bootstrap.json" ]]; then
    choose "Найдена незавершённая установка каскада" "Продолжить установку"
    if [[ "$REPLY" == 1 ]]; then exec bash "$self" --cascade; fi
  else
    info "Чтобы перенести сюда работающего бота, запусти deploy.sh на старом сервере и выбери «Перенос на другой сервер»."
    choose "На этом сервере бота нет. Что сделать?" \
      "Установить новый каскад (этот сервер + зарубежный)" \
      "Восстановить бота: старый российский сервер потерян, зарубежный остаётся"
    case "$REPLY" in
      1) exec bash "$self" --cascade ;;
      2) recovery_hint; exec bash "$self" --cascade ;;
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
    --migrate) mode=migrate ;;
    --handoff) need_root "$@"; handoff_step "${2:-}"; return ;;
    --update-executor)
      need_root "$@"; installed || die "Установка не найдена."
      step "Обновление исполнителя на этом сервере"
      update_executor local
      if yes_no "Обновить исполнитель и на зарубежном сервере?" n; then
        if update_executor foreign; then sync_foreign_alerts; sync_udp_links; else sync_foreign_alerts; fi
      fi
      sync_host_tuning
      return ;;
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
  [[ "$mode" != migrate ]] || { have_tty || die "Перенос ведётся в терминале."; migrate_push; return; }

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

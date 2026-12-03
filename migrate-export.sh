#!/usr/bin/env bash
# Run on the existing controller. Produces a draft; does not switch DNS/polling.
set -euo pipefail
INSTALL_DIR="${INSTALL_DIR:-/opt/amnezia-bot}"
TRANSFER_DIR="${TRANSFER_DIR:-/root/amnezia-controller-transfer}"
if [[ "${1:-}" == --help ]]; then
  printf '%s\n' 'На старом российском VPS: sudo bash migrate-export.sh [--include-bot-token]'
  printf '%s\n' 'Зашифрованный черновой пакет; старый бот продолжает работать. Пароль вводится без эха.'
  exit 0
fi
[[ "$EUID" == 0 ]] || { printf '%s\n' 'Запусти через sudo или под root.' >&2; exit 1; }
[[ -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/app/controller_migration.py" ]] || {
  printf '%s\n' 'Не найдена поддерживаемая установка. Сначала обнови код проекта; существующие VPN не удаляй.' >&2; exit 1; }
token_args=()
case "${1:-}" in
  --include-bot-token) token_args=(--include-bot-token) ;;
  '') ;;
  *) printf '%s\n' 'Неизвестный аргумент; используй --help.' >&2; exit 1 ;;
esac
install -d -m 700 "$TRANSFER_DIR"
file="controller-draft-$(date -u +%Y%m%dT%H%M%SZ).acm"
compose=(docker compose --project-directory "$INSTALL_DIR" --env-file "$INSTALL_DIR/.env"
  -f "$INSTALL_DIR/docker-compose.yml" -f "$INSTALL_DIR/docker-compose.management.yml"
  -f "$INSTALL_DIR/docker-compose.node-control.yml" -f "$INSTALL_DIR/docker-compose.server-routes.yml")
if [[ -f "$INSTALL_DIR/docker-compose.transfer.yml" ]] && [[ -n "$(awk -F= '$1=="MIGRATION_DATA_DIR" {print $2}' "$INSTALL_DIR/.env")" ]]; then
  compose+=(-f "$INSTALL_DIR/docker-compose.transfer.yml")
fi
printf '%s\n' 'Создаётся зашифрованный пакет с пользователями, протоколами, служебными ключами и TLS.'
printf '%s\n' 'Сохрани длинный пароль отдельно. Не публикуй пакет и пароль в GitHub или чате.'
"${compose[@]}" run --rm --build --no-deps --volume /var/run/docker.sock:/var/run/docker.sock --volume "$TRANSFER_DIR:/transfer" worker \
  python -m app.migrate_controller export "/transfer/$file" "${token_args[@]}"
printf '\nПакет: %s/%s\n' "$TRANSFER_DIR" "$file"
printf '%s\n' 'Передай его на новый VPS по SSH/SFTP и запусти migrate-import.sh /путь/к/пакету.acm.'
printf '%s\n' 'Это черновой снимок: до финального перехода старый VPS продолжает работать.'

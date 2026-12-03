#!/usr/bin/env bash
# Final controller handoff. No provider, DNS or foreign-node mutations.
set -euo pipefail
INSTALL_DIR="${INSTALL_DIR:-/opt/amnezia-bot}"
TRANSFER_DIR="${TRANSFER_DIR:-/root/amnezia-controller-transfer}"
help() {
  printf '%s\n' \
    'Финальный перенос подготовленного российского узла:' \
    '  sudo bash migrate-switch.sh status' \
    '  Подготовленный новый VPS: sudo bash migrate-switch.sh prepare-handoff' \
    '  Передай target-ready.json на старый VPS по SSH/SFTP.' \
    '  Старый VPS: sudo bash migrate-switch.sh export-final /root/target-ready.json' \
    '  Новый VPS: sudo bash migrate-switch.sh apply-final /root/controller-final.acm' \
    '  После проверки клиентов и DNS: sudo bash migrate-switch.sh activate' \
    'Отмена до активации нового VPS:' \
    '  Новый VPS: sudo bash migrate-switch.sh abort-target /root/controller-final.acm' \
    '  Старый VPS: sudo bash migrate-switch.sh resume-source /root/target-aborted.json' \
    'Откат после активации: prepare-handoff на старом VPS, свежий export-final с нового VPS, затем' \
    '  Старый VPS: sudo bash migrate-switch.sh apply-final /root/fresh-final.acm --rollback' \
    '  Вернуть DNS, дождаться агента и выполнить activate на старом VPS.' \
    'Рабочие клиентские VPN не удаляются. DNS меняет администратор.'
}
[[ "${1:-}" != --help ]] || { help; exit 0; }
[[ "$EUID" == 0 ]] || { printf '%s\n' 'Запусти под root или через sudo.' >&2; exit 1; }
[[ -f "$INSTALL_DIR/.env" && -f "$INSTALL_DIR/app/controller_handoff.py" ]] || {
  printf '%s\n' 'Не найдена поддерживаемая установка. Сначала обнови проект.' >&2; exit 1; }
compose=(docker compose --project-directory "$INSTALL_DIR" --env-file "$INSTALL_DIR/.env")
run_cli() {
  "${compose[@]}" run --rm --no-deps --volume /var/run/docker.sock:/var/run/docker.sock \
    --volume "$INSTALL_DIR:/handoff-install" "${extra_mounts[@]}" worker \
    python -m app.migrate_controller "$@"
}
confirm() {
  local answer
  printf '%s\n' "$1"
  read -r -p 'Введи ДА для продолжения: ' answer
  [[ "$answer" == ДА ]] || { printf '%s\n' 'Отменено до изменений.'; exit 1; }
}
input_file() {
  [[ -f "$1" && ! -L "$1" ]] || { printf '%s\n' 'Нужен обычный файл.' >&2; exit 1; }
  input="$(realpath -- "$1")"
  extra_mounts+=(--volume "$(dirname -- "$input"):/handoff-input:ro")
  input="/handoff-input/$(basename -- "$input")"
}
extra_mounts=()
# Build before any freeze/stop. A git update alone does not update running
# images; subsequent steps must use exactly this checkout's CLI and barriers.
case "${1:-}" in
  status|prepare-handoff|export-final|apply-final|activate|abort-target|resume-source)
    "${compose[@]}" build bot worker node-controller
    ;;
esac
case "${1:-}" in
  status)
    [[ "$#" == 1 ]] || { help; exit 1; }
    run_cli status
    ;;
  prepare-handoff)
    [[ "$#" == 1 ]] || { help; exit 1; }
    install -d -m 700 "$TRANSFER_DIR"
    extra_mounts+=(--volume "$TRANSFER_DIR:/transfer")
    run_cli prepare-handoff --output /transfer/target-ready.json
    printf 'Передай %s/target-ready.json на исходный VPS по SSH/SFTP.\n' "$TRANSFER_DIR"
    ;;
  export-final)
    [[ "$#" == 2 ]] || { help; exit 1; }
    input_file "$2"
    confirm 'Остановятся bot, worker и node-controller. Клиентские VPN сохранятся, но HTTP-авторизация Hysteria временно недоступна. После ошибки источник останется замороженным.'
    install -d -m 700 "$TRANSFER_DIR"
    extra_mounts+=(--volume "$TRANSFER_DIR:/transfer")
    run_cli freeze --target-receipt "$input"
    "${compose[@]}" stop bot worker node-controller
    run_cli freeze-proof --output /transfer/source-frozen.json
    printf 'Подтверждение остановки для отмены даже при сбое экспорта: %s/source-frozen.json\n' "$TRANSFER_DIR"
    file="controller-final-$(date -u +%Y%m%dT%H%M%SZ).acm"
    run_cli export "/transfer/$file" --final --include-bot-token
    printf 'Финальный пакет: %s/%s\nИсточник остановлен. Передай пакет на подготовленный VPS по проверенному SSH/SFTP.\n' "$TRANSFER_DIR" "$file"
    ;;
  apply-final)
    [[ "$#" == 2 || ( "$#" == 3 && "$3" == --rollback ) ]] || { help; exit 1; }
    input_file "$2"
    run_cli inspect "$input"
    read -r -p 'Подтверждение из поля confirmation: ' confirmation
    [[ "$confirmation" =~ ^[0-9a-f]{16}$ ]] || { printf '%s\n' 'Некорректное подтверждение.' >&2; exit 1; }
    confirm 'Будут синхронизированы данные в подготовленный standby. Этот экземпляр пока не включит polling.'
    "${compose[@]}" stop bot worker node-controller
    options=()
    [[ "$#" == 2 ]] || options+=(--rollback)
    run_cli apply-final "$input" --confirmation "$confirmation" "${options[@]}"
    "${compose[@]}" up -d --no-build bot worker node-controller
    printf '%s\n' 'Финальные данные перенесены. Проверь прежние клиентские профили, DNS и свежий отчёт агента. Затем выполни activate.'
    ;;
  activate)
    [[ "$#" == 1 ]] || { help; exit 1; }
    confirm 'Старые клиентские профили проверены, старый контроллер заморожен, DNS переведён? Будет включён этот экземпляр бота.'
    extra_mounts+=(--cap-add NET_ADMIN --env BOT_EGRESS_MARK=44050 \
      --env BOT_EGRESS_READY_FILE=/egress/bot-egress-ready.json \
      --volume /var/lib/amnezia-control/node/bot-egress-ready.json:/egress/bot-egress-ready.json:ro)
    run_cli activate --environment /handoff-install/.env --clients-tested
    "${compose[@]}" up -d --no-build bot worker node-controller
    ;;
  abort-target)
    [[ "$#" == 2 ]] || { help; exit 1; }
    input_file "$2"
    confirm 'Этот новый экземпляр никогда не был активирован? Он будет заблокирован для активации.'
    install -d -m 700 "$TRANSFER_DIR"
    extra_mounts+=(--volume "$TRANSFER_DIR:/transfer")
    "${compose[@]}" stop bot worker node-controller
    options=()
    [[ "$input" != *.json ]] || options+=(--source-receipt)
    run_cli abort-target "$input" --output /transfer/target-aborted.json "${options[@]}"
    printf 'Передай %s/target-aborted.json на исходный VPS для resume-source.\n' "$TRANSFER_DIR"
    ;;
  resume-source)
    [[ "$#" == 2 ]] || { help; exit 1; }
    input_file "$2"
    confirm 'Новый экземпляр отменён до первой активации, DNS возвращён на исходный VPS?'
    "${compose[@]}" stop bot worker node-controller
    run_cli resume-source "$input" --environment /handoff-install/.env
    "${compose[@]}" up -d --no-build bot worker node-controller
    ;;
  *) help; exit 1 ;;
esac

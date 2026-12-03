#!/usr/bin/env bash
# Run on the replacement controller. Reuses deploy.sh and the validated CLI.
set -euo pipefail
if [[ "${1:-}" == --help ]]; then
  printf '%s\n' 'На новом российском VPS: sudo bash migrate-import.sh /путь/controller-draft.acm'
  printf '%s\n' 'Установит зависимости/Docker и подготовит standby. DNS и старый VPS не меняются.'
  exit 0
fi
[[ "$EUID" == 0 ]] || { printf '%s\n' 'Запусти через sudo или под root.' >&2; exit 1; }
[[ "$#" == 1 && -f "$1" && ! -L "$1" ]] || { printf '%s\n' 'Укажи обычный файл зашифрованного пакета .acm.' >&2; exit 1; }
package="$(realpath "$1")"
directory="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "$directory/deploy.sh" ]]; then
  exec bash "$directory/deploy.sh" --stage-controller "$package"
fi
temporary="$(mktemp -d)"
cleanup() { [[ ! -f "$temporary/deploy.sh" ]] || rm -- "$temporary/deploy.sh"; rmdir -- "$temporary"; }
trap cleanup EXIT
url='https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh'
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$url" -o "$temporary/deploy.sh"
elif command -v wget >/dev/null 2>&1; then
  wget -q "$url" -O "$temporary/deploy.sh"
else
  printf '%s\n' 'Для загрузки установщика нужен curl или wget.' >&2
  exit 1
fi
bash "$temporary/deploy.sh" --stage-controller "$package"

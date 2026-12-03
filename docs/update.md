# Обновление и управление

Все команды — на российском VPS, в каталоге установки `/opt/amnezia-bot`.
Германский VPS отдельно обновлять не нужно: его компоненты обновляет бот по SSH.

## Обновление скриптом

```bash
sudo bash /opt/amnezia-bot/deploy.sh --update
```

Скрипт обновляет код из GitHub (`git pull`), пересобирает образ и перезапускает
`bot`, `worker` и `node-controller`. VPN-контейнеры не перезапускаются, пользователи
не отключаются. База мигрирует автоматически.

Без флагов `deploy.sh` на сервере с установкой тоже выполняет обновление.

Если `.env` остался от старой версии со списком Compose-файлов (`COMPOSE_FILE`),
скрипт один раз переводит его на единый `docker-compose.yml` и сохраняет прежний
файл в `.env.bak`.

## Обновление вручную через Docker Compose

```bash
cd /opt/amnezia-bot
git pull
docker compose up -d --build
```

Это то же самое, что делает скрипт. Если `docker compose` ругается на
`COMPOSE_FILE` или отсутствующие файлы `docker-compose.*.yml`, один раз запустите
`deploy.sh --update` — он переведёт `.env` на новый формат.

Перед крупным обновлением полезно сделать копию базы:

```bash
docker exec amnezia-bot python -c "import sqlite3; s=sqlite3.connect('/data/bot.db'); d=sqlite3.connect('/data/backups/bot-before-update.db'); s.backup(d)"
```

Откат на предыдущую версию кода:

```bash
git log --oneline -5            # найти предыдущий коммит
git checkout <коммит>
docker compose up -d --build
git checkout master             # вернуться на основную ветку для следующего обновления
```

## Повседневные команды

```bash
cd /opt/amnezia-bot
docker compose ps                         # состояние служб
docker compose logs -f bot                # журнал бота
docker compose logs --tail 100 worker     # журнал фоновых задач
docker compose restart bot                # перезапуск бота
sudo bash deploy.sh --reconfigure         # изменить токен, админов и другие настройки
```

## Службы

Единый `docker-compose.yml` запускает три службы из одного образа:

| Служба | Что делает |
|---|---|
| `bot` (`amnezia-bot`) | Telegram-бот, сервер подписок, auth-хук Hysteria. Сеть хоста, Telegram — через Германию |
| `worker` | Фоновые задачи: SSH к серверам, установка, маршрутизация, каналы, ресурсы |
| `node-controller` | Принимает mTLS-отчёты германского агента на порту 18443 |

Клиентские протоколы — отдельные контейнеры, которыми управляет бот:
`amnezia-awg2` (AmneziaWG), `vpnbot-xray` (VLESS), `vpnbot-hysteria` (Hysteria 2),
служебные каналы — `ac-vless-a` и `ac-vless-b` (на обоих серверах).

## Настройки `.env`

Основные значения пишет мастер установки; менять их удобнее через
`deploy.sh --reconfigure`. Полный список с пояснениями — в [`.env.example`](../.env.example).

| Переменная | Назначение |
|---|---|
| `BOT_TOKEN`, `ADMIN_IDS` | Токен бота и Telegram ID администраторов |
| `VPN_HOST`, `SUB_HOST` | Домен VPN и домен подписок (A-записи на российский VPS) |
| `NODE_CONTROL_URL` | Адрес служебной связи для германского агента, `https://домен:18443` |
| `SERVER_NAME`, `MAX_DEVICES`, `CUSTOM_EMOJI`, `HWID_REQUIRED` | Имя сервера в приложениях, лимит устройств, эмодзи, требование HWID |
| `SUB_PORT` | Порт сервера подписок (2096) |
| `BACKUP_EVERY_DAYS`, `BACKUP_KEEP` | Автоматические полные копии админам (0 — выключено) |
| `DATA_DIR` | Каталог данных на хосте; по умолчанию `./data` |
| `SERVER_VAULT_HOST_DIR`, `SERVER_VAULT_HOST_KEY_DIR` | Хранилище секретов и его ключ |
| `NODE_TLS_BUNDLE_DIR`, `NODE_TLS_PASSWORD_DIR` | TLS контроллера и пароль его ключа |
| `BOT_EGRESS_MARK` | `44050` — Telegram через Германию; ставит мастер после проверки |
| `CONTROLLER_STANDBY`, `SUB_LISTEN` | Режим ожидания при переносе; в рабочем режиме `0` и `0.0.0.0` |

После ручной правки `.env` перезапустите службы: `docker compose up -d`.

## Резервные копии

- **Полная копия** (Админка → Протоколы → Полная копия): база, протоколы и `.env`
  без токена. Подходит для восстановления протоколов и пользователей.
- **Секреты каскада** (`/var/lib/amnezia-control/controller`) в полную копию не входят.
  Для переезда на другой российский VPS используйте [перенос контроллера](migration.md):
  он переносит всё вместе в зашифрованном пакете.

## Удаление

```bash
sudo bash /opt/amnezia-bot/deploy.sh --uninstall
```

Останавливает и удаляет контейнеры бота. VPN-контейнеры не трогаются; каталог с
данными удаляется только после отдельного двойного подтверждения.

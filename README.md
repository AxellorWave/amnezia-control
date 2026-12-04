<div align="center">

# 🛡 amnezia-control

**VPN-каскад Россия → Германия под управлением Telegram-бота:<br>AmneziaWG 2.0 · VLESS (Xray) · Hysteria 2**

[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![aiogram](https://img.shields.io/badge/aiogram-3-2CA5E0?logo=telegram&logoColor=white)](https://docs.aiogram.dev/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![AmneziaWG](https://img.shields.io/badge/AmneziaWG-2.0-FBB26A)](https://amnezia.org/)
[![Xray-core](https://img.shields.io/badge/Xray--core-VLESS%20REALITY-6E40C9)](https://github.com/XTLS/Xray-core)
[![Hysteria 2](https://img.shields.io/badge/Hysteria-2-FF5C5C)](https://v2.hysteria.network/)

</div>

---

## Что это

Пользователи подключаются к **российскому VPS** по AmneziaWG, VLESS или Hysteria 2.
Сервер сам решает, куда отправить трафик: адреса, выбранные администратором
(зарубежные сервисы), уходят через **германский VPS** по двум независимым
VLESS-каналам и выходят в интернет с постоянного адреса EXIT. Всё остальное
выходит напрямую из России. Если оба канала до Германии упали, зарубежные адреса
блокируются, а не уходят в обход.

Всем управляет Telegram-бот на российском VPS: установка протоколов, выдача
конфигов и подписок, пользователи и лимиты устройств, маршрутизация, рассылки,
мониторинг, резервные копии и переезд на новый сервер. Германию бот настраивает
сам по SSH.

| | |
|---|---|
| 🧩 **Протоколы из бота** | AmneziaWG 2.0 (как ставит AmneziaVPN), VLESS + REALITY (Vision и запасной XHTTP), Hysteria 2 |
| 🔗 **Подписка** | Одна ссылка на все устройства (VLESS + Hysteria 2), учёт устройств по HWID, лимит |
| 📱 **AmneziaWG по устройствам** | Ключ `vpn://`, QR, файл `.conf`; клиенты видны и в приложении AmneziaVPN |
| 🔀 **Серверная маршрутизация** | Администратор выбирает группы сервисов и IP через Германию; пользователям ничего настраивать не нужно |
| 🔁 **Два канала** | VLESS-каналы A и B до Германии, ручное переключение с проверкой, защищённый EXIT |
| 🆘 **Поддержка** | «Не работает VPN», заявки «Не работает сайт», переписка с админом |
| 📣 **Рассылки** | Любые сообщения, группы получателей, отложенная отправка |
| 📊 **Мониторинг** | Трафик, онлайн, нагрузка серверов, проверка доступности из России |
| 💾 **Копии и переезд** | Полные копии и зашифрованный перенос контроллера без смены клиентских конфигов |

## Установка

Нужны два VPS (Россия и Германия с тремя IPv4), домен с A-записью на российский
VPS и токен бота. На **российском** VPS:

```bash
curl -fsSL https://raw.githubusercontent.com/AxellorWave/amnezia-control/master/deploy.sh -o deploy.sh
sudo bash deploy.sh
```

Скрипт показывает меню. На чистом сервере выбери установку каскада: мастер
поставит Docker, спросит токен и домены, по SSH подготовит Германию, поднимет
каналы и включит бота после проверок. Подробно, с портами и DNS:
**[docs/install.md](docs/install.md)**.

## Управление

Всё делается одним скриптом с меню — достаточно выбирать пункты:

```bash
sudo bash /opt/amnezia-bot/deploy.sh
```

| Пункт | Что делает |
|---|---|
| Обновить бота | `git pull`, пересборка, перезапуск служб; VPN не прерывается |
| Состояние | службы, пользователи, протоколы, адреса и свежесть отчётов зарубежного сервера, DNS |
| Настройки | токен, админы, лимиты и другие значения `.env` |
| Резервная копия | полная копия на диск и, по выбору, админам в Telegram |
| Журналы | последние строки бота, worker и node-controller |
| Перенос на другой сервер | сам ставит бота на новый российский VPS, переносит данные и переключает ([docs/migration.md](docs/migration.md)) |
| Удалить бота | остановить бота или полностью удалить проект с этого (и по желанию с зарубежного) сервера |
| Заменить зарубежный сервер | готовит новый зарубежный VPS, перепривязывает к нему российский сервер и по желанию очищает старый ([docs/update.md](docs/update.md#замена-зарубежного-сервера)) |

Для автоматизации без вопросов: `sudo bash /opt/amnezia-bot/deploy.sh --update`.

Смена IP российского сервера: достаточно поменять A-записи доменов VPN и подписок.
Сервер сам замечает новый адрес, переключает на него управление и пишет админам.

Обновление вручную, без скрипта:

```bash
cd /opt/amnezia-bot && git pull && docker compose up -d --build
```

VPN-контейнеры при этом не перезапускаются. Подробнее, а также настройки `.env` и
повседневные команды: **[docs/update.md](docs/update.md)**.

### Программа для Windows

Необязательная программа `AmneziaControl.exe` делает то же, что меню `deploy.sh`, но в окне:
состояние каскада и каналов, журналы, копии со скачиванием на компьютер, обновление,
перезапуск служб, а установка, перенос, замена зарубежного сервера и удаление — во встроенной
консоли с вопросами самого скрипта. Подключается к российскому серверу по SSH; отпечаток ключа
сервера нужно подтвердить. Скачать — в [выпусках `desktop-v*`](https://github.com/AxellorWave/amnezia-control/releases).
Подробно: **[docs/desktop.md](docs/desktop.md)**.

## Документация

| Документ | О чём |
|---|---|
| [install.md](docs/install.md) | Установка каскада, порты, DNS, где лежат данные |
| [update.md](docs/update.md) | Обновление скриптом и через Docker Compose, `.env`, службы, копии |
| [migration.md](docs/migration.md) | Переезд бота на новый российский VPS без смены клиентских конфигов |
| [usage.md](docs/usage.md) | Работа с ботом: пользователи, протоколы, подписки, приложения, маршрутизация, решение проблем |
| [architecture.md](docs/architecture.md) | Как устроены каналы, исполнитель, агент, маршрутизация и хранение секретов |
| [desktop.md](docs/desktop.md) | Необязательная программа для Windows: возможности, безопасность, где хранит данные |

## Что где на серверах

**Россия (контроллер)** — всё ставит `deploy.sh`:

| Что | Где | Как запущено |
|---|---|---|
| Код, `.env`, `docker-compose.yml` | `/opt/amnezia-bot` | git-клон |
| База, конфиги протоколов, копии | `/opt/amnezia-bot/data` | том `/data` у служб |
| Бот, worker, приём отчётов Германии | контейнеры `amnezia-bot`, `amnezia-bot-worker-1`, `amnezia-bot-node-controller-1` | `docker compose` |
| Клиентские протоколы | контейнеры `amnezia-awg2`, `vpnbot-xray`, `vpnbot-hysteria` | запускает бот через Docker |
| Каналы до Германии | контейнеры `ac-vless-a`, `ac-vless-b` (интерфейсы с теми же именами) | ставит worker по SSH |
| Защита и маршруты | службы `amnezia-control-egress-guard`, `-egress-routes`, `-routing-watchdog` | systemd |
| Секреты каскада | `/var/lib/amnezia-control/controller` | только чтение для служб |
| Состояние узла, служебный SSH | `/var/lib/amnezia-control/node`, `service`; `/opt/amnezia-control/node/helper.py` | исполнитель через `sudo` |

**Германия (зарубежный узел)** — всё ставит бот по SSH, вручную ничего не запускается:

| Что | Где | Как запущено |
|---|---|---|
| Каналы из России | контейнеры `ac-vless-a`, `ac-vless-b` на LINK-A и LINK-B, порт 443 | Docker |
| Агент (отчёты в Россию) | `/usr/lib/amnezia-control/node.py`, ключи в `/var/lib/amnezia-control/agent` | systemd `amnezia-control-agent` |
| Проверка каналов | `/usr/lib/amnezia-control/link-health.py` | systemd `amnezia-control-link-health` |
| Защита и маршруты | службы `amnezia-control-egress-guard`, `-egress-routes` | systemd |
| Состояние узла, служебный SSH | `/var/lib/amnezia-control/node`, `service`; `/opt/amnezia-control/node/helper.py` | исполнитель через `sudo` |

Подробнее — в [архитектуре](docs/architecture.md#что-где-на-серверах).

## Разработка

```bash
pip install -r requirements.txt pytest
pytest -q
```

Сетевые тесты (AWG, VLESS, маршрутизация) и SSH-тесты в контейнерах запускаются в CI;
локально — с `RUN_NETWORK_TESTS=1` и `RUN_SSH_NODE_TESTS=1` (нужны Docker и root).

> 🔐 **Безопасность.** Бот управляет Docker через `/var/run/docker.sock`, то есть имеет
> root-доступ к серверу. Не передавайте никому `.env`, токен бота, резервные копии,
> пакеты переноса и каталог `/var/lib/amnezia-control/controller`.

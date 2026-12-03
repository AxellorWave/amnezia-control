"""Client connection instructions and compatibility for old routing buttons.

Application links and subscription import methods retain the existing catalog.
Destination routing is administered on the server.
"""
from .ui import btn, em, esc, kb, table


SUB_CLIENTS = {
    "happ": {
        "name": "Happ",
        "where": "iPhone и iPad, Android, Android TV, Windows, macOS, Linux",
        "links": [("App Store", "https://apps.apple.com/app/happ-proxy-utility/id6504287215"),
                  ("Сайт Happ", "https://www.happ.su/main"),
                  ("GitHub (Android, ПК)", "https://github.com/Happ-proxy")],
        "deeplink": "happ",
        "add": ("<ol><li>Нажми в боте <b>«Открыть в Happ»</b> — подписка добавится сама.</li>"
                "<li>Или скопируй ссылку подписки (нажми на неё в «Моей подписке»), открой Happ, "
                "нажми <b>➕</b> и выбери вставку из буфера обмена.</li></ol>"),
        "connect": ("Выбери сервер (VLESS или Hysteria2) и нажми большую кнопку подключения. "
                    "Список серверов обновляется сам; вручную — кнопкой обновления подписки."),
    },
    "incy": {
        "name": "Incy",
        "where": "iPhone и iPad, Android, Windows, macOS, Linux",
        "links": [("App Store", "https://apps.apple.com/app/incy/id6756943388"),
                  ("Google Play", "https://play.google.com/store/apps/details?id=llc.itdev.incy"),
                  ("Windows, macOS, Linux", "https://github.com/INCY-DEV/incy-platforms")],
        "deeplink": "incy",
        "add": ("<ol><li>Нажми в боте <b>«Открыть в Incy»</b> — подписка добавится сама "
                "(Incy откроется по ссылке <code>incy://</code>).</li>"
                "<li>Или скопируй ссылку подписки и добавь её в Incy через <b>➕</b> — Incy сам "
                "определит, что это подписка.</li></ol>"),
        "connect": ("Выбери сервер (VLESS или Hysteria2) и подключись. Подписка обновляется "
                    "автоматически."),
    },
    "v2raytun": {
        "name": "v2RayTun",
        "where": "iPhone и iPad, Android, Windows, macOS",
        "links": [("App Store", "https://apps.apple.com/app/v2raytun/id6476628951"),
                  ("Google Play", "https://play.google.com/store/apps/details?id=com.v2raytun.android")],
        "deeplink": "v2raytun",
        "add": ("<ol><li>Нажми в боте <b>«Открыть в v2RayTun»</b>.</li>"
                "<li>Или скопируй ссылку подписки, открой v2RayTun, нажми <b>➕</b> и выбери "
                "импорт из буфера обмена.</li></ol>"),
        "connect": ("Выбери сервер и подключись. На Windows перед подключением включи в "
                    "настройках трафика режим туннеля — иначе через VPN пойдут не все программы."),
    },
    "hiddify": {
        "name": "Hiddify",
        "where": "Android, iPhone и iPad, Windows, macOS, Linux",
        "links": [("Сайт Hiddify", "https://hiddify.com"),
                  ("GitHub", "https://github.com/hiddify/hiddify-app/releases"),
                  ("Google Play", "https://play.google.com/store/apps/details?id=app.hiddify.com")],
        "deeplink": "hiddify",
        "add": ("<ol><li>Нажми в боте <b>«Открыть в Hiddify»</b>.</li>"
                "<li>Или скопируй ссылку подписки, открой Hiddify, нажми <b>➕</b> (новый "
                "профиль) и добавь из буфера обмена.</li></ol>"),
        "connect": "Выбери профиль и нажми кнопку подключения в центре экрана.",
    },
}
SUB_ORDER = ("happ", "incy", "v2raytun", "hiddify")


def sub_index():
    text = (f"<h2>{em('help')} Как подключиться по подписке</h2>"
            "<p>Выбери приложение для своего устройства, добавь подписку и подключись.</p>"
            + table([[f"<b>{SUB_CLIENTS[key]['name']}</b>", esc(SUB_CLIENTS[key]["where"])]
                     for key in SUB_ORDER], head=["Приложение", "Устройства"]))
    return text, kb([btn(SUB_CLIENTS[key]["name"], f"sg:{key}", icon="help") for key in SUB_ORDER[:2]],
                    [btn(SUB_CLIENTS[key]["name"], f"sg:{key}", icon="help") for key in SUB_ORDER[2:]],
                    [btn("Android: приложения без VPN", "asplit", icon="android")],
                    [btn("Моя подписка", "sub", icon="back")])


def sub_guide(key):
    client = SUB_CLIENTS[key]
    text = (f"<h2>{em('help')} {client['name']}</h2><p>Работает на: {esc(client['where'])}.</p>"
            "<h3>1. Установи приложение</h3><p>Кнопки ниже ведут в официальные магазины и на сайт разработчика.</p>"
            f"<h3>2. Добавь подписку</h3>{client['add']}"
            f"<h3>3. Подключись</h3><p>{client['connect']}</p>"
            f"<details><summary>{em('question')} Не получается?</summary><ul>"
            "<li>Обнови подписку в приложении.</li>"
            "<li>Видишь сервер «Лимит устройств» — удали лишнее устройство в боте.</li>"
            "<li>Не работает один протокол — попробуй другой (VLESS ↔ Hysteria2).</li>"
            "<li>Не помогло — нажми <b>«Не работает VPN»</b> в боте.</li></ul></details>"
            f"<footer>{em('lock')} Ссылка подписки — как пароль: не пересылай её другим людям.</footer>")
    links = [btn(title, url=url, icon="download") for title, url in client["links"]]
    return text, kb(links[:2], links[2:],
                    [btn("Android: приложения без VPN", f"asplit:{key}", icon="android")],
                    [btn("Моя подписка", "sub", icon="subscription"),
                                         btn("Назад", "sg", icon="back")])


def routing_notice():
    return (f"<h2>{em('globe')} Настройки сервисов</h2>"
            "<p>Маршруты задаёт администратор: он выбирает выход через Россию или Германию по адресам сайтов. "
            "Импортировать списки сайтов в клиент не требуется.</p>"
            "<p>На Android можно отдельно исключить целые приложения из VPN: они будут "
            "работать через Wi-Fi или мобильную сеть устройства, минуя оба сервера.</p>",
            kb([btn("Android: приложения без VPN", "asplit", icon="android")],
               [btn("Не работает сайт", "sr:new", icon="globe"), btn("Написать админу", "umsg", icon="message")],
               [btn("Меню", "menu", icon="back")]))


# Old messages remain usable without restoring retired client routing controls.
AWG_SPLIT_KEYS = ("amnezia", "amnezia_apps", "defaultvpn", "amneziawg")


def sub_split_index():
    from .android_help import menu
    return menu()


def sub_split(key):
    from .android_help import guide
    return guide(key)


def awg_split_index():
    from .android_help import menu
    return menu()


def awg_split(key):
    if key in ('amnezia', 'amnezia_apps'):
        from .android_help import guide
        return guide('amnezia')
    return routing_notice()

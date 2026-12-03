"""Инструкции: все экраны рендерятся, влезают в сообщение, кнопки ведут на существующие колбэки."""
import os
import re

import pytest

from app import android_help, guides
from app.ui import rich_to_plain

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTERNAL = {"routes"}          # раздел «Списки сервисов» — отдельный модуль


def _handlers_src() -> str:
    out = []
    base = os.path.join(ROOT, "app", "handlers")
    for f in os.listdir(base):
        if f.endswith(".py"):
            with open(os.path.join(base, f), encoding="utf-8") as fh:
                out.append(fh.read())
    return "\n".join(out)


def _callback_matchers():
    src = _handlers_src()
    exact = set(re.findall(r'''F\.data\s*==\s*["']([^"']+)["']''', src))
    prefixes = set(re.findall(r'''F\.data\.startswith\(\s*["']([^"']+)["']''', src))
    for group in re.findall(r"F\.data\.in_\(\{([^}]*)\}\)", src):
        exact |= set(re.findall(r'"([^"]+)"', group))
    return exact, prefixes


def _screens():
    yield android_help.menu()
    for client in android_help.CLIENTS:
        yield android_help.guide(client)
    yield guides.sub_index()
    yield guides.sub_split_index()
    yield guides.awg_split_index()
    for k in guides.SUB_CLIENTS:
        yield guides.sub_guide(k)
        yield guides.sub_split(k)
    for k in guides.AWG_SPLIT_KEYS:
        yield guides.awg_split(k)


def test_all_render_and_fit():
    for text, markup in _screens():
        assert text.strip()
        assert len(rich_to_plain(text)) < 4000, text[:80]
        assert markup.inline_keyboard


def test_callbacks_exist():
    exact, prefixes = _callback_matchers()
    for _, markup in _screens():
        for row in markup.inline_keyboard:
            for b in row:
                if b.url:
                    assert b.url.startswith("https://"), b.url
                    continue
                data = b.callback_data
                if data in EXTERNAL:
                    continue
                assert data in exact or any(data.startswith(p) for p in prefixes), data


def test_required_clients():
    assert {"happ", "incy"} <= set(guides.SUB_CLIENTS)
    for c in guides.SUB_CLIENTS.values():
        assert c["add"] and c["connect"] and c["links"]


def test_incy_deeplink_registered():
    from app.sub_server import APPS
    assert "incy" in APPS and APPS["incy"][1].startswith("incy://")


def _callbacks(markup):
    return {button.callback_data for row in markup.inline_keyboard for button in row if button.callback_data}


def test_subscription_guides_offer_each_clients_app_exclusions():
    assert 'asplit' in _callbacks(guides.sub_index()[1])
    for client in guides.SUB_CLIENTS:
        assert f'asplit:{client}' in _callbacks(guides.sub_guide(client)[1])
        assert guides.sub_split(client) == android_help.guide(client)


def test_old_amnezia_app_split_button_opens_app_instructions():
    assert guides.awg_split('amnezia_apps') == android_help.guide('amnezia')
    assert guides.awg_split('amnezia') == android_help.guide('amnezia')


def test_app_help_explains_device_bypass_and_how_to_undo():
    text, _ = android_help.menu()
    assert 'минуя оба сервера' in text
    assert 'на телефоне' in text
    for client in android_help.CLIENTS:
        text, markup = android_help.guide(client)
        assert 'Bypass / обход' in text
        assert 'Как отменить' in text
        assert 'сайт в другом браузере' in text
        assert {'asplit', 'umsg', 'sr:new'} <= _callbacks(markup)


def test_app_help_is_reachable_from_user_menu_and_subscription(monkeypatch):
    from app.handlers import subscription, user
    monkeypatch.setattr(user, 'get_user', lambda uid: {'name': 'Пользователь'})
    monkeypatch.setattr(user, 'awg_state', lambda: 'running')
    monkeypatch.setattr(user.detect, 'any_installed', lambda: True)
    monkeypatch.setattr(user.detect, 'sub_protocols', lambda: ['xray'])
    monkeypatch.setattr(user.detect, 'running', lambda protocol: True)
    monkeypatch.setattr(user, 'devices_count', lambda uid: 0)
    monkeypatch.setattr(user, 'device_limit', lambda uid: 10)
    monkeypatch.setattr(user, 'user_devices', lambda uid: [])
    monkeypatch.setattr(user, 'user_traffic', lambda uid: (0, 0))
    monkeypatch.setattr(user, 'public_server_row', lambda conn: ('Выход', 'Германия'))
    monkeypatch.setattr(user, 'is_admin', lambda uid: False)
    assert 'asplit' in _callbacks(user.main_menu(123)[1])
    monkeypatch.setattr(subscription, 'ensure_creds', lambda uid: {'sub_token': 'fixture'})
    monkeypatch.setattr(subscription, 'device_limit', lambda uid: 10)
    monkeypatch.setattr(subscription, 'sub_devices', lambda uid: [])
    monkeypatch.setattr(subscription, 'proto_traffic', lambda uid, protocol: (0, 0))
    monkeypatch.setattr(subscription, 'ru_notice', lambda: '')
    assert 'asplit' in _callbacks(subscription.sub_view(123)[1])


@pytest.mark.parametrize('awg_state', ['running', 'stopped', ''])
def test_connection_menu_highlights_subscription_and_orders_awg_actions(monkeypatch, awg_state):
    from app.handlers import user
    monkeypatch.setattr(user, 'get_user', lambda uid: {'name': 'Пользователь'})
    monkeypatch.setattr(user, 'awg_state', lambda: awg_state)
    monkeypatch.setattr(user.detect, 'any_installed', lambda: True)
    monkeypatch.setattr(user.detect, 'sub_protocols', lambda: ['xray'])
    monkeypatch.setattr(user, 'devices_count', lambda uid: 0)
    monkeypatch.setattr(user, 'device_limit', lambda uid: 10)
    monkeypatch.setattr(user, 'user_devices', lambda uid: [])
    monkeypatch.setattr(user, 'user_traffic', lambda uid: (0, 0))
    monkeypatch.setattr(user, 'public_server_row', lambda conn: ('Выход', 'Германия'))
    monkeypatch.setattr(user, 'is_admin', lambda uid: False)
    _, markup = user.main_menu(123)
    buttons = [button for row in markup.inline_keyboard for button in row]
    callbacks = [button.callback_data for button in buttons]
    subscription = next(button for button in buttons if button.callback_data == 'sub')
    assert subscription.style == 'success'
    if awg_state == 'running':
        assert callbacks[:3] == ['sub', 'add', 'devs']
    else:
        assert 'add' not in callbacks
        assert ('devs' in callbacks) == bool(awg_state)

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app.handlers import server_policy as ui


def test_policy_actions_require_private_administrator():
    async def scenario():
        for uid, chat_id, kind in ((2, 2, "private"), (1, -100, "group"), (1, 3, "private")):
            callback = SimpleNamespace(from_user=SimpleNamespace(id=uid), message=SimpleNamespace(chat=SimpleNamespace(id=chat_id, type=kind)), answer=AsyncMock(), data="sp:ok:forged")
            state = AsyncMock()
            await ui.callback(callback, state, AsyncMock())
            callback.answer.assert_awaited_once()
            assert callback.answer.call_args.kwargs["show_alert"]
            state.get_data.assert_not_awaited()
    asyncio.run(scenario())


def test_manual_ip_editor_preserves_existing_entries(monkeypatch):
    show = AsyncMock()
    monkeypatch.setattr(ui, "show", show)
    async def scenario():
        state = AsyncMock()
        state.get_data.return_value = {"policy_draft": {"services": [], "manual_foreign": ["1.1.1.1/32"], "manual_direct": []}, "policy_mode": "foreign", "policy_replace": False}
        message = SimpleNamespace(from_user=SimpleNamespace(id=1), chat=SimpleNamespace(type="private"), document=None, text="8.8.8.8")
        await ui.entries(message, state, AsyncMock())
        chosen = state.update_data.call_args.kwargs["policy_draft"]
        assert chosen["manual_foreign"] == ["1.1.1.1/32", "8.8.8.8/32"]
        message.text = "invalid.example"
        state.update_data.reset_mock()
        await ui.entries(message, state, AsyncMock())
        state.update_data.assert_not_awaited()
        assert "Список не изменён" in show.call_args.args[1]
    asyncio.run(scenario())


def test_category_selection_queues_application_and_shows_groups_with_ips(monkeypatch, tmp_path):
    from app import routes
    from app.db import init_db
    from app.jobs import JobStore
    from app.service_groups import requested
    path = tmp_path / 'bot.db'
    store = JobStore(path)
    init_db(store.conn)
    monkeypatch.setattr(ui, 'DB_PATH', str(path))
    monkeypatch.setattr(routes, 'SERVICES', {'one': {'title': 'First'}, 'two': {'title': 'Second'}})
    monkeypatch.setattr(routes, 'TOPICS', [('topic', 'Topic', ['one', 'two'])])
    monkeypatch.setattr(routes, 'TOPIC_OF', {'one': 'topic', 'two': 'topic'})
    monkeypatch.setattr(ui, 'show', AsyncMock())
    watched = []
    monkeypatch.setattr(ui, 'watch', lambda *args: watched.append(args))
    async def scenario():
        state = AsyncMock()
        state.get_data.return_value = {}
        cb = SimpleNamespace(from_user=SimpleNamespace(id=1), message=SimpleNamespace(chat=SimpleNamespace(id=1, type='private')),
                             answer=AsyncMock(), data='sp:all:topic')
        await ui.callback(cb, state, AsyncMock())
        assert requested(store.conn) == ['one', 'two']
        assert watched and len(watched) == 1
        current = ui.selection()
        text, _ = ui.ips_view(current, 'foreign')
        assert 'First' in text and 'Second' in text
        assert store.conn.execute("SELECT count(*) FROM server_jobs WHERE operation='apply_routes' AND state='queued'").fetchone()[0] == 1
        cb.data = 'sp:none:topic'
        await ui.callback(cb, state, AsyncMock())
        assert requested(store.conn) == []
    try:
        asyncio.run(scenario())
    finally:
        store.close()


def _policy_store(monkeypatch, tmp_path):
    from app import routes
    from app.db import init_db
    from app.jobs import JobStore
    path = tmp_path / 'bot.db'
    store = JobStore(path)
    init_db(store.conn)
    monkeypatch.setattr(ui, 'DB_PATH', str(path))
    monkeypatch.setattr(routes, 'SERVICES', {'one': {'title': 'First'}})
    return store


def test_advanced_settings_open_their_own_screen(monkeypatch, tmp_path):
    store = _policy_store(monkeypatch, tmp_path)
    show = AsyncMock()
    monkeypatch.setattr(ui, 'show', show)
    async def scenario():
        state = AsyncMock()
        state.get_data.return_value = {}
        cb = SimpleNamespace(from_user=SimpleNamespace(id=1), message=SimpleNamespace(chat=SimpleNamespace(id=1, type='private')),
                             answer=AsyncMock(), data='sp:advanced')
        await ui.callback(cb, state, AsyncMock())
        assert 'Дополнительные настройки' in show.call_args.args[1]
    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_domains_from_links_are_saved_and_sent_to_the_server(monkeypatch, tmp_path):
    from app import route_domains
    store = _policy_store(monkeypatch, tmp_path)
    sent, watched = [], []
    async def send_view(bot, chat_id, text, markup=None):
        sent.append(text)
        return SimpleNamespace(chat=SimpleNamespace(id=chat_id), message_id=5)
    monkeypatch.setattr(ui, 'send_view', send_view)
    monkeypatch.setattr(ui, 'show', AsyncMock())
    monkeypatch.setattr(ui, 'watch', lambda *args: watched.append(args))
    async def scenario():
        state = AsyncMock()
        state.get_state.return_value = ui.EditPolicy.domains_add.state
        message = SimpleNamespace(from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1, type='private'), bot=None,
                                  text='https://www.Site-One.com/film?x=1\nsite-two.org, не домен')
        await ui.domain_entries(message, state)
        assert route_domains.load(store.conn) == ['site-one.com', 'site-two.org']
        job = store.conn.execute("SELECT * FROM server_jobs WHERE node_id='local' AND operation='inventory'").fetchone()
        plan = store.conn.execute("SELECT mode FROM udp_mode_plans").fetchone()[0]
        assert job and job['step'] == 'set_dns_domains' and plan == 'dns_domains'
        assert 'site-one.com' in sent[-1] and 'Пропущено' in sent[-1] and watched
        state.get_state.return_value = ui.EditPolicy.domains_remove.state
        message.text = 'site-one.com'
        await ui.domain_entries(message, state)
        assert route_domains.load(store.conn) == ['site-two.org']
    try:
        asyncio.run(scenario())
    finally:
        store.close()


def test_domain_parsing_and_dns_payload_include_manual_domains(monkeypatch, tmp_path):
    from app import route_domains, routes, server_route_jobs
    assert route_domains.parse('Пример.рф www.example.com/a  com  bad_name.com') == (['xn--e1afmkfd.xn--p1ai', 'example.com'], ['com', 'bad_name.com'])
    store = _policy_store(monkeypatch, tmp_path)
    try:
        route_domains.update(store.conn, add=['site-one.com'], clock=lambda: 1.0)
        monkeypatch.setattr(routes, 'collect', lambda services: {'domains': ['group.com'] if services else []})
        monkeypatch.setattr('app.service_groups.requested', lambda conn: ['one'])
        payload = server_route_jobs.current_dns_payload(store.conn)
        assert payload['domains'] == ['group.com', 'site-one.com']
    finally:
        store.close()


def test_youtube_switch_is_saved_and_sent(monkeypatch, tmp_path):
    from app import route_domains, routes
    store = _policy_store(monkeypatch, tmp_path)
    monkeypatch.setattr(routes, 'SERVICES', {'youtube': {'title': 'YouTube'}})
    show, watched = AsyncMock(), []
    monkeypatch.setattr(ui, 'show', show)
    monkeypatch.setattr(ui, 'watch', lambda *args: watched.append(args))
    async def press(data):
        state = AsyncMock()
        state.get_data.return_value = {}
        await ui.callback(SimpleNamespace(from_user=SimpleNamespace(id=1), answer=AsyncMock(), data=data,
                                          message=SimpleNamespace(chat=SimpleNamespace(id=1, type='private'))), state, AsyncMock())
        return show.call_args.args[1]
    async def scenario():
        await press('sp:youtube')
        assert not watched and route_domains.direct_services(store.conn) == []
        assert 'через Россию' in await press('sp:youtube:direct')
        assert route_domains.direct_services(store.conn) == ['youtube'] and len(watched) == 1
        assert store.conn.execute("SELECT step FROM server_jobs").fetchone()[0] == 'set_dns_domains'
        await press('sp:youtube:foreign')
        assert route_domains.direct_services(store.conn) == [] and len(watched) == 2
        await press('sp:youtube:bad')
        assert len(watched) == 2
    try:
        asyncio.run(scenario())
    finally:
        store.close()

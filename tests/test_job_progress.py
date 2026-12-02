import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from app import job_progress as progress


def test_progress_reaches_terminal_state_without_callback(monkeypatch):
    async def scenario():
        edited = asyncio.Event()
        frames = iter([(True, ("working", None)), (False, ("done", None))])
        monkeypatch.setattr(progress, '_snapshot', lambda *args: next(frames))
        monkeypatch.setattr(progress, 'POLL_SECONDS', 0)
        async def edit(message, text, markup):
            if text == 'done':
                edited.set()
            return True
        mock = AsyncMock(side_effect=edit)
        monkeypatch.setattr(progress, 'edit_view', mock)
        message = SimpleNamespace(chat=SimpleNamespace(id=1), message_id=2)
        progress.watch(message, 'job', None)
        await asyncio.wait_for(edited.wait(), 2)
        await asyncio.sleep(0)
        assert [call.args[1] for call in mock.call_args_list] == ['working', 'done']
        assert not progress._watchers
    asyncio.run(scenario())


def test_navigation_cancels_only_view_not_durable_job(monkeypatch):
    async def scenario():
        monkeypatch.setattr(progress, 'POLL_SECONDS', 60)
        edit = AsyncMock()
        monkeypatch.setattr(progress, 'edit_view', edit)
        message = SimpleNamespace(chat=SimpleNamespace(id=1), message_id=2)
        progress.watch(message, 'job', None)
        handler = AsyncMock(return_value='navigated')
        event = SimpleNamespace(message=message)
        assert await progress.navigation_middleware(handler, event, {}) == 'navigated'
        await asyncio.sleep(0)
        assert not progress._watchers
        edit.assert_not_awaited()
    asyncio.run(scenario())

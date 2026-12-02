"""Live views of durable jobs; rendering never owns or cancels the job."""
import asyncio
import logging

from .config import DB_PATH
from .jobs import JobStore
from .ui import edit_view


log = logging.getLogger(__name__)
_watchers = {}
POLL_SECONDS = 2


def cancel(message):
    if message is None:
        return
    task = _watchers.pop((message.chat.id, message.message_id), None)
    if task:
        task.cancel()


async def navigation_middleware(handler, event, data):
    cancel(event.message)
    return await handler(event, data)


def _snapshot(identifier, render):
    store = JobStore(DB_PATH)
    try:
        job = store.get(identifier)
        running = bool(job and job['state'] in ('queued', 'running'))
    finally:
        store.close()
    return running, render(identifier)


def watch(message, identifier, render):
    cancel(message)
    key = (message.chat.id, message.message_id)

    async def update():
        previous = None
        try:
            while True:
                await asyncio.sleep(POLL_SECONDS)
                running, (text, markup) = await asyncio.to_thread(_snapshot, identifier, render)
                signature = (text, markup.model_dump_json() if markup else None)
                if signature != previous:
                    if not await edit_view(message, text, markup):
                        return
                    previous = signature
                if not running:
                    return
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning('Job progress view stopped: %s', type(error).__name__)
        finally:
            if _watchers.get(key) is asyncio.current_task():
                _watchers.pop(key, None)

    _watchers[key] = asyncio.create_task(update())

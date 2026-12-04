"""Background work for the UI: SSH calls never run on the GUI thread."""
import threading
import traceback

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

from ..core.ssh import SshError


class TaskSignals(QObject):
    output = Signal(str)
    progress = Signal(int, int)
    succeeded = Signal(object)
    failed = Signal(object)  # SshError or a generic message
    done = Signal()


class Task(QRunnable):
    """Runs fn(task) in the pool. fn may call task.emit(text) and check task.cancel."""

    def __init__(self, fn):
        super().__init__()
        self.fn = fn
        self.signals = TaskSignals()
        self.cancel = threading.Event()
        self.setAutoDelete(True)

    def emit(self, text):
        self.signals.output.emit(text)

    def run(self):
        try:
            result = self.fn(self)
        except SshError as error:
            self.signals.failed.emit(error)
        except Exception:
            # Only the exception type: messages of third-party errors may contain secrets.
            trace = traceback.format_exc(limit=0).strip().splitlines()[-1].split(":")[0]
            self.signals.failed.emit(SshError(f"Внутренняя ошибка программы ({trace})."))
        else:
            self.signals.succeeded.emit(result)
        finally:
            self.signals.done.emit()


_running = set()


def start(fn, *, on_output=None, on_success=None, on_failure=None, on_done=None, on_progress=None):
    task = Task(fn)
    _running.add(task.signals)
    if on_output:
        task.signals.output.connect(on_output)
    if on_progress:
        task.signals.progress.connect(on_progress)
    if on_success:
        task.signals.succeeded.connect(on_success)
    if on_failure:
        task.signals.failed.connect(on_failure)
    if on_done:
        task.signals.done.connect(on_done)
    task.signals.done.connect(lambda signals=task.signals: _running.discard(signals))
    QThreadPool.globalInstance().start(task)
    return task

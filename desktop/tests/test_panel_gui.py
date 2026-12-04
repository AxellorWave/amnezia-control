"""Offscreen smoke tests of the Qt widgets; skipped when PySide6 is not installed."""
import time

import pytest

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtWidgets import QApplication  # noqa: E402

from amnezia_panel.core import release  # noqa: E402
from amnezia_panel.core.ssh import Result  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(app, monkeypatch):
    monkeypatch.setattr(release, "check", lambda *a, **k: None)  # no network in tests
    from amnezia_panel.ui.main_window import MainWindow
    win = MainWindow()
    yield win
    win.panel.console.stop()
    win.close()


def test_connect_form_validates_before_connecting(window, app):
    page = window.connect_page
    requests = []
    page.connect_requested.connect(lambda profile, credentials: requests.append(profile))
    page.host.setText("")
    page.connect_button.click()
    assert requests == [] and "адрес" in page.message.text().lower()
    page.host.setText("203.0.113.10")
    page.password.setText("pw")
    window.connect_page.connect_requested.disconnect()
    page.connect_requested.connect(lambda profile, credentials: requests.append((profile, credentials)))
    page.connect_button.click()
    profile, credentials = requests[0]
    assert profile.host == "203.0.113.10" and credentials.password == "pw"
    page.by_key.setChecked(True)
    assert not page.password.isEnabled() and page.passphrase.isEnabled()


def test_status_rendering(window):
    from test_panel_core import SAMPLE
    window.panel._show_status(Result(0, SAMPLE))
    labels = [window.panel.monitor.itemAt(i).widget().text() for i in range(window.panel.monitor.count())
              if window.panel.monitor.itemAt(i).widget()]
    assert "LINK-A" in labels and "не отвечает (признан недоступным)" in labels
    assert "Режим: рабочий" in window.panel.details.toPlainText()


class FakeDriver:
    def __init__(self):
        self.chunks = []
        self.sent = []
        self.done = False

    def read(self, timeout=0.2):
        time.sleep(0.01)
        if self.chunks:
            return self.chunks.pop(0)
        return None if self.done else ([], "   ? Токен бота: ")

    def send(self, text):
        self.sent.append(text)

    def exit_code(self):
        return 0

    def close(self):
        pass


def _wait(app, condition, seconds=5):
    deadline = time.time() + seconds
    while not condition() and time.time() < deadline:
        app.processEvents()
        time.sleep(0.01)


def test_console_hides_secret_answers(window, app):
    console = window.panel.console
    driver = FakeDriver()
    driver.chunks = [(["строка 1"], "   ? Токен бота: ")]
    console.start(driver, "test")
    _wait(app, console.hidden.isChecked)
    assert console.hidden.isChecked()  # secret prompt switches to hidden input
    console.input.setText("123:ABC")
    console.send()
    assert driver.sent == ["123:ABC"]
    assert "123:ABC" not in console.output.toPlainText()
    driver.done = True
    _wait(app, lambda: not console.running)
    assert not console.running and "сеанс завершён" in console.output.toPlainText()

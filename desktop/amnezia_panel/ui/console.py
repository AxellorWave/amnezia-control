"""Embedded console: deploy.sh in a PTY, the administrator answers its prompts."""
from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QPushButton, QVBoxLayout,
                               QWidget)

from ..core.ssh import SshError, looks_secret


class ConsoleReader(QThread):
    chunk = Signal(list, str)
    ended = Signal(object)

    def __init__(self, driver):
        super().__init__()
        self.driver = driver
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        last = None
        while not self._stop:
            try:
                result = self.driver.read(0.2)
            except Exception:
                result = None
            if result is None:
                break
            lines, current = result
            if lines or current != last:
                last = current
                self.chunk.emit(lines, current)
        code = None
        try:
            code = self.driver.exit_code()
        except Exception:
            pass
        self.ended.emit(code)


def monospace():
    font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
    font.setStyleHint(QFont.Monospace)
    return font


class ConsoleWidget(QWidget):
    finished = Signal(object)

    def __init__(self):
        super().__init__()
        self.driver = None
        self.reader = None
        layout = QVBoxLayout(self)
        self.title = QLabel()
        self.title.setWordWrap(True)
        layout.addWidget(self.title)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumBlockCount(10000)
        self.output.setFont(monospace())
        layout.addWidget(self.output, 1)
        self.prompt = QLabel()
        self.prompt.setFont(monospace())
        self.prompt.setWordWrap(True)
        layout.addWidget(self.prompt)
        row = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("Ответ на вопрос скрипта, Enter — отправить")
        self.input.returnPressed.connect(self.send)
        self.hidden = QCheckBox("Скрытый ввод")
        self.hidden.setToolTip("Для паролей и токена: текст не показывается и не попадает в окно")
        self.hidden.toggled.connect(self._hidden_changed)
        self.send_button = QPushButton("Отправить")
        self.send_button.clicked.connect(self.send)
        self.interrupt_button = QPushButton("Ctrl+C")
        self.interrupt_button.setToolTip("Прервать текущий шаг скрипта")
        self.interrupt_button.clicked.connect(self.interrupt)
        row.addWidget(self.input, 1)
        row.addWidget(self.hidden)
        row.addWidget(self.send_button)
        row.addWidget(self.interrupt_button)
        layout.addLayout(row)
        self._set_running(False)

    @property
    def running(self):
        return self.driver is not None

    def start(self, driver, title):
        self.stop()
        self.output.clear()
        self.prompt.clear()
        self.title.setText(title)
        self.driver = driver
        self.reader = ConsoleReader(driver)
        self.reader.chunk.connect(self._chunk)
        self.reader.ended.connect(self._ended)
        self.reader.start()
        self._set_running(True)
        self.input.setFocus()

    def _chunk(self, lines, current):
        for line in lines:
            self.output.appendPlainText(line)
        self.prompt.setText(current)
        if current.strip() and looks_secret(current) and not self.hidden.isChecked():
            self.hidden.setChecked(True)
        bar = self.output.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _ended(self, code):
        if self.prompt.text().strip():
            self.output.appendPlainText(self.prompt.text())
        self.prompt.clear()
        self.output.appendPlainText("")
        self.output.appendPlainText("— сеанс завершён" + (f", код {code}" if code not in (None, 0) else "") + " —")
        if self.driver:
            self.driver.close()
        self.driver = None
        if self.reader:
            self.reader.wait(2000)
            self.reader = None
        self._set_running(False)
        self.finished.emit(code)

    def _hidden_changed(self, hidden):
        self.input.setEchoMode(QLineEdit.Password if hidden else QLineEdit.Normal)

    def send(self):
        if not self.driver:
            return
        text = self.input.text()
        self.input.clear()
        try:
            self.driver.send(text)
        except (OSError, SshError):
            self.output.appendPlainText("— не удалось отправить: соединение потеряно —")
        if self.hidden.isChecked():
            self.output.appendPlainText(self.prompt.text() + "••••••")
            self.prompt.clear()
            self.hidden.setChecked(False)

    def interrupt(self):
        if self.driver:
            try:
                self.driver.interrupt()
            except OSError:
                pass

    def stop(self):
        """Close the session (deploy.sh gets a hangup, like a closed SSH window)."""
        if self.reader:
            # A stopped session must not touch the next one through late signals.
            self.reader.chunk.disconnect()
            self.reader.ended.disconnect()
            self.reader.stop()
        if self.driver:
            self.driver.close()
        if self.reader:
            self.reader.wait(3000)
        self.driver = self.reader = None
        self._set_running(False)

    def _set_running(self, running):
        for widget in (self.input, self.hidden, self.send_button, self.interrupt_button):
            widget.setEnabled(running)

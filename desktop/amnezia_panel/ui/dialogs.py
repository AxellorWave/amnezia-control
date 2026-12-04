"""Help pages and the host key confirmation."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QListWidget, QListWidgetItem,
                               QMessageBox, QPushButton, QTextBrowser, QVBoxLayout, QWidget)

from ..core.help import TOPICS
from ..core.ssh import HOST_KEY_HELP


def help_browser(topic):
    title, body = TOPICS[topic]
    browser = QTextBrowser()
    browser.setOpenExternalLinks(True)
    browser.setHtml(f"<h3>{title}</h3>{body}")
    return browser


def show_help(parent, topic):
    dialog = QDialog(parent)
    dialog.setWindowTitle(TOPICS[topic][0])
    dialog.resize(560, 460)
    layout = QVBoxLayout(dialog)
    layout.addWidget(help_browser(topic))
    buttons = QDialogButtonBox(QDialogButtonBox.Close)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    dialog.exec()


def help_button(parent, topic, text=None):
    button = QPushButton(text or "?")
    button.setToolTip(TOPICS[topic][0])
    if text is None:
        button.setFixedWidth(28)
    button.clicked.connect(lambda: show_help(parent, topic))
    return button


class HelpPage(QWidget):
    """All topics: list on the left, text on the right."""

    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        self.topics = QListWidget()
        self.topics.setMaximumWidth(240)
        self.text = QTextBrowser()
        self.text.setOpenExternalLinks(True)
        for key, (title, _) in TOPICS.items():
            item = QListWidgetItem(title)
            item.setData(Qt.UserRole, key)
            self.topics.addItem(item)
        self.topics.currentItemChanged.connect(self._show)
        layout.addWidget(self.topics)
        layout.addWidget(self.text, 1)
        self.topics.setCurrentRow(0)

    def _show(self, item, _previous=None):
        if item is not None:
            title, body = TOPICS[item.data(Qt.UserRole)]
            self.text.setHtml(f"<h3>{title}</h3>{body}")


def confirm_host_key(parent, unknown):
    """True only after an explicit «Ключ совпадает»."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning)
    box.setWindowTitle("Новый сервер: проверь отпечаток")
    box.setTextFormat(Qt.RichText)
    box.setText(f"Первое подключение к <b>{unknown.host}:{unknown.port}</b>.<br><br>"
                f"Тип ключа: <code>{unknown.keytype}</code><br>"
                f"Отпечаток: <b><code>{unknown.fingerprint}</code></b>")
    box.setInformativeText(HOST_KEY_HELP)
    box.setTextInteractionFlags(Qt.TextSelectableByMouse)
    accept = box.addButton("Ключ совпадает, подключиться", QMessageBox.AcceptRole)
    box.addButton("Отмена", QMessageBox.RejectRole)
    box.setDefaultButton(box.buttons()[-1])
    box.exec()
    return box.clickedButton() is accept


def confirm(parent, title, text, action="Продолжить"):
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Question)
    box.setWindowTitle(title)
    box.setText(text)
    yes = box.addButton(action, QMessageBox.AcceptRole)
    cancel = box.addButton("Отмена", QMessageBox.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is yes


def error(parent, title, text):
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Critical)
    box.setWindowTitle(title)
    box.setText(text)
    box.exec()


def text_label(text):
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return label

"""Server list and connection form."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QLabel,
                               QLineEdit, QListWidget, QListWidgetItem, QPushButton, QRadioButton, QSpinBox,
                               QVBoxLayout, QWidget)

from ..core.secrets import Credentials
from ..core.settings import AUTH_KEY, AUTH_PASSWORD, ServerProfile
from .dialogs import confirm, help_button


class ConnectPage(QWidget):
    connect_requested = Signal(object, object)  # ServerProfile, Credentials
    forget_key_requested = Signal(object)
    remove_requested = Signal(object)

    def __init__(self, settings, secrets):
        super().__init__()
        self.settings, self.secrets = settings, secrets
        self._current = None
        layout = QHBoxLayout(self)

        left = QVBoxLayout()
        left.addWidget(QLabel("<b>Серверы</b>"))
        self.servers = QListWidget()
        self.servers.currentItemChanged.connect(self._select)
        left.addWidget(self.servers, 1)
        row = QHBoxLayout()
        add = QPushButton("Добавить")
        add.clicked.connect(self.new_server)
        self.delete = QPushButton("Удалить")
        self.delete.clicked.connect(self._remove)
        row.addWidget(add)
        row.addWidget(self.delete)
        left.addLayout(row)
        self.forget = QPushButton("Забыть ключ сервера…")
        self.forget.setToolTip("Только если сервер переустановлен и ты сверил новый отпечаток у хостера")
        self.forget.clicked.connect(self._forget_key)
        left.addWidget(self.forget)
        layout.addLayout(left, 1)

        form_box = QGroupBox("Российский сервер (контроллер)")
        form = QFormLayout(form_box)
        self.name = QLineEdit()
        self.name.setPlaceholderText("необязательно, например «Москва»")
        self.host = QLineEdit()
        self.host.setPlaceholderText("IP или имя, например 203.0.113.10")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(22)
        self.user = QLineEdit("root")
        host_row = QHBoxLayout()
        host_row.addWidget(self.host, 1)
        host_row.addWidget(help_button(self, "fingerprint"))
        form.addRow("Название", self.name)
        form.addRow("Адрес", host_row)
        form.addRow("Порт SSH", self.port)
        form.addRow("Пользователь", self.user)

        auth_row = QHBoxLayout()
        self.by_password = QRadioButton("Пароль")
        self.by_key = QRadioButton("Ключ")
        self.by_password.setChecked(True)
        group = QButtonGroup(self)
        group.addButton(self.by_password)
        group.addButton(self.by_key)
        auth_row.addWidget(self.by_password)
        auth_row.addWidget(self.by_key)
        auth_row.addStretch(1)
        auth_row.addWidget(help_button(self, "auth"))
        auth_row.addWidget(help_button(self, "ssh-key", "Как сделать ключ"))
        form.addRow("Вход", auth_row)

        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        form.addRow("Пароль", self.password)
        key_row = QHBoxLayout()
        self.key_path = QLineEdit()
        self.key_path.setPlaceholderText("например C:\\Users\\ИМЯ\\.ssh\\id_ed25519")
        browse = QPushButton("Обзор…")
        browse.clicked.connect(self._browse)
        key_row.addWidget(self.key_path, 1)
        key_row.addWidget(browse)
        self.key_widget = QWidget()
        self.key_widget.setLayout(key_row)
        key_row.setContentsMargins(0, 0, 0, 0)
        form.addRow("Файл ключа", self.key_widget)
        self.passphrase = QLineEdit()
        self.passphrase.setEchoMode(QLineEdit.Password)
        self.passphrase.setPlaceholderText("если ключ защищён паролем")
        form.addRow("Passphrase", self.passphrase)
        self.sudo = QLineEdit()
        self.sudo.setEchoMode(QLineEdit.Password)
        self.sudo.setPlaceholderText("для входа по ключу не под root")
        form.addRow("Пароль sudo", self.sudo)
        self.remember = QCheckBox("Запомнить пароли в Диспетчере учётных данных Windows")
        form.addRow("", self.remember)

        self.message = QLabel()
        self.message.setWordWrap(True)
        self.message.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.message.setStyleSheet("color: #b00020")
        form.addRow(self.message)
        buttons = QHBoxLayout()
        self.connect_button = QPushButton("Подключиться")
        self.connect_button.setDefault(True)
        self.connect_button.clicked.connect(self._connect)
        buttons.addStretch(1)
        buttons.addWidget(self.connect_button)
        form.addRow(buttons)
        hint = QLabel("Бота ещё нет? Добавь чистый российский VPS, подключись и выбери «Установить новый каскад» "
                      "на вкладке «Мастера». Перед установкой: домены и порты — кнопки ниже.")
        hint.setWordWrap(True)
        form.addRow(hint)
        prep = QHBoxLayout()
        prep.addWidget(help_button(self, "dns", "Домены и DNS"))
        prep.addWidget(help_button(self, "ports", "Порты"))
        prep.addStretch(1)
        form.addRow(prep)

        right = QVBoxLayout()
        right.addWidget(form_box)
        right.addStretch(1)
        layout.addLayout(right, 2)

        self.by_password.toggled.connect(self._auth_changed)
        self.user.textChanged.connect(self._auth_changed)
        self.reload()

    # ----------------------------------------------------------------- list
    def reload(self, select=None):
        self.servers.blockSignals(True)
        self.servers.clear()
        for server in self.settings.servers:
            item = QListWidgetItem(server.title)
            item.setData(Qt.UserRole, server.id)
            self.servers.addItem(item)
        self.servers.blockSignals(False)
        target = select or self.settings.last_server
        for row in range(self.servers.count()):
            if self.servers.item(row).data(Qt.UserRole) == target:
                self.servers.setCurrentRow(row)
                break
        else:
            if self.servers.count():
                self.servers.setCurrentRow(0)
            else:
                self.new_server()
        self._buttons()

    def _buttons(self):
        has = self.settings.find(self._current) is not None if self._current else False
        self.delete.setEnabled(has)
        self.forget.setEnabled(has)

    def _select(self, item, _previous=None):
        if item is None:
            return
        profile = self.settings.find(item.data(Qt.UserRole))
        if profile:
            self._fill(profile)

    def new_server(self):
        self.servers.clearSelection()
        self._fill(ServerProfile(host=""))
        self._current = None
        self._buttons()
        self.host.setFocus()

    def _fill(self, profile):
        self._current = profile.id if self.settings.find(profile.id) else None
        self.name.setText(profile.name)
        self.host.setText(profile.host)
        self.port.setValue(profile.port)
        self.user.setText(profile.user)
        (self.by_key if profile.auth == AUTH_KEY else self.by_password).setChecked(True)
        self.key_path.setText(profile.key_path)
        self.remember.setChecked(profile.remember)
        credentials = self.secrets.load(profile) if profile.host else Credentials()
        self.password.setText(credentials.password)
        self.passphrase.setText(credentials.passphrase)
        self.sudo.setText(credentials.sudo)
        self.message.clear()
        self._auth_changed()
        self._buttons()

    def _auth_changed(self, *_):
        key = self.by_key.isChecked()
        self.password.setEnabled(not key)
        self.key_widget.setEnabled(key)
        self.passphrase.setEnabled(key)
        self.sudo.setEnabled(key and self.user.text().strip() != "root")

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Закрытый ключ SSH", self.key_path.text() or "",
                                              "Все файлы (*)")
        if path:
            if path.endswith(".pub"):
                self.show_error("Это открытый ключ (.pub). Нужен файл без .pub — закрытый ключ.")
                return
            self.key_path.setText(path)

    def _remove(self):
        profile = self.settings.find(self._current) if self._current else None
        if profile and confirm(self, "Удалить сервер из списка",
                               f"Убрать «{profile.title}» из списка программы? На сервере ничего не изменится; "
                               "сохранённые пароли этого сервера будут удалены.", "Удалить"):
            self.remove_requested.emit(profile)

    def _forget_key(self):
        profile = self.settings.find(self._current) if self._current else None
        if profile and confirm(self, "Забыть ключ сервера",
                               "Программа забудет подтверждённый ключ этого сервера и при следующем подключении "
                               "снова покажет отпечаток. Делай это, только если сервер переустановлен и новый "
                               "отпечаток ты сверишь в консоли хостера.", "Забыть ключ"):
            self.forget_key_requested.emit(profile)

    # -------------------------------------------------------------- connect
    def profile(self):
        existing = self.settings.find(self._current) if self._current else None
        profile = ServerProfile(host=self.host.text().strip(), port=self.port.value(),
                                user=self.user.text().strip(), auth=AUTH_KEY if self.by_key.isChecked() else AUTH_PASSWORD,
                                key_path=self.key_path.text().strip() if self.by_key.isChecked() else "",
                                name=self.name.text().strip(), remember=self.remember.isChecked())
        if existing:
            profile.id = existing.id
        return profile

    def credentials(self):
        key = self.by_key.isChecked()
        return Credentials(password="" if key else self.password.text(),
                           passphrase=self.passphrase.text() if key else "",
                           sudo=self.sudo.text() if key else "")

    def _connect(self):
        profile = self.profile()
        problem = profile.validate()
        if not problem and profile.auth == AUTH_PASSWORD and not self.password.text():
            problem = "Введи пароль."
        if problem:
            self.show_error(problem)
            return
        self.message.clear()
        self.connect_requested.emit(profile, self.credentials())

    def show_error(self, text):
        self.message.setText(text)

    def set_busy(self, busy):
        self.connect_button.setEnabled(not busy)
        self.connect_button.setText("Подключение…" if busy else "Подключиться")

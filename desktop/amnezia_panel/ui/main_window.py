"""Main window: connection screen, then the panel."""
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QHBoxLayout, QLabel, QMainWindow, QMessageBox, QPushButton, QStackedWidget, QVBoxLayout, QWidget

from .. import __version__
from ..core import release
from ..core.known_hosts import KnownHosts
from ..core.secrets import SecretStore
from ..core.settings import SettingsError, SettingsStore
from ..core.ssh import HostKeyChanged, HostKeyUnknown, Session, SshError
from . import tasks
from .connect_page import ConnectPage
from .dialogs import confirm, confirm_host_key, error
from .panel_page import PanelPage


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"Amnezia Control {__version__}")
        self.resize(1100, 720)
        self.store = SettingsStore()
        self.settings = self.store.load()
        self.secrets = SecretStore()
        self.known_hosts = KnownHosts()
        self.session = None

        central = QWidget()
        layout = QVBoxLayout(central)
        bar = QHBoxLayout()
        self.connection = QLabel("Не подключено")
        self.disconnect_button = QPushButton("Отключиться")
        self.disconnect_button.clicked.connect(self.disconnect)
        self.disconnect_button.hide()
        updates = QPushButton("Проверить обновления программы")
        updates.clicked.connect(lambda: self.check_updates(quiet=False))
        bar.addWidget(self.connection, 1)
        bar.addWidget(self.disconnect_button)
        bar.addWidget(updates)
        layout.addLayout(bar)
        self.pages = QStackedWidget()
        self.connect_page = ConnectPage(self.settings, self.secrets)
        self.panel = PanelPage(self.settings, self.save_settings)
        self.pages.addWidget(self.connect_page)
        self.pages.addWidget(self.panel)
        layout.addWidget(self.pages, 1)
        self.setCentralWidget(central)

        self.connect_page.connect_requested.connect(self.connect_to)
        self.connect_page.remove_requested.connect(self.remove_server)
        self.connect_page.forget_key_requested.connect(self.forget_key)
        self.check_updates(quiet=True)

    def save_settings(self):
        try:
            self.store.save(self.settings)
        except OSError:
            error(self, "Настройки", "Не удалось сохранить настройки в папку программы.")

    # ------------------------------------------------------------ servers
    def remove_server(self, profile):
        self.secrets.forget(profile)
        self.settings.remove(profile.id)
        self.save_settings()
        self.connect_page.reload()

    def forget_key(self, profile):
        self.known_hosts.forget(profile.host, profile.port)
        QMessageBox.information(self, "Ключ забыт", "При следующем подключении программа покажет отпечаток — "
                                "сверь его в консоли хостера.")

    # --------------------------------------------------------- connecting
    def connect_to(self, profile, credentials):
        try:
            self.settings.upsert(profile)
        except SettingsError as problem:
            self.connect_page.show_error(str(problem))
            return
        self.settings.last_server = profile.id
        self.save_settings()
        if not self.secrets.save(profile, credentials):
            QMessageBox.warning(self, "Запомнить", "Пароль не удалось сохранить в Диспетчере учётных данных; "
                                "в следующий раз его нужно будет ввести снова.")
        self.connect_page.reload(select=profile.id)
        session = Session(profile, credentials, self.known_hosts)
        self.connect_page.set_busy(True)
        tasks.start(lambda task: session.connect(), on_success=self._connected,
                    on_failure=lambda problem: self._connect_failed(session, problem),
                    on_done=lambda: self.connect_page.set_busy(False))

    def _connect_failed(self, session, problem):
        if isinstance(problem, HostKeyUnknown):
            if confirm_host_key(self, problem):
                try:
                    session.accept_host_key(problem)
                except (SshError, ValueError, OSError) as failure:
                    self.connect_page.show_error(str(failure))
                    return
                self.connect_page.set_busy(True)
                tasks.start(lambda task: session.connect(), on_success=self._connected,
                            on_failure=lambda again: self._connect_failed(session, again),
                            on_done=lambda: self.connect_page.set_busy(False))
            else:
                self.connect_page.show_error("Подключение отменено: отпечаток не подтверждён.")
            return
        if isinstance(problem, HostKeyChanged):
            error(self, "Ключ сервера изменился", str(problem))
        self.connect_page.show_error(str(problem))

    def _connected(self, session):
        self.session = session
        profile = session.profile
        who = "root" if session.is_root else f"{profile.user} (через sudo)"
        self.connection.setText(f"Подключено: <b>{profile.title}</b> — {profile.host}:{profile.port}, {who}")
        self.disconnect_button.show()
        self.pages.setCurrentWidget(self.panel)
        self.panel.attach(session)

    def disconnect(self):
        if not self._may_leave("Отключиться"):
            return
        self._close_session()
        self.connection.setText("Не подключено")
        self.disconnect_button.hide()
        self.pages.setCurrentWidget(self.connect_page)

    def _close_session(self):
        self.panel.detach()
        if self.session:
            self.session.close()
            self.session = None

    def _may_leave(self, action):
        if self.panel.console.running:
            text = ("В консоли идёт сеанс скрипта. Если продолжить, текущий шаг прервётся (как при закрытом окне "
                    "SSH); мастер сохраняет прогресс, его можно продолжить тем же пунктом.")
        elif self.panel.busy:
            text = ("Выполняется операция. Обновление продолжится на сервере само; другие команды могут "
                    "прерваться. VPN и маршрутизация от программы не зависят.")
        else:
            return True
        return confirm(self, action, text, action)

    def closeEvent(self, event):
        if not self._may_leave("Закрыть"):
            event.ignore()
            return
        self._close_session()
        event.accept()

    # -------------------------------------------------------------- updates
    def check_updates(self, quiet):
        def found(newer):
            if newer is None:
                if not quiet:
                    QMessageBox.information(self, "Обновления", f"Установлена последняя версия ({__version__}).")
                return
            if confirm(self, "Есть новая версия", f"Доступна версия {newer.version} (у тебя {__version__}). "
                       "Открыть страницу загрузки в браузере? Программа сама ничего не скачивает и не запускает.",
                       "Открыть страницу"):
                QDesktopServices.openUrl(QUrl(newer.url))

        def failed(_problem):
            if not quiet:
                QMessageBox.warning(self, "Обновления", "Не удалось проверить обновления: нет связи с GitHub. "
                                    f"Страница выпусков: {release.RELEASES_PAGE}")

        tasks.start(lambda task: release.check(), on_success=found, on_failure=failed)

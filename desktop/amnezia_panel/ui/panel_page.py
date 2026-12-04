"""Panel for a connected controller: status, logs, backups, maintenance, wizards, help."""
import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QLabel,
                               QLineEdit, QPlainTextEdit, QPushButton, QScrollArea, QTabWidget, QToolButton,
                               QVBoxLayout, QWidget)

from ..core import commands
from ..core import status as status_model
from . import tasks
from .console import ConsoleWidget, monospace
from .dialogs import HelpPage, confirm, error, help_button, text_label

OK_COLOR, BAD_COLOR = "#1b7f3b", "#b00020"


def _output_box():
    box = QPlainTextEdit()
    box.setReadOnly(True)
    box.setFont(monospace())
    box.setMaximumBlockCount(20000)
    return box


def _append(box, text):
    cursor = box.textCursor()
    cursor.movePosition(cursor.End)
    cursor.insertText(text)
    box.setTextCursor(cursor)
    box.ensureCursorVisible()


def _clear_form(form):
    while form.rowCount():
        form.removeRow(0)


def _value(text, ok=None):
    label = text_label(text)
    if ok is True:
        label.setStyleSheet(f"color: {OK_COLOR}")
    elif ok is False:
        label.setStyleSheet(f"color: {BAD_COLOR}; font-weight: bold")
    return label


class PanelPage(QWidget):
    busy_changed = Signal(bool)

    def __init__(self, settings, save_settings):
        super().__init__()
        self.session = None
        self.settings, self.save_settings = settings, save_settings
        self.busy = False
        self._operation_buttons = []
        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        self.tabs.addTab(self._status_tab(), "Состояние")
        self.tabs.addTab(self._logs_tab(), "Журналы")
        self.tabs.addTab(self._backup_tab(), "Копии")
        self.tabs.addTab(self._maintenance_tab(), "Обслуживание")
        self.tabs.addTab(self._wizards_tab(), "Мастера")
        self.tabs.addTab(HelpPage(), "Справка")

    def attach(self, session):
        self.session = session
        self.console.stop()
        self.refresh_status()

    def detach(self):
        self.console.stop()
        self.session = None

    def _operation(self, button):
        self._operation_buttons.append(button)
        return button

    def _set_busy(self, busy):
        self.busy = busy
        for button in self._operation_buttons:
            button.setEnabled(not busy)
        for button in self.flow_buttons:
            button.setEnabled(not busy and not self.console.running)
        self.busy_changed.emit(busy)

    def _run(self, fn, *, output=None, on_success=None, label=None):
        """One server operation at a time; the UI stays responsive."""
        if self.busy or self.session is None:
            return None
        self._set_busy(True)
        if label is not None:
            label.setText("Выполняется…")

        def failed(problem):
            if label is not None:
                label.setText(str(problem))
            if output is not None:
                _append(output, f"\n✘ {problem}\n")
            if label is None and output is None:
                error(self, "Ошибка", str(problem))

        return tasks.start(fn, on_output=(lambda text: _append(output, text)) if output is not None else None,
                           on_success=on_success, on_failure=failed, on_done=lambda: self._set_busy(False))

    # ================================================================ status
    def _status_tab(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        top = QHBoxLayout()
        self.refresh_button = self._operation(QPushButton("Обновить состояние"))
        self.refresh_button.clicked.connect(self.refresh_status)
        self.status_note = QLabel()
        self.status_note.setWordWrap(True)
        top.addWidget(self.refresh_button)
        top.addWidget(self.status_note, 1)
        outer.addLayout(top)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body = QWidget()
        column = QVBoxLayout(body)
        summary = QGroupBox("Контроллер")
        self.summary = QFormLayout(summary)
        column.addWidget(summary)
        foreign = QGroupBox("Зарубежный сервер")
        self.foreign = QFormLayout(foreign)
        column.addWidget(foreign)
        monitor = QGroupBox("Каналы до зарубежного сервера")
        self.monitor = QFormLayout(monitor)
        column.addWidget(monitor)
        self.details_toggle = QToolButton()
        self.details_toggle.setText("Технические подробности")
        self.details_toggle.setCheckable(True)
        self.details_toggle.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.details_toggle.setArrowType(Qt.RightArrow)
        self.details = _output_box()
        self.details.setMinimumHeight(220)
        self.details.hide()
        self.details_toggle.toggled.connect(self._toggle_details)
        column.addWidget(self.details_toggle)
        column.addWidget(self.details)
        column.addStretch(1)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)
        return page

    def _toggle_details(self, shown):
        self.details.setVisible(shown)
        self.details_toggle.setArrowType(Qt.DownArrow if shown else Qt.RightArrow)

    def refresh_status(self):
        session = self.session
        self._run(lambda task: session.run(commands.status(), cancel=task.cancel),
                  on_success=self._show_status, label=self.status_note)

    def _show_status(self, result):
        state = status_model.parse(result.output)
        self.status_note.setText("Данные получены." if result.ok else "Часть данных недоступна.")
        _clear_form(self.summary)
        working = state.installed == "yes" and state.bot_running and state.facts_available
        self.summary.addRow("Режим", _value(status_model.mode_text(state), True if working and state.mode == "active"
                                            else (None if working else False)))
        if state.facts_available:
            self.summary.addRow("Пользователи / устройства", _value(f"{state.users} / {state.devices}"))
            protocols = "не установлены" if not state.protocols else ", ".join(state.protocols)
            self.summary.addRow("Протоколы", _value(protocols if state.protocols is not None else "—"))
            self.summary.addRow("IP контроллера", _value(state.controller_ip or "—"))
        for service, run_state, text in state.services:
            self.summary.addRow(f"Служба {service}", _value(text, run_state == "running"))
        if state.code:
            self.summary.addRow("Код", _value(state.code))
        if state.disk:
            self.summary.addRow("Свободно на диске", _value(state.disk))

        _clear_form(self.foreign)
        if not state.foreign:
            self.foreign.addRow(_value("не подключён" if state.facts_available else "нет данных"))
        for node in state.foreign:
            self.foreign.addRow("Название", _value(node.name))
            for role, title in status_model.ROLES.items():
                self.foreign.addRow(title, _value(node.endpoints.get(role, "не назначен")))
            stale = node.report_stale if node.reported else (False if node.reported is False else None)
            self.foreign.addRow("Отчёт агента", _value(status_model.report_text(node),
                                                        None if stale is None else not stale))

        _clear_form(self.monitor)
        for label, text, ok in status_model.monitor_lines(state.link_monitor):
            self.monitor.addRow(label, _value(text, ok))

        parts = []
        if state.text:
            parts.append(state.text)
        if state.services:
            parts.append("Службы:\n" + "\n".join("  " + "  ".join(item) for item in state.services))
        if state.containers:
            parts.append("VPN-контейнеры:\n" + "\n".join("  " + "  ".join(item) for item in state.containers))
        if not state.facts_available and state.sections.get("json"):
            parts.append("Ответ status --json:\n" + state.sections["json"][-2000:])
        self.details.setPlainText("\n\n".join(parts) or "Нет данных.")

    # ================================================================== logs
    def _logs_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        row = QHBoxLayout()
        self.log_service = QComboBox()
        for key, title in commands.SERVICES.items():
            self.log_service.addItem(title, key)
        load = self._operation(QPushButton(f"Показать последние {commands.LOG_LINES} строк"))
        load.clicked.connect(self._load_logs)
        row.addWidget(self.log_service, 1)
        row.addWidget(load)
        layout.addLayout(row)
        self.log_output = _output_box()
        self.log_output.setLineWrapMode(QPlainTextEdit.NoWrap)
        layout.addWidget(self.log_output, 1)
        return page

    def _load_logs(self):
        session, service = self.session, self.log_service.currentData()
        self.log_output.clear()
        self._run(lambda task: session.run(commands.logs(service), cancel=task.cancel),
                  on_success=lambda result: self.log_output.setPlainText(result.output or "Журнал пуст."),
                  output=self.log_output)

    # =============================================================== backups
    def _backup_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        intro = QHBoxLayout()
        intro.addWidget(text_label("Полная копия: база, протоколы и .env без токена. Секреты каскада не входят — "
                                   "для переезда есть «Перенос на другой сервер» на вкладке «Мастера»."), 1)
        intro.addWidget(help_button(self, "backups"))
        layout.addLayout(intro)
        self.backup_send = QCheckBox("Отправить админам в Telegram")
        self.backup_download = QCheckBox("Скачать на этот компьютер")
        self.backup_download.setChecked(True)
        folder = QHBoxLayout()
        self.backup_dir = QLineEdit(self.settings.download_dir or os.path.join(os.path.expanduser("~"), "Downloads"))
        browse = QPushButton("Папка…")
        browse.clicked.connect(self._choose_folder)
        folder.addWidget(QLabel("Папка:"))
        folder.addWidget(self.backup_dir, 1)
        folder.addWidget(browse)
        create = self._operation(QPushButton("Сделать копию"))
        create.clicked.connect(self._backup)
        layout.addWidget(self.backup_send)
        layout.addWidget(self.backup_download)
        layout.addLayout(folder)
        layout.addWidget(create)
        self.backup_output = _output_box()
        layout.addWidget(self.backup_output, 1)
        return page

    def _choose_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Куда сохранять копии", self.backup_dir.text())
        if path:
            self.backup_dir.setText(path)

    def _backup(self):
        session, send = self.session, self.backup_send.isChecked()
        download, folder = self.backup_download.isChecked(), self.backup_dir.text().strip()
        if download:
            if not folder or not os.path.isdir(folder):
                error(self, "Папка не найдена", "Выбери существующую папку для копии.")
                return
            self.settings.download_dir = folder
            self.save_settings()
        self.backup_output.clear()

        def work(task):
            task.emit("Создаю копию на сервере…\n")
            result = session.run(commands.backup(send), cancel=task.cancel)
            if not result.ok:
                tail = result.output.strip().splitlines()[-3:]
                raise commands_error("Копию сделать не удалось." + ("\n" + "\n".join(tail) if tail else ""))
            try:
                _, host_path, sent = commands.parse_backup(result.output)
            except ValueError:
                raise commands_error("Сервер не сообщил, где копия.") from None
            task.emit(f"✔ Копия на сервере: {host_path}\n")
            if send:
                task.emit(f"✔ Отправлено админам: {sent or 0}\n")
            if download:
                local = os.path.join(folder, os.path.basename(host_path))
                task.emit("Скачиваю…\n")
                session.download(host_path, local, cancel=task.cancel)
                task.emit(f"✔ Сохранено: {local}\n")
            return True

        self._run(work, output=self.backup_output)

    # =========================================================== maintenance
    def _maintenance_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        update_box = QGroupBox("Обновление")
        update_layout = QVBoxLayout(update_box)
        update_layout.addWidget(text_label(
            "Как «Обновить бота» в меню: git pull, пересборка и перезапуск служб бота. VPN не прерывается. "
            "Обновление продолжится на сервере, даже если закрыть программу."))
        update = self._operation(QPushButton("Обновить бота"))
        update.clicked.connect(self._update)
        update_layout.addWidget(update)
        layout.addWidget(update_box)

        restart_box = QGroupBox("Перезапуск")
        restart_layout = QVBoxLayout(restart_box)
        restart_layout.addWidget(text_label("Перезапускаются только службы бота (docker compose). VPN-контейнеры, "
                                            "каналы и маршрутизация не трогаются."))
        row = QHBoxLayout()
        self.restart_service = QComboBox()
        for key, title in commands.SERVICES.items():
            self.restart_service.addItem(title, key)
        one = self._operation(QPushButton("Перезапустить службу"))
        one.clicked.connect(lambda: self._restart(self.restart_service.currentData()))
        row.addWidget(self.restart_service, 1)
        row.addWidget(one)
        restart_layout.addLayout(row)
        everything = self._operation(QPushButton("Перезапустить все службы бота…"))
        everything.clicked.connect(lambda: self._restart(None))
        restart_layout.addWidget(everything)
        layout.addWidget(restart_box)
        self.maintenance_output = _output_box()
        layout.addWidget(self.maintenance_output, 1)
        return page

    def _update(self):
        if not confirm(self, "Обновить бота", "Обновить код бота и перезапустить его службы? Бот перестанет "
                       "отвечать на минуту-две, VPN продолжит работать.", "Обновить"):
            return
        session = self.session
        self.maintenance_output.clear()
        self._run(lambda task: _checked(session.run(commands.update(), on_output=task.emit, cancel=task.cancel),
                                        "Обновление завершилось с ошибкой."),
                  output=self.maintenance_output, on_success=self._after_maintenance)

    def _restart(self, service):
        title = commands.SERVICES.get(service, "все службы бота")
        text = (f"Перезапустить «{title}»?" if service else
                "Перезапустить все службы бота (bot, worker, node-controller)? Бот перестанет отвечать на время "
                "перезапуска, отчёты зарубежного сервера подождут. VPN не прерывается.")
        if not confirm(self, "Перезапуск", text, "Перезапустить"):
            return
        session = self.session
        self.maintenance_output.clear()
        self._run(lambda task: _checked(session.run(commands.restart(service), on_output=task.emit,
                                                    cancel=task.cancel), "Перезапуск не удался."),
                  output=self.maintenance_output, on_success=self._after_maintenance)

    def _after_maintenance(self, _result):
        _append(self.maintenance_output, "\n✔ Готово. Проверяю состояние…\n")
        self.tabs.setCurrentIndex(0)
        self.refresh_status()

    # =============================================================== wizards
    def _wizards_tab(self):
        page = QWidget()
        layout = QHBoxLayout(page)
        column = QVBoxLayout()
        self.flow_buttons = []
        for flow in commands.FLOWS.values():
            button = QPushButton(flow.title)
            button.setToolTip(flow.description)
            button.clicked.connect(lambda _=False, key=flow.key: self._start_flow(key))
            self.flow_buttons.append(button)
            column.addWidget(button)
            hint = text_label(flow.description)
            hint.setStyleSheet("color: #555")
            column.addWidget(hint)
        stop = QPushButton("Закрыть сеанс")
        stop.clicked.connect(self._stop_flow)
        column.addSpacing(12)
        column.addWidget(stop)
        column.addStretch(1)
        side = QWidget()
        side.setLayout(column)
        side.setMaximumWidth(300)
        layout.addWidget(side)
        self.console = ConsoleWidget()
        self.console.finished.connect(self._flow_finished)
        layout.addWidget(self.console, 1)
        return page

    def _start_flow(self, key):
        flow = commands.FLOWS[key]
        if self.busy or self.session is None or self.console.running:
            return
        if key == "remove" and not confirm(self, flow.title, "Откроется меню удаления: скрипт спросит, остановить "
                                           "бота или удалить проект полностью, и попросит подтверждение.", "Открыть"):
            return
        try:
            driver = self.session.open_console(flow)
        except Exception as problem:
            error(self, flow.title, str(problem))
            return
        self.console.start(driver, f"<b>{flow.title}</b> — {flow.description} Отвечай на вопросы в поле ввода.")
        self._set_busy(False)

    def _stop_flow(self):
        if self.console.running and not confirm(self, "Закрыть сеанс", "Скрипт ещё работает. Закрыть сеанс? Это "
                                                "как закрыть окно SSH: текущий шаг прервётся, прогресс мастера "
                                                "сохраняется, и его можно продолжить тем же пунктом.", "Закрыть"):
            return
        self.console.stop()
        self._set_busy(False)

    def _flow_finished(self, _code):
        self._set_busy(False)


def commands_error(text):
    from ..core.ssh import SshError
    return SshError(text)


def _checked(result, message):
    if not result.ok:
        raise commands_error(f"{message} Код {result.code}; подробности выше.")
    return result

import os
import sys
import time
import socket
import sqlite3
import subprocess
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime

import psutil
from PySide6.QtCore import Qt, QTimer, QSettings, QPoint, QSize
from PySide6.QtGui import QAction, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QTableWidget, QTableWidgetItem, QTabWidget,
    QHeaderView, QSystemTrayIcon, QMenu, QStyle, QMessageBox,
    QDialog, QDialogButtonBox, QCheckBox, QAbstractItemView
)

APP_NAME = "NetMonitor"
APPDATA = Path(os.environ.get("APPDATA", str(Path.home())))
DB_FILE = APPDATA / APP_NAME / "netmonitor.db"
POLL_MS = 2000

# Эти процессы нельзя завершать из интерфейса NetMonitor.
CRITICAL_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
    "fontdrvhost.exe", "dwm.exe", "sihost.exe", "taskhostw.exe",
    "system idle process"
}


def safe_process_info(proc):
    try:
        with proc.oneshot():
            return {
                "pid": proc.pid,
                "name": proc.name() or "Unknown",
                "exe": proc.exe() or "",
                "create_time": proc.create_time(),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied,
            psutil.ZombieProcess, OSError):
        return None


def format_speed(value):
    value = max(0.0, float(value))
    for unit in ("Б/с", "КБ/с", "МБ/с", "ГБ/с"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} ГБ/с"


class SpeedGraph(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.samples = deque(maxlen=90)
        self.setMinimumHeight(75)

    def add_sample(self, value):
        self.samples.append(max(0.0, float(value)))
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area = self.rect().adjusted(8, 8, -8, -8)
        painter.setPen(QPen(Qt.GlobalColor.gray, 1))
        painter.drawRect(area)
        if len(self.samples) < 2:
            painter.drawText(area, Qt.AlignmentFlag.AlignCenter, "График суммарной скорости сети")
            return
        peak = max(max(self.samples), 1.0)
        points = []
        for i, value in enumerate(self.samples):
            x = area.left() + i * area.width() / (len(self.samples) - 1)
            y = area.bottom() - value / peak * area.height()
            points.append((int(x), int(y)))
        painter.setPen(QPen(Qt.GlobalColor.darkGreen, 2))
        for first, second in zip(points, points[1:]):
            painter.drawLine(first[0], first[1], second[0], second[1])


class ConnectionDialog(QDialog):
    def __init__(self, app_info, parent=None):
        super().__init__(parent)
        tr = parent.t if parent and hasattr(parent, "t") else (lambda key: key)
        self.setWindowTitle(f"{tr('connections')}: {app_info['name']}")
        self.resize(760, 380)
        self.app_info = app_info
        layout = QVBoxLayout(self)

        summary = QLabel(
            f"{app_info['name']} | PID: {', '.join(map(str, app_info['pids']))} | "
            f"{tr('connections')}: {len(app_info['connections'])}"
        )
        summary.setWordWrap(True)
        layout.addWidget(summary)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["PID", tr("protocol"), tr("remote_ip"), tr("port"), tr("status")]
        )
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)

        for conn in app_info["connections"]:
            row = self.table.rowCount()
            self.table.insertRow(row)
            values = [conn["pid"], conn["protocol"], conn["ip"],
                      conn["port"], conn["status"]]
            for col, value in enumerate(values):
                self.table.setItem(row, col, QTableWidgetItem(str(value)))
        layout.addWidget(self.table)

        buttons = QHBoxLayout()
        self.kill_one = QPushButton("Terminate selected PID" if parent and parent.lang == "en" else "Завершить выбранный PID")
        self.kill_all = QPushButton("Terminate all instances" if parent and parent.lang == "en" else "Завершить все экземпляры")
        buttons.addWidget(self.kill_one)
        buttons.addWidget(self.kill_all)
        layout.addLayout(buttons)

        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        layout.addWidget(close)



LANG = {
    "ru": {
        "language": "Язык / Language", "russian": "Русский", "english": "English",
        "compact": "Компактный вид", "full": "Полное окно", "download": "Загрузка", "upload": "Отдача",
        "apps_count": "Приложений", "connections_count": "Подключений", "apps": "Приложения",
        "history": "История", "settings": "Настройки", "refresh_history": "Обновить историю",
        "always_top": "Окно поверх остальных окон", "sound_enabled": "Звуковые предупреждения", "details": "Подробности подключений",
        "terminate": "Завершить процесс", "app": "Приложение", "pids": "PID / экземпляры",
        "connections": "Подключения", "file_check": "Проверка файла", "path": "Путь",
        "time": "Время", "event": "Событие", "process": "Программа", "remote_ip": "Удалённый IP",
        "port": "Порт", "protocol": "Протокол", "status": "Состояние", "signature_note": "Цвет относится только к проверке цифровой подписи файла: зелёный — подпись действительна, жёлтый — проверка не выполнена, красный — подпись не подтверждена. Красный цвет не означает автоматически, что программа является вирусом.",
        "history_note": "История запуска и завершения ведётся с момента запуска NetMonitor. События до начала наблюдения восстановить нельзя.",
        "settings_note": "Скорость загрузки и отдачи измеряется суммарно по компьютеру. Список приложений показывает соединения, но не скорость каждого процесса.",
        "running": "Мониторинг запущен. Закрытие окна сворачивает программу в трей.",
        "tray_running": "Программа продолжает работать в системном трее.", "open": "Открыть NetMonitor",
        "exit": "Полностью выйти", "confirm_exit": "Полностью завершить NetMonitor?",
        "alert_title": "Мне не нравится этот процесс", "alert_reason_miner": "Обнаружено имя, характерное для майнера",
        "alert_reason_combo": "Высокая нагрузка CPU и соединение на типичном порту майнинг-пула",
        "alert_reason_temp": "Высокая нагрузка CPU у программы из временной папки",
        "risk_high": "Высокий риск", "risk_suspicious": "Подозрительная активность",
        "monitor_started": "Наблюдение начато", "launch": "Запуск", "stop": "Завершение",
        "not_signed": "Нет цифровой подписи", "valid_signature": "Подпись действительна",
        "invalid_signature": "Подпись не подтверждена", "unknown_path": "Путь недоступен",
        "not_checked": "Проверка только в Windows", "check_failed": "Не удалось проверить",
        "access_denied": "Недостаточно прав для полного списка соединений. Запусти NetMonitor от имени администратора.",
        "risk_disclaimer": "Предупреждения основаны на признаках и не являются доказательством заражения.",
        "active_udp": "Активный UDP", "unknown": "Неизвестно", "no_path": "Путь недоступен",
        "not_responding": "Процесс не отвечает", "force_kill": "{name} не завершился. Принудительно завершить?",
        "already_stopped": "Процесс уже завершён", "already_stopped_msg": "Выбранный процесс уже не работает.",
        "kill_error": "Ошибка завершения", "choose_pid": "Выбор PID", "choose_pid_msg": "Выбери строку подключения, чтобы определить PID.",
        "all_instances": "все экземпляры",
        "protected_title": "Защита процесса", "protected_msg": "Процесс {name} (PID {pid}) защищён от завершения.",
        "need_admin": "Недостаточно прав", "need_admin_msg": "Windows запретила завершение. Запусти NetMonitor от имени администратора.",
        "select_app": "Выбор приложения", "select_app_msg": "Сначала выбери приложение в таблице.",
        "confirm": "Подтверждение", "confirm_kill": "Завершить {target} программы {name}? Несохранённые данные могут быть потеряны. Если это VPN/proxy, туннель отключится.",
    },
    "en": {
        "language": "Language / Язык", "russian": "Русский", "english": "English",
        "compact": "Compact view", "full": "Full window", "download": "Download", "upload": "Upload",
        "apps_count": "Apps", "connections_count": "Connections", "apps": "Applications",
        "history": "History", "settings": "Settings", "refresh_history": "Refresh history",
        "always_top": "Always on top", "sound_enabled": "Sound alerts", "details": "Connection details",
        "terminate": "Terminate process", "app": "Application", "pids": "PID / instances",
        "connections": "Connections", "file_check": "File signature", "path": "Path",
        "time": "Time", "event": "Event", "process": "Process", "remote_ip": "Remote IP",
        "port": "Port", "protocol": "Protocol", "status": "Status", "signature_note": "Color refers only to the file's digital signature: green means valid, yellow means unchecked or unavailable, red means the signature is not verified. Red does not automatically mean malware.",
        "history_note": "Process start and exit events are recorded from the moment NetMonitor starts. Earlier events cannot be recovered.",
        "settings_note": "Download and upload rates are measured for the whole computer. The application list shows connections, not per-process bandwidth.",
        "running": "Monitoring is active. Closing the window minimizes NetMonitor to the system tray.",
        "tray_running": "NetMonitor is still running in the system tray.", "open": "Open NetMonitor",
        "exit": "Exit completely", "confirm_exit": "Completely exit NetMonitor?",
        "alert_title": "I don't like this process", "alert_reason_miner": "Process name matches a known cryptocurrency miner",
        "alert_reason_combo": "High CPU usage combined with a connection to a common mining-pool port",
        "alert_reason_temp": "High CPU usage by an executable in a temporary folder",
        "risk_high": "High risk", "risk_suspicious": "Suspicious activity",
        "monitor_started": "Monitoring started", "launch": "Started", "stop": "Stopped",
        "not_signed": "Not digitally signed", "valid_signature": "Signature is valid",
        "invalid_signature": "Signature not verified", "unknown_path": "Path unavailable",
        "not_checked": "Signature check is available on Windows only", "check_failed": "Could not verify",
        "access_denied": "Full connection list requires elevated permissions. Run NetMonitor as administrator.",
        "risk_disclaimer": "Alerts are based on indicators and do not prove that a process is malware.",
        "active_udp": "Active UDP", "unknown": "Unknown", "no_path": "Path unavailable",
        "not_responding": "Process not responding", "force_kill": "{name} did not exit. Force termination?",
        "already_stopped": "Process already stopped", "already_stopped_msg": "The selected process is no longer running.",
        "kill_error": "Termination error", "choose_pid": "Select PID", "choose_pid_msg": "Select a connection row to identify the PID.",
        "all_instances": "all instances",
        "protected_title": "Process protection", "protected_msg": "Process {name} (PID {pid}) is protected from termination.",
        "need_admin": "Insufficient permissions", "need_admin_msg": "Windows denied termination. Run NetMonitor as administrator.",
        "select_app": "Select application", "select_app_msg": "Select an application in the table first.",
        "confirm": "Confirmation", "confirm_kill": "Terminate {target} of {name}? Unsaved data may be lost. If this is a VPN/proxy, the tunnel will disconnect.",
    }
}

MINER_NAMES = {"xmrig", "xmrig.exe", "lolminer", "lolminer.exe", "phoenixminer", "phoenixminer.exe", "nbminer", "nbminer.exe", "t-rex", "t-rex.exe", "gminer", "gminer.exe", "teamredminer", "teamredminer.exe", "minerd", "minerd.exe", "nanominer", "nanominer.exe"}
MINING_PORTS = {3333, 4444, 5555, 7777, 14444, 14433, 9999, 3256}

class NetMonitor(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1050, 680)
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)

        self.settings = QSettings("NetMonitor", "NetMonitor")
        self.lang = self.settings.value("language", "ru")
        if self.lang not in LANG:
            self.lang = "ru"
        self.cpu_high_counts = defaultdict(int)
        self.alerted_processes = set()
        self.last_alert_at = {}
        self.connection_access_denied = False
        self.sound_enabled = self.settings.value("sound_enabled", True, type=bool)
        self.allow_exit = False
        self.compact = False
        self.previous_io = psutil.net_io_counters()
        self.last_down_text = "0 Б/с"
        self.last_up_text = "0 Б/с"
        self.last_io_time = time.monotonic()
        self.current_processes = {}
        self.row_data = []
        self.trust_cache = {}
        self.baseline_ready = False

        self.db = self.open_database()
        self.build_ui()
        self.build_language_menu()
        self.build_tray()
        self.restore_window()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(POLL_MS)
        self.refresh()
        self.load_history()

    def t(self, key):
        return LANG[self.lang].get(key, key)

    def set_language(self, language):
        if language not in LANG:
            return
        self.lang = language
        self.settings.setValue("language", language)
        self.retranslate_ui()
        self.load_history()

    def build_language_menu(self):
        menu = self.menuBar().addMenu(self.t("language"))
        self.language_menu = menu
        self.ru_action = QAction("Русский", self, checkable=True)
        self.en_action = QAction("English", self, checkable=True)
        self.ru_action.triggered.connect(lambda: self.set_language("ru"))
        self.en_action.triggered.connect(lambda: self.set_language("en"))
        menu.addAction(self.ru_action)
        menu.addAction(self.en_action)
        self.retranslate_ui()

    def retranslate_ui(self):
        if not hasattr(self, "tabs"):
            return
        self.language_menu.setTitle(self.t("language"))
        self.ru_action.setChecked(self.lang == "ru")
        self.en_action.setChecked(self.lang == "en")
        self.compact_button.setText(self.t("full") if self.compact else self.t("compact"))
        self.tabs.setTabText(0, self.t("apps"))
        self.tabs.setTabText(1, self.t("history"))
        self.tabs.setTabText(2, self.t("settings"))
        self.apps_table.setHorizontalHeaderLabels([self.t("app"), self.t("pids"), self.t("connections"), self.t("file_check"), self.t("path")])
        self.history_table.setHorizontalHeaderLabels([self.t("time"), self.t("event"), self.t("process"), "PID", self.t("path")])
        self.note_label.setText(self.t("signature_note"))
        self.history_note.setText(self.t("history_note"))
        self.top_checkbox.setText(self.t("always_top"))
        self.sound_checkbox.setText(self.t("sound_enabled"))
        self.settings_note.setText(self.t("settings_note") + " " + self.t("risk_disclaimer"))
        self.history_button.setText(self.t("refresh_history"))
        self.details_button.setText(self.t("details"))
        self.kill_button.setText(self.t("terminate"))
        self.statusBar().showMessage(self.t("running"))
        self.download_label.setText("↓ " + self.t("download") + ": " + self.last_down_text)
        self.upload_label.setText("↑ " + self.t("upload") + ": " + self.last_up_text)
        self.tray.setToolTip("NetMonitor") if hasattr(self, "tray") else None
        if hasattr(self, "show_action"):
            self.show_action.setText(self.t("open"))
            self.compact_action.setText(self.t("compact"))
            self.exit_action.setText(self.t("exit"))

    def open_database(self):
        DB_FILE.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(DB_FILE)
        db.execute("""
            CREATE TABLE IF NOT EXISTS process_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                event TEXT NOT NULL,
                process TEXT,
                pid INTEGER,
                exe_path TEXT,
                create_time REAL
            )
        """)
        db.execute("CREATE TABLE IF NOT EXISTS app_meta (key TEXT PRIMARY KEY, value TEXT)")
        db.commit()
        # Import legacy connection history only once.
        migrated = db.execute("SELECT value FROM app_meta WHERE key='legacy_history_migrated'").fetchone()
        legacy_db = Path(__file__).with_name("netmonitor.db")
        if not migrated and legacy_db.exists() and legacy_db.resolve() != DB_FILE.resolve():
            try:
                old = sqlite3.connect(legacy_db)
                tables = {row[0] for row in old.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()}
                if "history" in tables:
                    old_rows = old.execute(
                        "SELECT timestamp, process, pid, remote_ip, port, protocol FROM history"
                    ).fetchall()
                    for stamp, process, pid, ip, port, protocol in old_rows:
                        db.execute(
                            "INSERT INTO process_events(event_time,event,process,pid,exe_path,create_time) VALUES(?,?,?,?,?,?)",
                            (stamp or datetime.now().astimezone().isoformat(timespec="seconds"),
                             "Сетевое соединение / Network connection",
                             f"{process or 'Unknown'} → {ip or ''}:{port or ''} ({protocol or ''})",
                             pid, "", None)
                        )
                    db.commit()
                old.close()
                db.execute("INSERT OR REPLACE INTO app_meta(key,value) VALUES('legacy_history_migrated','1')")
                db.commit()
            except (sqlite3.Error, OSError):
                pass
        return db

    def build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)

        header = QHBoxLayout()
        title = QLabel("NETMONITOR")
        title.setFont(QFont("Arial", 19, QFont.Weight.Bold))
        header.addWidget(title)
        header.addStretch()
        self.compact_button = QPushButton("Компактный вид")
        self.compact_button.clicked.connect(self.toggle_compact)
        header.addWidget(self.compact_button)
        root.addLayout(header)

        stats = QHBoxLayout()
        self.download_label = QLabel("↓ 0 Б/с")
        self.upload_label = QLabel("↑ 0 Б/с")
        self.count_label = QLabel("Приложений: 0 | Подключений: 0")
        for label in (self.download_label, self.upload_label, self.count_label):
            label.setFont(QFont("Arial", 11, QFont.Weight.DemiBold))
            stats.addWidget(label)
        root.addLayout(stats)

        self.graph = SpeedGraph()
        root.addWidget(self.graph)

        self.tabs = QTabWidget()
        root.addWidget(self.tabs, 1)

        active_page = QWidget()
        active_layout = QVBoxLayout(active_page)
        note = QLabel(
            "Цвет относится только к проверке цифровой подписи файла: зелёный — подпись действительна, "
            "жёлтый — проверка не выполнена, красный — подпись не подтверждена. "
            "Красный цвет не означает автоматически, что программа является вирусом."
        )
        note.setWordWrap(True)
        self.note_label = note
        active_layout.addWidget(note)

        self.apps_table = QTableWidget(0, 5)
        self.apps_table.setHorizontalHeaderLabels(
            ["Приложение", "PID / экземпляры", "Подключения", "Проверка файла", "Путь"]
        )
        self.apps_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.apps_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apps_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apps_table.cellDoubleClicked.connect(self.show_selected_details)
        active_layout.addWidget(self.apps_table)

        actions = QHBoxLayout()
        details = QPushButton("Подробности подключений")
        self.details_button = details
        details.clicked.connect(self.show_selected_details)
        kill = QPushButton("Завершить процесс")
        self.kill_button = kill
        kill.clicked.connect(self.kill_selected_process)
        actions.addWidget(details)
        actions.addWidget(kill)
        active_layout.addLayout(actions)
        self.tabs.addTab(active_page, "Приложения")

        history_page = QWidget()
        history_layout = QVBoxLayout(history_page)
        history_note = QLabel(
            "История запуска и завершения ведётся с момента запуска NetMonitor. "
            "События, произошедшие до начала наблюдения, восстановить нельзя."
        )
        history_note.setWordWrap(True)
        self.history_note = history_note
        history_layout.addWidget(history_note)
        self.history_table = QTableWidget(0, 5)
        self.history_table.setHorizontalHeaderLabels(
            ["Время", "Событие", "Программа", "PID", "Путь"]
        )
        self.history_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        history_layout.addWidget(self.history_table)
        reload_history = QPushButton("Обновить историю")
        self.history_button = reload_history
        reload_history.clicked.connect(self.load_history)
        history_layout.addWidget(reload_history)
        self.tabs.addTab(history_page, "История")

        settings_page = QWidget()
        settings_layout = QVBoxLayout(settings_page)
        self.top_checkbox = QCheckBox("Окно поверх остальных окон")
        self.top_checkbox.setChecked(True)
        self.top_checkbox.stateChanged.connect(self.set_always_on_top)
        settings_layout.addWidget(self.top_checkbox)
        self.sound_checkbox = QCheckBox("Звуковые предупреждения")
        self.sound_checkbox.setChecked(self.sound_enabled)
        self.sound_checkbox.stateChanged.connect(self.set_sound_enabled)
        settings_layout.addWidget(self.sound_checkbox)
        info = QLabel(
            "Скорость загрузки и отдачи измеряется суммарно по компьютеру. "
            "Список приложений показывает соединения, но не скорость каждого процесса. "
            "Для per-app скорости нужен отдельный механизм Windows (ETW/WFP)."
        )
        info.setWordWrap(True)
        self.settings_note = info
        settings_layout.addWidget(info)
        settings_layout.addStretch()
        self.tabs.addTab(settings_page, "Настройки")
        self.statusBar().showMessage("Мониторинг запущен. Закрытие окна сворачивает программу в трей.")

    def build_tray(self):
        icon = self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon)
        self.tray = QSystemTrayIcon(icon, self)
        self.tray.setToolTip("NetMonitor")
        menu = QMenu()

        show_action = QAction("Открыть NetMonitor", self)
        self.show_action = show_action
        show_action.triggered.connect(self.show_window)
        menu.addAction(show_action)

        compact_action = QAction("Компактный вид", self)
        self.compact_action = compact_action
        compact_action.triggered.connect(self.toggle_compact)
        menu.addAction(compact_action)

        menu.addSeparator()
        exit_action = QAction("Полностью выйти", self)
        self.exit_action = exit_action
        exit_action.triggered.connect(self.exit_app)
        menu.addAction(exit_action)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.tray_clicked)
        self.tray.show()
        self.retranslate_ui()

    def restore_window(self):
        size = self.settings.value("size")
        pos = self.settings.value("pos")
        if isinstance(size, QSize):
            self.resize(size)
        if isinstance(pos, QPoint):
            self.move(pos)

    def save_window(self):
        if not self.isMinimized():
            self.settings.setValue("size", self.size())
            self.settings.setValue("pos", self.pos())

    def set_always_on_top(self, state):
        enabled = state == Qt.CheckState.Checked.value
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, enabled)
        self.show()

    def set_sound_enabled(self, state):
        self.sound_enabled = state == Qt.CheckState.Checked.value
        self.settings.setValue("sound_enabled", self.sound_enabled)

    def toggle_compact(self):
        self.compact = not self.compact
        if self.compact:
            self.tabs.hide()
            self.graph.setMaximumHeight(65)
            self.resize(390, 235)
            self.compact_button.setText(self.t("full"))
        else:
            self.tabs.show()
            self.graph.setMaximumHeight(16777215)
            self.resize(1050, 680)
            self.compact_button.setText(self.t("compact"))
        self.save_window()

    def tray_clicked(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.DoubleClick,
                      QSystemTrayIcon.ActivationReason.Trigger):
            self.show_window()

    def show_window(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        if self.allow_exit:
            self.save_window()
            event.accept()
        else:
            self.hide()
            self.tray.showMessage(
                "NetMonitor", "Программа продолжает работать в системном трее.",
                QSystemTrayIcon.MessageIcon.Information, 1800
            )
            event.ignore()

    def exit_app(self):
        answer = QMessageBox.question(
            self, self.t("exit"), self.t("confirm_exit"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.allow_exit = True
        self.timer.stop()
        self.save_window()
        self.tray.hide()
        self.db.close()
        self.close()
        QApplication.quit()

    def scan_processes(self):
        found = {}
        for proc in psutil.process_iter():
            info = safe_process_info(proc)
            if info:
                key = (info["pid"], round(info["create_time"], 3))
                found[key] = info

        if self.baseline_ready:
            old_keys = set(self.current_processes)
            new_keys = set(found)
            for key in new_keys - old_keys:
                self.log_event(self.t("launch"), found[key])
            for key in old_keys - new_keys:
                self.log_event(self.t("stop"), self.current_processes[key])
        else:
            # Первый снимок — базовый. Уже работающие процессы не записываем как новые запуски.
            self.baseline_ready = True
            self.log_event(self.t("monitor_started"), {"name": APP_NAME, "pid": os.getpid(), "exe": "", "create_time": time.time()})
        self.current_processes = found

    def log_event(self, event, info):
        try:
            self.db.execute(
                "INSERT INTO process_events(event_time,event,process,pid,exe_path,create_time) "
                "VALUES(?,?,?,?,?,?)",
                (
                    datetime.now().astimezone().isoformat(timespec="seconds"),
                    event, info.get("name", ""), info.get("pid"),
                    info.get("exe", ""), info.get("create_time")
                )
            )
            self.db.commit()
            if hasattr(self, "history_table"):
                self.load_history()
        except sqlite3.Error:
            pass

    def load_history(self):
        records = self.db.execute(
            "SELECT event_time,event,process,pid,exe_path "
            "FROM process_events ORDER BY id DESC LIMIT 1000"
        ).fetchall()
        self.history_table.setRowCount(len(records))
        for row, values in enumerate(records):
            for col, value in enumerate(values):
                self.history_table.setItem(
                    row, col, QTableWidgetItem(str(value or ""))
                )

    def collect_connections(self):
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []
            self.connection_access_denied = True

        pid_info = {}
        for key, info in self.current_processes.items():
            pid_info[info["pid"]] = info

        grouped = defaultdict(list)
        for conn in connections:
            if conn.pid is None:
                continue
            if conn.type == socket.SOCK_STREAM:
                if conn.status != psutil.CONN_ESTABLISHED:
                    continue
                protocol = "TCP"
                status = conn.status
            elif conn.type == socket.SOCK_DGRAM:
                if not conn.raddr:
                    continue
                protocol = "UDP"
                status = self.t("active_udp")
            else:
                continue

            info = pid_info.get(conn.pid)
            if not info:
                try:
                    info = safe_process_info(psutil.Process(conn.pid))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    info = None
            if not info:
                continue

            remote_ip = conn.raddr.ip if conn.raddr else ""
            remote_port = conn.raddr.port if conn.raddr else ""
            # Имя + полный путь, чтобы не смешивать разные программы с одинаковым именем.
            grouped[(info["name"], info["exe"])].append({
                "pid": conn.pid,
                "protocol": protocol,
                "ip": remote_ip,
                "port": remote_port,
                "status": status
            })
        return grouped

    def trust_label(self, exe):
        if not exe:
            return self.t("unknown_path"), "unknown"
        if exe in self.trust_cache:
            return self.trust_cache[exe]
        if not sys.platform.startswith("win"):
            result = (self.t("not_checked"), "unknown")
            self.trust_cache[exe] = result
            return result

        try:
            escaped = exe.replace("'", "''")
            command = (
                "$s=Get-AuthenticodeSignature -LiteralPath '" + escaped + "'; "
                "if($s.Status -eq 'Valid'){ 'VALID' } "
                "elseif($s.Status -eq 'NotSigned'){ 'UNSIGNED' } "
                "else { 'INVALID' }"
            )
            completed = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True, text=True, timeout=2,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            output = (completed.stdout or "").strip()
            if output == "VALID":
                result = (self.t("valid_signature"), "good")
            elif output == "UNSIGNED":
                result = (self.t("not_signed"), "unknown")
            elif output == "INVALID":
                result = (self.t("invalid_signature"), "bad")
            else:
                result = (self.t("check_failed"), "unknown")
        except Exception:
            result = (self.t("check_failed"), "unknown")
        self.trust_cache[exe] = result
        return result

    def refresh(self):
        now = time.monotonic()
        elapsed = max(now - self.last_io_time, 0.01)
        current_io = psutil.net_io_counters()
        down = max(0, current_io.bytes_recv - self.previous_io.bytes_recv) / elapsed
        up = max(0, current_io.bytes_sent - self.previous_io.bytes_sent) / elapsed
        self.previous_io = current_io
        self.last_io_time = now

        self.last_down_text = format_speed(down)
        self.last_up_text = format_speed(up)
        self.download_label.setText("↓ " + self.t("download") + ": " + self.last_down_text)
        self.upload_label.setText("↑ " + self.t("upload") + ": " + self.last_up_text)
        self.graph.add_sample(down + up)

        self.scan_processes()
        grouped = self.collect_connections()
        total_connections = sum(len(items) for items in grouped.values())
        self.count_label.setText(
            f"{self.t('apps_count')}: {len(grouped)} | {self.t('connections_count')}: {total_connections}"
        )
        self.check_suspicious_activity(grouped)
        if self.connection_access_denied:
            self.statusBar().showMessage(self.t("access_denied"))

        self.row_data = []
        self.apps_table.setRowCount(len(grouped))
        for row, (key, conns) in enumerate(
            sorted(grouped.items(), key=lambda item: item[0][0].lower())
        ):
            name, exe = key
            pids = sorted({item["pid"] for item in conns})
            trust_text, trust_status = self.trust_label(exe)
            values = [
                name, ", ".join(map(str, pids)), len(conns),
                trust_text, exe or self.t("no_path")
            ]
            for col, value in enumerate(values):
                cell = QTableWidgetItem(str(value))
                if col in (1, 2, 3):
                    cell.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if col == 3:
                    if trust_status == "good":
                        cell.setBackground(Qt.GlobalColor.darkGreen)
                    elif trust_status == "bad":
                        cell.setBackground(Qt.GlobalColor.darkRed)
                    else:
                        cell.setBackground(Qt.GlobalColor.darkYellow)
                    cell.setForeground(Qt.GlobalColor.white)
                self.apps_table.setItem(row, col, cell)

            self.row_data.append({
                "name": name, "exe": exe, "pids": pids,
                "connections": conns
            })

    def check_suspicious_activity(self, grouped):
        """Heuristic alerts only. A match is a warning, not a malware verdict."""
        now = time.monotonic()
        for (name, exe), conns in grouped.items():
            base = (name or "").lower()
            pids = sorted({item["pid"] for item in conns})
            ports = {int(item["port"]) for item in conns if str(item["port"]).isdigit()}
            for pid in pids:
                proc_key = (pid, round(next((v["create_time"] for v in self.current_processes.values() if v["pid"] == pid), 0), 2))
                reason = None
                severity = self.t("risk_suspicious")
                if base in MINER_NAMES or Path(base).stem in {Path(x).stem for x in MINER_NAMES}:
                    reason = self.t("alert_reason_miner")
                    severity = self.t("risk_high")
                else:
                    try:
                        proc = psutil.Process(pid)
                        cpu = proc.cpu_percent(interval=None)
                        self.cpu_high_counts[proc_key] = self.cpu_high_counts[proc_key] + 1 if cpu >= 70 else 0
                        path_lower = (exe or "").lower()
                        in_temp = any(token in path_lower for token in ("\\temp\\", "/tmp/", "\\appdata\\local\\temp\\"))
                        if self.cpu_high_counts[proc_key] >= 3 and ports.intersection(MINING_PORTS):
                            reason = self.t("alert_reason_combo")
                        elif self.cpu_high_counts[proc_key] >= 5 and in_temp:
                            reason = self.t("alert_reason_temp")
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        continue
                if reason and proc_key not in self.alerted_processes and now - self.last_alert_at.get(pid, 0) > 60:
                    self.alerted_processes.add(proc_key)
                    self.last_alert_at[pid] = now
                    info = next((v for v in self.current_processes.values() if v["pid"] == pid), {"name": name, "pid": pid, "exe": exe})
                    self.log_event(severity + ": " + reason, info)
                    if self.sound_enabled:
                        QApplication.beep()
                    if hasattr(self, "tray"):
                        self.tray.showMessage(
                            self.t("alert_title"),
                            f"{severity}: {name} (PID {pid})\n{reason}\n{self.t('risk_disclaimer')}",
                            QSystemTrayIcon.MessageIcon.Warning, 9000
                        )

    def selected_app(self):
        row = self.apps_table.currentRow()
        if row < 0 or row >= len(self.row_data):
            return None
        return self.row_data[row]

    def show_selected_details(self, *_):
        app = self.selected_app()
        if app:
            self.open_connection_dialog(app)

    def open_connection_dialog(self, app):
        dialog = ConnectionDialog(app, self)
        dialog.kill_one.clicked.connect(
            lambda: self.kill_from_dialog(dialog, app, False)
        )
        dialog.kill_all.clicked.connect(
            lambda: self.kill_from_dialog(dialog, app, True)
        )
        dialog.exec()

    def is_protected(self, info):
        name = (info.get("name") or "").lower()
        return (
            info.get("pid") in (0, 4, os.getpid())
            or name in CRITICAL_NAMES
        )

    def terminate_pid(self, pid, info):
        if self.is_protected(info):
            QMessageBox.warning(
                self, self.t("protected_title"),
                self.t("protected_msg").format(name=info.get('name'), pid=pid)
            )
            return
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                answer = QMessageBox.question(
                    self, self.t("not_responding"),
                    self.t("force_kill").format(name=info.get('name')),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if answer == QMessageBox.StandardButton.Yes:
                    proc.kill()
                else:
                    return
        except psutil.AccessDenied:
            QMessageBox.warning(
                self, self.t("need_admin"), self.t("need_admin_msg")
            )
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            QMessageBox.information(
                self, self.t("already_stopped"), self.t("already_stopped_msg")
            )
        except Exception as exc:
            QMessageBox.warning(self, self.t("kill_error"), str(exc))

    def kill_from_dialog(self, dialog, app, all_instances):
        if all_instances:
            pids = list(app["pids"])
        else:
            selected_row = dialog.table.currentRow()
            if selected_row < 0:
                QMessageBox.information(
                    dialog, self.t("choose_pid"), self.t("choose_pid_msg")
                )
                return
            pids = [int(dialog.table.item(selected_row, 0).text())]

        target = self.t("all_instances") if all_instances else f"PID {pids[0]}"
        answer = QMessageBox.question(
            dialog, self.t("confirm"),
            self.t("confirm_kill").format(target=target, name=app['name']),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        for pid in pids:
            info = next(
                (value for value in self.current_processes.values()
                 if value["pid"] == pid),
                {"pid": pid, "name": app["name"]}
            )
            self.terminate_pid(pid, info)
        dialog.accept()
        self.refresh()

    def kill_selected_process(self):
        app = self.selected_app()
        if not app:
            QMessageBox.information(
                self, self.t("select_app"), self.t("select_app_msg")
            )
            return
        self.open_connection_dialog(app)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)
    window = NetMonitor()
    window.show()
    sys.exit(app.exec())

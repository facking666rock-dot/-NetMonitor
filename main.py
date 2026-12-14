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
                "name": proc.name() or "Неизвестно",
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
        self.setWindowTitle(f"Подключения: {app_info['name']}")
        self.resize(760, 380)
        self.app_info = app_info
        layout = QVBoxLayout(self)

        summary = QLabel(
            f"{app_info['name']} | PID: {', '.join(map(str, app_info['pids']))} | "
            f"Подключений: {len(app_info['connections'])}"
        )
        summary.setWordWrap(True)
        layout.addWidget(summary)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["PID", "Протокол", "Удалённый IP", "Порт", "Состояние"]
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
        self.kill_one = QPushButton("Завершить выбранный PID")
        self.kill_all = QPushButton("Завершить все экземпляры")
        buttons.addWidget(self.kill_one)
        buttons.addWidget(self.kill_all)
        layout.addLayout(buttons)

        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        layout.addWidget(close)


class NetMonitor(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1050, 680)
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)

        self.settings = QSettings("NetMonitor", "NetMonitor")
        self.allow_exit = False
        self.compact = False
        self.previous_io = psutil.net_io_counters()
        self.last_io_time = time.monotonic()
        self.current_processes = {}
        self.row_data = []
        self.trust_cache = {}
        self.baseline_ready = False

        self.db = self.open_database()
        self.build_ui()
        self.build_tray()
        self.restore_window()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(POLL_MS)
        self.refresh()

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
        db.commit()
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
        details.clicked.connect(self.show_selected_details)
        kill = QPushButton("Завершить процесс")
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
        reload_history.clicked.connect(self.load_history)
        history_layout.addWidget(reload_history)
        self.tabs.addTab(history_page, "История")

        settings_page = QWidget()
        settings_layout = QVBoxLayout(settings_page)
        self.top_checkbox = QCheckBox("Окно поверх остальных окон")
        self.top_checkbox.setChecked(True)
        self.top_checkbox.stateChanged.connect(self.set_always_on_top)
        settings_layout.addWidget(self.top_checkbox)
        info = QLabel(
            "Скорость загрузки и отдачи измеряется суммарно по компьютеру. "
            "Список приложений показывает соединения, но не скорость каждого процесса. "
            "Для per-app скорости нужен отдельный механизм Windows (ETW/WFP)."
        )
        info.setWordWrap(True)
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
        show_action.triggered.connect(self.show_window)
        menu.addAction(show_action)

        compact_action = QAction("Компактный вид", self)
        compact_action.triggered.connect(self.toggle_compact)
        menu.addAction(compact_action)

        menu.addSeparator()
        exit_action = QAction("Полностью выйти", self)
        exit_action.triggered.connect(self.exit_app)
        menu.addAction(exit_action)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.tray_clicked)
        self.tray.show()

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

    def toggle_compact(self):
        self.compact = not self.compact
        if self.compact:
            self.tabs.hide()
            self.graph.setMaximumHeight(65)
            self.resize(390, 235)
            self.compact_button.setText("Полное окно")
        else:
            self.tabs.show()
            self.graph.setMaximumHeight(16777215)
            self.resize(1050, 680)
            self.compact_button.setText("Компактный вид")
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
            self, "Выход", "Полностью завершить NetMonitor?",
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
                self.log_event("Запуск", found[key])
            for key in old_keys - new_keys:
                self.log_event("Завершение", self.current_processes[key])
        else:
            # Первый снимок — базовый. Уже работающие процессы не записываем как новые запуски.
            self.baseline_ready = True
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
                status = "Активный UDP"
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
            return "Путь недоступен", "unknown"
        if exe in self.trust_cache:
            return self.trust_cache[exe]
        if not sys.platform.startswith("win"):
            result = ("Проверка только в Windows", "unknown")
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
                result = ("Подпись действительна", "good")
            elif output == "UNSIGNED":
                result = ("Нет цифровой подписи", "unknown")
            elif output == "INVALID":
                result = ("Подпись не подтверждена", "bad")
            else:
                result = ("Не удалось проверить", "unknown")
        except Exception:
            result = ("Не удалось проверить", "unknown")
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

        self.download_label.setText("↓ " + format_speed(down))
        self.upload_label.setText("↑ " + format_speed(up))
        self.graph.add_sample(down + up)

        self.scan_processes()
        grouped = self.collect_connections()
        total_connections = sum(len(items) for items in grouped.values())
        self.count_label.setText(
            f"Приложений: {len(grouped)} | Подключений: {total_connections}"
        )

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
                trust_text, exe or "Путь недоступен"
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
                self, "Защита процесса",
                f"Процесс {info.get('name')} (PID {pid}) защищён от завершения."
            )
            return
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                answer = QMessageBox.question(
                    self, "Процесс не отвечает",
                    f"{info.get('name')} не завершился. Принудительно завершить?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if answer == QMessageBox.StandardButton.Yes:
                    proc.kill()
                else:
                    return
        except psutil.AccessDenied:
            QMessageBox.warning(
                self, "Недостаточно прав",
                "Windows запретила завершение. Попробуй запустить NetMonitor от имени администратора."
            )
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            QMessageBox.information(
                self, "Процесс уже завершён", "Выбранный процесс уже не работает."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Ошибка завершения", str(exc))

    def kill_from_dialog(self, dialog, app, all_instances):
        if all_instances:
            pids = list(app["pids"])
        else:
            selected_row = dialog.table.currentRow()
            if selected_row < 0:
                QMessageBox.information(
                    dialog, "Выбор PID",
                    "Выбери строку подключения, чтобы определить PID."
                )
                return
            pids = [int(dialog.table.item(selected_row, 0).text())]

        target = "все экземпляры" if all_instances else f"PID {pids[0]}"
        answer = QMessageBox.question(
            dialog, "Подтверждение",
            f"Завершить {target} программы {app['name']}?\n"
            "Несохранённые данные могут быть потеряны. Если это VPN/proxy, туннель отключится.",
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
                self, "Выбор приложения", "Сначала выбери приложение в таблице."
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


import sys
import time
import sqlite3
import socket
from pathlib import Path

import psutil

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QHBoxLayout, QLabel, QPushButton, QTableWidget,
    QTableWidgetItem, QTabWidget, QHeaderView,
    QSystemTrayIcon, QMenu, QStyle
)
from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QFont, QAction


DB_FILE = Path(__file__).with_name("netmonitor.db")


class NetMonitor(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("NetMonitor")
        self.resize(900, 550)

        # Окно поверх остальных окон
        self.setWindowFlags(
            self.windowFlags()
            | Qt.WindowType.WindowStaysOnTopHint
        )

        self.allow_exit = False

        self.previous = psutil.net_io_counters()
        self.last_time = time.time()

        self.db = sqlite3.connect(DB_FILE)
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                process TEXT,
                pid INTEGER,
                remote_ip TEXT,
                port INTEGER,
                protocol TEXT
            )
        """)
        self.db.commit()

        self.setup_ui()
        self.setup_tray()

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1000)

        self.refresh()

    def setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)

        layout = QVBoxLayout(central)

        title = QLabel("NETMONITOR")
        title.setFont(QFont("Arial", 20, QFont.Weight.Bold))
        layout.addWidget(title)

        stats = QHBoxLayout()

        self.download = QLabel("Загрузка: 0 KB/s")
        self.upload = QLabel("Отдача: 0 KB/s")
        self.connections = QLabel("Активных: 0")

        for label in (
            self.download,
            self.upload,
            self.connections
        ):
            label.setFont(QFont("Arial", 11))
            stats.addWidget(label)

        layout.addLayout(stats)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        page = QWidget()
        page_layout = QVBoxLayout(page)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels([
            "Программа", "PID", "Удалённый IP",
            "Порт", "Протокол", "Состояние"
        ])

        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        page_layout.addWidget(self.table)
        self.tabs.addTab(page, "Активные подключения")

        history_page = QWidget()
        history_layout = QVBoxLayout(history_page)

        self.history_table = QTableWidget(0, 6)
        self.history_table.setHorizontalHeaderLabels([
            "Время", "Программа", "PID",
            "IP", "Порт", "Протокол"
        ])

        self.history_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        history_layout.addWidget(self.history_table)

        button = QPushButton("Обновить историю")
        button.clicked.connect(self.load_history)
        history_layout.addWidget(button)

        self.tabs.addTab(history_page, "История")

        self.statusBar().showMessage(
            "Работает. Закрытие окна отправляет программу в трей."
        )

    def setup_tray(self):
        icon = self.style().standardIcon(
            QStyle.StandardPixmap.SP_ComputerIcon
        )

        self.tray = QSystemTrayIcon(icon, self)
        self.tray.setToolTip("NetMonitor")

        menu = QMenu()

        show_action = QAction("Открыть NetMonitor", self)
        show_action.triggered.connect(self.show_window)
        menu.addAction(show_action)

        hide_action = QAction("Скрыть", self)
        hide_action.triggered.connect(self.hide)
        menu.addAction(hide_action)

        menu.addSeparator()

        exit_action = QAction("Полностью выйти", self)
        exit_action.triggered.connect(self.exit_app)
        menu.addAction(exit_action)

        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.tray_clicked)

        self.tray.show()

    def tray_clicked(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self.show_window()

    def show_window(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        if self.allow_exit:
            event.accept()
        else:
            self.hide()
            self.tray.showMessage(
                "NetMonitor",
                "Программа продолжает работать в фоне.",
                QSystemTrayIcon.MessageIcon.Information,
                2000
            )
            event.ignore()

    def exit_app(self):
        self.allow_exit = True
        self.timer.stop()
        self.tray.hide()
        self.db.close()
        self.close()
        QApplication.quit()

    def refresh(self):
        now = time.time()
        elapsed = max(now - self.last_time, 0.001)

        current = psutil.net_io_counters()

        down = max(
            0, current.bytes_recv - self.previous.bytes_recv
        )
        up = max(
            0, current.bytes_sent - self.previous.bytes_sent
        )

        self.previous = current
        self.last_time = now

        self.download.setText(
            f"Загрузка: {down / elapsed / 1024:.2f} KB/s"
        )
        self.upload.setText(
            f"Отдача: {up / elapsed / 1024:.2f} KB/s"
        )

        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []

        rows = []

        for conn in connections:

            # Только реально установленные TCP-соединения
            if conn.type == socket.SOCK_STREAM:
                if conn.status != psutil.CONN_ESTABLISHED:
                    continue

            # UDP не имеет состояния ESTABLISHED.
            # Показываем UDP только при наличии удалённого адреса.
            elif conn.type == socket.SOCK_DGRAM:
                if not conn.raddr:
                    continue
            else:
                continue

            if conn.pid is None:
                continue

            try:
                process = psutil.Process(conn.pid)
                name = process.name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "Unknown"

            remote_ip = ""
            remote_port = ""

            if conn.raddr:
                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port

            protocol = (
                "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
            )

            status = (
                "ESTABLISHED"
                if protocol == "TCP"
                else "ACTIVE UDP"
            )

            rows.append((
                name,
                conn.pid,
                remote_ip,
                remote_port,
                protocol,
                status
            ))

        self.connections.setText(
            f"Активных: {len(rows)}"
        )

        self.table.setRowCount(len(rows))

        for row, values in enumerate(rows):
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setTextAlignment(
                    Qt.AlignmentFlag.AlignCenter
                )
                self.table.setItem(row, col, item)

        self.save_history(rows)

    def save_history(self, rows):
        with self.db:
            for name, pid, ip, port, protocol, status in rows:
                if not ip:
                    continue

                self.db.execute("""
                    INSERT INTO history
                    (process, pid, remote_ip, port, protocol)
                    VALUES (?, ?, ?, ?, ?)
                """, (name, pid, ip, port, protocol))

    def load_history(self):
        records = self.db.execute("""
            SELECT timestamp, process, pid,
                   remote_ip, port, protocol
            FROM history
            ORDER BY id DESC
            LIMIT 500
        """).fetchall()

        self.history_table.setRowCount(len(records))

        for row, values in enumerate(records):
            for col, value in enumerate(values):
                self.history_table.setItem(
                    row, col,
                    QTableWidgetItem(str(value or ""))
                )


if __name__ == "__main__":
    app = QApplication(sys.argv)

    # Закрытие окна не завершает приложение
    app.setQuitOnLastWindowClosed(False)

    window = NetMonitor()
    window.show()

    sys.exit(app.exec())

"""Main window: sidebar navigation, lazy page loading and toast notifications."""
from __future__ import annotations

import time

from PySide6.QtCore import QRect, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QButtonGroup, QHBoxLayout, QLabel, QMainWindow, QPushButton, QScrollArea, QSizePolicy,
    QStackedWidget, QVBoxLayout, QWidget,
)

from .. import __version__
from ..core import config as config_mod
from ..core import winapi
from .pages.antiban import AntiBannerPage
from .pages.associations_page import AssociationsPage
from .pages.autorun_page import AutorunPage
from .pages.checkup import CheckupPage
from .pages.cleanup_page import CleanupPage
from .pages.dashboard import DashboardPage
from .pages.filecheck_page import FileCheckPage
from .pages.journal_page import JournalPage
from .pages.mbr_page import MbrPage
from .pages.network_page import NetworkPage
from .pages.processes import ProcessesPage
from .pages.restrictions_page import RestrictionsPage
from .pages.scanner_page import ScannerPage
from .pages.settings_page import SettingsPage
from .pages.tools_page import ToolsPage
from . import window_modes
from .theme import ACCENTS, apply_theme
from .widgets import Toast, confirm, make_app_icon

PAGES: dict[str, tuple[str, str, type]] = {
    "dashboard": ("Обзор", "📊", DashboardPage),
    "checkup": ("Быстрая проверка", "🛡", CheckupPage),
    "scanner": ("Сканер", "🔍", ScannerPage),
    "filecheck": ("Проверка файла", "🔬", FileCheckPage),
    "processes": ("Диспетчер задач", "📋", ProcessesPage),
    "autorun": ("Автозапуск", "🚀", AutorunPage),
    "restrictions": ("Ограничения", "🔒", RestrictionsPage),
    "associations": ("Ассоциации", "🔗", AssociationsPage),
    "cleanup": ("Очистка диска", "🧹", CleanupPage),
    "network": ("Сеть и hosts", "🌐", NetworkPage),
    "mbr": ("MBR", "💾", MbrPage),
    "antiban": ("Анти-баннер", "🖥", AntiBannerPage),
    "tools": ("Утилиты", "🧰", ToolsPage),
    "journal": ("Журнал", "📜", JournalPage),
    "settings": ("Настройки", "⚙", SettingsPage),
}

NAV: list[tuple[str, str]] = [
    ("section", "ГЛАВНОЕ"),
    ("page", "dashboard"),
    ("page", "checkup"),
    ("page", "scanner"),
    ("page", "filecheck"),
    ("section", "СИСТЕМА"),
    ("page", "processes"),
    ("page", "autorun"),
    ("page", "restrictions"),
    ("page", "associations"),
    ("section", "ОБСЛУЖИВАНИЕ"),
    ("page", "cleanup"),
    ("page", "network"),
    ("page", "mbr"),
    ("page", "antiban"),
    ("section", "ПРОЧЕЕ"),
    ("page", "tools"),
    ("page", "journal"),
    ("page", "settings"),
]


class MainWindow(QMainWindow):
    def __init__(self, cfg: dict):
        super().__init__()
        self.config = cfg
        self.pages: dict[str, QWidget] = {}
        self.nav_buttons: dict[str, QPushButton] = {}
        self._initializing = True
        self._window_mode: str | None = None
        self._last_frame_margins: tuple[int, int, int, int] | None = None

        self.setWindowFlag(Qt.WindowStaysOnTopHint, bool(cfg.get("always_on_top", False)))
        self.resize(window_modes.NORMAL_WIDTH, window_modes.NORMAL_HEIGHT)
        self.setMinimumSize(window_modes.NORMAL_MIN_WIDTH, window_modes.NORMAL_MIN_HEIGHT)

        central = QWidget()
        central.setObjectName("root")
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ------------------------- sidebar -------------------------
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(244)
        self.sidebar = sidebar
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(0, 0, 0, 0)
        side.setSpacing(0)

        brand = QWidget()
        brand_lay = QVBoxLayout(brand)
        brand_lay.setContentsMargins(20, 22, 20, 10)
        brand_lay.setSpacing(4)
        self.logo_label = QLabel()
        self.logo_label.setObjectName("appLogo")
        self.logo_label.setTextFormat(Qt.RichText)
        brand_lay.addWidget(self.logo_label)
        tagline = QLabel("WINDOWS SECURITY TOOLKIT")
        tagline.setObjectName("appTagline")
        brand_lay.addWidget(tagline)
        pill_row = QHBoxLayout()
        pill_row.setContentsMargins(0, 8, 0, 0)
        self.admin_pill = QLabel()
        self.admin_pill.setObjectName("pill")
        self.admin_pill.setAlignment(Qt.AlignCenter)
        self.admin_pill.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        pill_row.addWidget(self.admin_pill)
        pill_row.addStretch(1)
        brand_lay.addLayout(pill_row)
        side.addWidget(brand)

        nav_scroll = QScrollArea()
        nav_scroll.setWidgetResizable(True)
        nav_scroll.setFrameShape(QScrollArea.NoFrame)
        nav_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        nav_scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        nav_widget = QWidget()
        nav_widget.setStyleSheet("background: transparent;")
        nav_lay = QVBoxLayout(nav_widget)
        nav_lay.setContentsMargins(12, 2, 12, 10)
        nav_lay.setSpacing(2)
        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)

        for kind, value in NAV:
            if kind == "section":
                lbl = QLabel(value)
                lbl.setObjectName("navSection")
                nav_lay.addWidget(lbl)
            else:
                title, icon, _cls = PAGES[value]
                btn = QPushButton(f"{icon}   {title}")
                btn.setObjectName("navButton")
                btn.setCheckable(True)
                btn.setCursor(Qt.PointingHandCursor)
                btn.setMinimumHeight(38)
                btn.clicked.connect(lambda _checked=False, pid=value: self.navigate(pid))
                self._nav_group.addButton(btn)
                self.nav_buttons[value] = btn
                nav_lay.addWidget(btn)
        nav_lay.addStretch(1)
        nav_scroll.setWidget(nav_widget)
        side.addWidget(nav_scroll, 1)

        bottom = QWidget()
        bottom_lay = QVBoxLayout(bottom)
        bottom_lay.setContentsMargins(14, 8, 14, 14)
        bottom_lay.setSpacing(8)
        if not winapi.is_admin():
            self.elevate_btn = QPushButton("Перезапуск от администратора")
            self.elevate_btn.setObjectName("elevateButton")
            self.elevate_btn.setProperty("variant", "primary")
            self.elevate_btn.setCursor(Qt.PointingHandCursor)
            self.elevate_btn.setMinimumHeight(36)
            self.elevate_btn.setToolTip("Перезапуск totalityX с повышенными правами (UAC)")
            self.elevate_btn.clicked.connect(self.relaunch_as_admin)
            bottom_lay.addWidget(self.elevate_btn)
        ver = QLabel(f"totalityX v{__version__} · GPL-2.0")
        ver.setObjectName("dim")
        ver.setAlignment(Qt.AlignCenter)
        bottom_lay.addWidget(ver)
        side.addWidget(bottom)
        root.addWidget(sidebar)

        # ------------------------- content -------------------------
        content = QWidget()
        content.setObjectName("contentHost")
        content_lay = QVBoxLayout(content)
        content_lay.setContentsMargins(0, 0, 0, 0)
        content_lay.setSpacing(0)
        self.stack = QStackedWidget()
        content_lay.addWidget(self.stack)
        root.addWidget(content, 1)

        self.toast = Toast(central)
        self._initializing = False
        self.apply_config(restart_title=True)
        self.navigate("dashboard")

    # ------------------------------------------------------------------
    def _accent(self) -> str:
        return ACCENTS.get(self.config.get("accent", "violet"), ACCENTS["violet"])

    def apply_config(self, restart_title: bool = False, initial: bool = False):
        cfg = self.config
        app = QApplication.instance()
        if app is not None:
            apply_theme(app, cfg.get("accent", "violet"), cfg.get("font_family"), cfg.get("font_size"),
                        cfg.get("theme"))
        self._fit_sidebar()
        accent = self._accent()
        self.logo_label.setText(f"totality<span style='color:{accent}'>X</span>")
        self.setWindowIcon(make_app_icon(accent))
        self._update_admin_pill()
        if restart_title or initial:
            self._set_title()
        top = bool(cfg.get("always_on_top", False))
        currently_top = bool(self.windowFlags() & Qt.WindowStaysOnTopHint)
        if top != currently_top and not self._initializing:
            self._apply_topmost(top)
        mode = config_mod.normalize_window_mode(cfg.get("window_mode"))
        if mode != self._window_mode:
            self._apply_window_mode(mode)

    def _apply_topmost(self, top: bool):
        """Toggle always-on-top while preserving the current visible window state."""
        was_visible = self.isVisible()
        was_fullscreen = self.isFullScreen()
        was_maximized = self.isMaximized()
        self.setWindowFlag(Qt.WindowStaysOnTopHint, top)
        if not was_visible:
            return
        if was_fullscreen:
            self.showFullScreen()
        elif was_maximized:
            self.showMaximized()
        elif self._window_mode in window_modes.SNAP_MODES:
            self.showNormal()
            self._place_snap(self._window_mode)
        else:
            self.show()

    def _measure_frame_margins(self) -> tuple[int, int, int, int]:
        geo = self.geometry()
        frame = self.frameGeometry()
        return (
            geo.x() - frame.x(),
            geo.y() - frame.y(),
            frame.x() + frame.width() - (geo.x() + geo.width()),
            frame.y() + frame.height() - (geo.y() + geo.height()),
        )

    def _remember_frame_margins(self):
        try:
            if self.isVisible() and not self.isMaximized() and not self.isFullScreen():
                margins = self._measure_frame_margins()
                if any(margins):
                    self._last_frame_margins = margins
        except RuntimeError:
            pass  # window already destroyed

    def _frame_margins(self) -> tuple[int, int, int, int]:
        """Thickness of the native frame around the client area (left, top, right, bottom)."""
        margins = self._measure_frame_margins()
        if self.isVisible() and not self.isMaximized() and not self.isFullScreen() and any(margins):
            self._last_frame_margins = margins
            return margins
        # While entering/leaving fullscreen or maximizing, platforms may report zero frame
        # margins for a moment. Reuse the margins measured in the normal windowed state.
        if self._last_frame_margins is not None:
            return self._last_frame_margins
        return margins

    def _place_snap(self, mode: str):
        """Fit the outer window frame (with title bar) exactly into a half/quarter preset."""
        outer = window_modes.snap_rect(mode, window_modes.primary_available_geometry())
        left, top, right, bottom = self._frame_margins()
        client = QRect(
            outer.x() + left,
            outer.y() + top,
            max(1, outer.width() - left - right),
            max(1, outer.height() - top - bottom),
        )
        # Quarters can be smaller than the normal minimum size (e.g. 960x516 on 1920x1080),
        # so lower the minimum to the client size just enough to let the preset fit exactly.
        self.setMinimumSize(
            min(window_modes.NORMAL_MIN_WIDTH, client.width()),
            min(window_modes.NORMAL_MIN_HEIGHT, client.height()),
        )
        self.setGeometry(client)

    def _schedule_snap_refit(self, mode: str):
        """Refit the snap preset once the native window frame/state has settled."""
        def refit_snap():
            try:
                if self._window_mode == mode:
                    self._place_snap(mode)
            except RuntimeError:
                pass  # window already destroyed

        QTimer.singleShot(0, refit_snap)
        QTimer.singleShot(120, refit_snap)

    def _apply_window_mode(self, mode: str):
        mode = config_mod.normalize_window_mode(mode)
        self._window_mode = mode
        visible = self.isVisible()
        if mode in ("normal", "compact"):
            self.setMinimumSize(window_modes.NORMAL_MIN_WIDTH, window_modes.NORMAL_MIN_HEIGHT)
            was_special = visible and (self.isFullScreen() or self.isMaximized())
            if was_special:
                self.showNormal()
            self.setGeometry(window_modes.windowed_rect(mode, window_modes.primary_available_geometry()))
            if was_special:
                QTimer.singleShot(0, self._remember_frame_margins)
                QTimer.singleShot(120, self._remember_frame_margins)
            return
        if mode in window_modes.SNAP_MODES:
            was_special = visible and (self.isFullScreen() or self.isMaximized())
            if was_special:
                self.showNormal()
            self._place_snap(mode)
            if was_special:
                self._schedule_snap_refit(mode)
            return
        # maximized / fullscreen
        self.setMinimumSize(window_modes.NORMAL_MIN_WIDTH, window_modes.NORMAL_MIN_HEIGHT)
        if not visible:
            # Open on the primary monitor when show_with_mode() maximizes/shows fullscreen.
            self.setGeometry(window_modes.normal_rect(window_modes.primary_available_geometry()))
            return
        if self.isFullScreen():
            self.showNormal()
        if mode == "fullscreen":
            self.showFullScreen()
        else:
            self.showMaximized()

    def show_with_mode(self):
        """Show the window according to the saved window mode (used by the app entry point)."""
        mode = self._window_mode or "normal"
        if mode == "fullscreen":
            self.showFullScreen()
        elif mode == "maximized":
            self.showMaximized()
        else:
            if mode in ("normal", "compact"):
                self.setMinimumSize(window_modes.NORMAL_MIN_WIDTH, window_modes.NORMAL_MIN_HEIGHT)
                self.setGeometry(window_modes.windowed_rect(mode, window_modes.primary_available_geometry()))
                self.show()
                QTimer.singleShot(0, self._remember_frame_margins)
                return
            outer = window_modes.snap_rect(mode, window_modes.primary_available_geometry())
            self.setMinimumSize(
                min(window_modes.NORMAL_MIN_WIDTH, outer.width()),
                min(window_modes.NORMAL_MIN_HEIGHT, outer.height()),
            )
            self.setGeometry(outer)
            self.show()
            # Native frame margins are known only after the window is shown. Fit the outer
            # frame into the preset now and once more from the event loop (platforms may
            # reposition a freshly shown top-level window asynchronously).
            self._place_snap(mode)
            self._schedule_snap_refit(mode)

    def _fit_sidebar(self):
        """Widen the sidebar if the chosen font makes the admin button wider than 244 px."""
        width = 244
        btn = getattr(self, "elevate_btn", None)
        if btn is not None:
            btn.ensurePolished()
            width = max(width, btn.sizeHint().width() + 28)
        self.sidebar.setFixedWidth(width)

    def _set_title(self):
        if self.config.get("random_title"):
            self.setWindowTitle(winapi.random_title())
        else:
            self.setWindowTitle(f"totalityX — Windows Security Toolkit")

    def _update_admin_pill(self):
        admin = winapi.is_admin()
        self.admin_pill.setText("●  Администратор" if admin else "●  Ограниченный режим")
        tone = "ok" if admin else "warn"
        self.admin_pill.setProperty("tone", tone)
        self.admin_pill.style().unpolish(self.admin_pill)
        self.admin_pill.style().polish(self.admin_pill)

    # ------------------------------------------------------------------
    def navigate(self, page_id: str):
        if page_id not in self.pages:
            cls = PAGES[page_id][2]
            try:
                page = cls(self)
            except Exception as exc:  # noqa: BLE001
                from ..core.logger import get_logger
                from .widgets import default_error

                get_logger("ui").exception("Failed to create page %s", page_id)
                default_error(self, f"Не удалось открыть раздел «{PAGES[page_id][0]}»:\n{exc}", "Ошибка")
                btn = self.nav_buttons.get(page_id)
                if btn:
                    btn.setChecked(False)
                return
            self.pages[page_id] = page
            self.stack.addWidget(page)
        page = self.pages[page_id]
        self.stack.setCurrentWidget(page)
        btn = self.nav_buttons.get(page_id)
        if btn and not btn.isChecked():
            btn.setChecked(True)
        if hasattr(page, "on_show"):
            try:
                page.on_show()
            except Exception as exc:  # noqa: BLE001
                from ..core.logger import get_logger

                get_logger("ui").exception("on_show failed for %s", page_id)
                self.notify(f"Ошибка раздела: {exc}", "bad")

    def notify(self, text: str, tone: str = "ok"):
        tone_map = {"ok": "ok", "bad": "bad", "error": "bad", "warn": "warn", "warning": "warn", "info": "info"}
        self.toast.show_message(text, tone_map.get(tone, "info"))

    def relaunch_as_admin(self):
        if winapi.is_admin():
            self.notify("Программа уже запущена от имени администратора", "info")
            return
        if not confirm(
            self, "Перезапуск с правами администратора",
            "Перезапустить totalityX от имени администратора?",
            "Перезапустить",
            detail="Текущее окно будет закрыто, откроется новое с повышенными правами. Windows запросит подтверждение UAC.",
        ):
            return
        config_mod.save_config(self.config)
        if winapi.relaunch_as_admin():
            QApplication.quit()
        else:
            self.notify("Не удалось перезапустить программу с правами администратора", "bad")

    # ------------------------------------------------------------------
    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    def closeEvent(self, event):
        # Cancel scans and wait (bounded total time) for background workers, so no QThread is still
        # running when the window and application are torn down.
        deadline = time.monotonic() + 5.0
        for page in list(self.pages.values()):
            shutdown = getattr(page, "shutdown", None)
            if callable(shutdown):
                try:
                    shutdown(max(0, int((deadline - time.monotonic()) * 1000)))
                except Exception:
                    pass
        try:
            config_mod.save_config(self.config)
        except Exception:
            pass
        super().closeEvent(event)

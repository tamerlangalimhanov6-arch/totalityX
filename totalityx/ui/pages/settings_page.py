"""Settings and about page."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QVBoxLayout, QWidget,
)

from ... import __version__
from ...core import config as config_mod
from ...core import paths, updates, virustotal, winapi
from .. import window_modes
from ..theme import ACCENT_LABELS, ACCENTS, THEME_DESCRIPTIONS, THEME_LABELS, available_fonts
from ..widgets import Card, PageHeader, Pill, confirm, make_button
from .base import BasePage


class SettingsPage(BasePage):
    title = "Настройки"

    def __init__(self, main):
        super().__init__(main)
        self._syncing = False
        self._checking_updates = False
        self._update_url = ""

        header = PageHeader("Настройки", "Параметры интерфейса и поведения totalityX, расположение данных и сведения о программе.")
        self.lay.addWidget(header)

        # ----------------------- behaviour -----------------------
        behavior = Card("Поведение и интерфейс")
        self.chk_random = QCheckBox("Случайное имя окна при каждом запуске")
        self.chk_random.setToolTip("Заголовок окна будет случайным — полезно, если вредоносная программа ищет окно защиты по имени.")
        behavior.add(self.chk_random)
        self.chk_top = QCheckBox("Поверх всех окон")
        behavior.add(self.chk_top)
        self.chk_confirm = QCheckBox("Подтверждать опасные действия")
        self.chk_confirm.setToolTip("Запрашивать подтверждение перед завершением процессов, удалением автозапуска, служб, файлов и записью MBR.")
        behavior.add(self.chk_confirm)
        self.chk_backup = QCheckBox("Автоматически создавать резервную копию перед снятием ограничений")
        behavior.add(self.chk_backup)

        window_row = QHBoxLayout()
        window_row.setSpacing(12)
        window_label = QLabel("Режим окна")
        window_label.setObjectName("muted")
        window_row.addWidget(window_label)
        self.window_combo = QComboBox()
        self.window_combo.setMinimumWidth(300)
        self.window_combo.setFocusPolicy(Qt.StrongFocus)
        self.window_combo.setToolTip(
            "Размер и положение окна: обычное окно, во весь экран, половины и четверти экрана. "
            "Половины и четверти размещаются на основном мониторе; выбор применяется сразу и запоминается."
        )
        for key in config_mod.WINDOW_MODE_IDS:
            self.window_combo.addItem(window_modes.WINDOW_MODE_LABELS[key], key)
        window_row.addWidget(self.window_combo)
        window_row.addStretch(1)
        behavior.add_layout(window_row)
        self.window_hint = QLabel()
        self.window_hint.setObjectName("dim")
        self.window_hint.setWordWrap(True)
        behavior.add(self.window_hint)

        theme_row = QHBoxLayout()
        theme_row.setSpacing(12)
        theme_label = QLabel("Тёмная тема")
        theme_label.setObjectName("muted")
        theme_row.addWidget(theme_label)
        self.theme_combo = QComboBox()
        self.theme_combo.setMinimumWidth(200)
        self.theme_combo.setFocusPolicy(Qt.StrongFocus)
        self.theme_combo.setToolTip(
            "Цветовая схема всего интерфейса. Встроенные тёмные темы применяются сразу и запоминаются."
        )
        for key in config_mod.THEME_IDS:
            self.theme_combo.addItem(THEME_LABELS[key], key)
        theme_row.addWidget(self.theme_combo)
        self.theme_hint = QLabel()
        self.theme_hint.setObjectName("dim")
        self.theme_hint.setWordWrap(True)
        theme_row.addWidget(self.theme_hint, 1)
        behavior.add_layout(theme_row)

        accent_row = QHBoxLayout()
        accent_row.setSpacing(12)
        accent_label = QLabel("Цвет акцента")
        accent_label.setObjectName("muted")
        accent_row.addWidget(accent_label)
        self.accent_combo = QComboBox()
        self.accent_combo.setMinimumWidth(200)
        self.accent_combo.setFocusPolicy(Qt.StrongFocus)
        for key, label in ACCENT_LABELS.items():
            self.accent_combo.addItem(label, key)
        accent_row.addWidget(self.accent_combo)
        accent_row.addStretch(1)
        behavior.add_layout(accent_row)

        font_row = QHBoxLayout()
        font_row.setSpacing(12)
        font_label = QLabel("Шрифт интерфейса")
        font_label.setObjectName("muted")
        font_row.addWidget(font_label)
        self.font_combo = QComboBox()
        self.font_combo.setMinimumWidth(280)
        self.font_combo.setMaxVisibleItems(16)
        self.font_combo.setFocusPolicy(Qt.StrongFocus)
        self.font_combo.setToolTip(
            "Шрифт всех надписей интерфейса. В списке — установленные шрифты с поддержкой кириллицы; "
            "изменение применяется сразу."
        )
        for family in available_fonts():
            self.font_combo.addItem(family)
        font_row.addWidget(self.font_combo)
        self.size_combo = QComboBox()
        self.size_combo.setMinimumWidth(180)
        self.size_combo.setFocusPolicy(Qt.StrongFocus)
        self.size_combo.setToolTip("Размер основного текста интерфейса в пикселях.")
        for size in config_mod.FONT_SIZES:
            label = f"{size} px" + (" — стандартный" if size == config_mod.DEFAULT_FONT_SIZE else "")
            self.size_combo.addItem(label, size)
        font_row.addWidget(self.size_combo)
        font_row.addStretch(1)
        behavior.add_layout(font_row)

        self.font_preview = QLabel()
        self.font_preview.setObjectName("fontPreview")
        self.font_preview.setWordWrap(True)
        self.font_preview.setToolTip("Образец текста с выбранным шрифтом и размером.")
        behavior.add(self.font_preview)

        reset_row = QHBoxLayout()
        reset_btn = make_button("Сбросить настройки", "ghost")
        reset_btn.clicked.connect(self._reset)
        reset_row.addWidget(reset_btn)
        reset_row.addStretch(1)
        behavior.add_layout(reset_row)
        self.lay.addWidget(behavior)

        self.chk_random.toggled.connect(lambda v: self._save("random_title", v, restart_title=True))
        self.chk_top.toggled.connect(lambda v: self._save("always_on_top", v))
        self.chk_confirm.toggled.connect(lambda v: self._save("confirm_actions", v))
        self.chk_backup.toggled.connect(lambda v: self._save("backup_before_fix", v))
        self.window_combo.currentIndexChanged.connect(self._on_window_mode_changed)
        self.accent_combo.currentIndexChanged.connect(
            lambda _i: self._save("accent", self.accent_combo.currentData())
        )
        self.theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        self.font_combo.currentIndexChanged.connect(self._on_font_changed)
        self.size_combo.currentIndexChanged.connect(self._on_size_changed)

        # ----------------------- VirusTotal -----------------------
        vt_card = Card(
            "VirusTotal (необязательно)",
            "Ключ API бесплатного публичного сервиса VirusTotal (virustotal.com) позволяет в разделе «Проверка файла» "
            "дополнительно сверить файл с базой 70+ антивирусов. Ключ хранится только локально в файле настроек и не "
            "записывается в журнал. Без ключа проверка файлов работает полностью офлайн встроенным движком.",
        )
        vt_row = QHBoxLayout()
        vt_row.setSpacing(8)
        self.vt_key_edit = QLineEdit()
        self.vt_key_edit.setEchoMode(QLineEdit.Password)
        self.vt_key_edit.setPlaceholderText("Вставьте ключ API (64 символа)…")
        self.vt_key_edit.setClearButtonEnabled(True)
        self.vt_key_edit.setMinimumWidth(320)
        self.vt_key_edit.setToolTip(
            "Ключ API VirusTotal. Используется только для запросов к virustotal.com; в журнал действий не попадает."
        )
        self.vt_key_edit.returnPressed.connect(self._save_vt_key)
        vt_row.addWidget(self.vt_key_edit, 1)
        self.vt_show_btn = make_button("Показать", "ghost", "Показать или скрыть введённый ключ.")
        self.vt_show_btn.setCheckable(True)
        self.vt_show_btn.toggled.connect(self._toggle_vt_echo)
        vt_row.addWidget(self.vt_show_btn)
        self.vt_save_btn = make_button("Сохранить ключ", "primary", "Проверить и сохранить ключ API VirusTotal.")
        self.vt_save_btn.clicked.connect(self._save_vt_key)
        vt_row.addWidget(self.vt_save_btn)
        self.vt_clear_btn = make_button("Удалить ключ", "ghost", "Удалить сохранённый ключ API VirusTotal.")
        self.vt_clear_btn.clicked.connect(self._clear_vt_key)
        vt_row.addWidget(self.vt_clear_btn)
        vt_card.add_layout(vt_row)
        self.vt_status_label = QLabel()
        self.vt_status_label.setObjectName("dim")
        self.vt_status_label.setWordWrap(True)
        self.vt_status_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        vt_card.add(self.vt_status_label)
        vt_links = QHBoxLayout()
        vt_links.setSpacing(8)
        self.vt_get_btn = make_button(
            "Получить ключ на virustotal.com", "link",
            "Открыть страницу профиля VirusTotal в браузере, чтобы скопировать бесплатный ключ API.",
        )
        self.vt_get_btn.clicked.connect(lambda: self._open_url(virustotal.API_KEY_URL))
        vt_links.addWidget(self.vt_get_btn)
        vt_links.addStretch(1)
        vt_card.add_layout(vt_links)
        self.lay.addWidget(vt_card)

        # ----------------------- admin -----------------------
        if not winapi.is_admin():
            admin_card = Card("Права администратора")
            row = QHBoxLayout()
            row.setSpacing(12)
            lbl = QLabel("totalityX запущена с ограниченными правами. Часть функций недоступна: снятие системных "
                         "ограничений, управление службами, запись hosts, чтение и запись MBR, очистка системных папок.")
            lbl.setObjectName("muted")
            lbl.setWordWrap(True)
            row.addWidget(lbl, 1)
            elevate = make_button("Перезапустить от имени администратора", "primary")
            elevate.clicked.connect(self.main.relaunch_as_admin)
            row.addWidget(elevate)
            admin_card.add_layout(row)
            self.lay.addWidget(admin_card)

        # ----------------------- data locations -----------------------
        data_card = Card("Расположение данных")
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(10)
        places = [
            ("Данные и настройки", paths.data_dir()),
            ("Резервные копии", paths.backups_dir()),
            ("Журнал действий и лог", paths.logs_dir()),
            ("Пользовательские правила", paths.restrictions_dir()),
        ]
        self._place_labels = []
        for i, (label, path) in enumerate(places):
            ll = QLabel(label)
            ll.setObjectName("muted")
            pl = QLabel(str(path))
            pl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            pl.setWordWrap(True)
            grid.addWidget(ll, i, 0)
            grid.addWidget(pl, i, 1)
        grid.setColumnStretch(1, 1)
        data_card.add_layout(grid)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        for text, target in (("Открыть папку с данными", paths.data_dir()),
                             ("Открыть резервные копии", paths.backups_dir()),
                             ("Открыть правила", paths.restrictions_dir())):
            btn = make_button(text, "ghost")
            p = target
            btn.clicked.connect(lambda _c=False, path=p: self._open(path))
            buttons.addWidget(btn)
        buttons.addStretch(1)
        data_card.add_layout(buttons)
        self.lay.addWidget(data_card)

        # ----------------------- updates -----------------------
        updates_card = Card(
            "Обновления",
            "Проверка последнего опубликованного релиза totalityX на GitHub. При нажатии кнопки отправляется "
            "один запрос к api.github.com; программа ничего не скачивает и не устанавливает автоматически.",
        )
        update_row = QHBoxLayout()
        update_row.setSpacing(8)
        self.update_btn = make_button(
            "Проверить обновления", "primary",
            "Узнать на GitHub, вышла ли более новая версия totalityX.",
        )
        self.update_btn.clicked.connect(self._check_updates)
        update_row.addWidget(self.update_btn)
        self.update_open_btn = make_button(
            "Открыть страницу релиза", "link",
            "Открыть страницу последнего релиза на GitHub в браузере.",
        )
        self.update_open_btn.clicked.connect(self._open_update_release)
        self.update_open_btn.setVisible(False)
        update_row.addWidget(self.update_open_btn)
        self.update_releases_btn = make_button(
            "Все релизы на GitHub", "link",
            "Открыть список релизов totalityX на GitHub в браузере.",
        )
        self.update_releases_btn.clicked.connect(lambda: self._open_url(updates.RELEASES_PAGE_URL))
        update_row.addWidget(self.update_releases_btn)
        update_row.addStretch(1)
        updates_card.add_layout(update_row)
        self.update_status_label = QLabel(
            f"Установлена версия {__version__}. Нажмите «Проверить обновления», чтобы узнать о новых релизах."
        )
        self.update_status_label.setObjectName("dim")
        self.update_status_label.setWordWrap(True)
        self.update_status_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        updates_card.add(self.update_status_label)
        self.lay.addWidget(updates_card)

        # ----------------------- about -----------------------
        about = Card()
        title_row = QHBoxLayout()
        title_row.setSpacing(10)
        self.logo_label = QLabel()
        self.logo_label.setTextFormat(Qt.RichText)
        self.logo_label.setStyleSheet("font-size: 26px; font-weight: 800; background: transparent;")
        title_row.addWidget(self.logo_label)
        title_row.addWidget(Pill(f"версия {__version__}", "accent"))
        title_row.addWidget(Pill("GPL-2.0", "muted"))
        title_row.addStretch(1)
        about.add_layout(title_row)
        desc = QLabel(
            "totalityX — набор инструментов для Windows: снятие ограничений и политик, управление автозапуском, "
            "процессами, службами и задачами планировщика, файловыми ассоциациями, очистка диска, редактор hosts и DNS, "
            "резервное копирование MBR, защита от полноэкранных баннеров, быстрая проверка безопасности и журнал действий."
        )
        desc.setWordWrap(True)
        about.add(desc)
        credits = QLabel(
            "Проект вдохновлён и основан на идеях и коде SimpleUnlocker (theDesConnet, лицензия GPL-2.0, "
            "https://github.com/theDesConnet/SimpleUnlocker). totalityX распространяется под лицензией GNU GPL v2.0; "
            "исходный код доступен для изучения и модификации на тех же условиях."
        )
        credits.setObjectName("muted")
        credits.setWordWrap(True)
        about.add(credits)
        warn = QLabel(
            "Инструмент изменяет системные настройки. Всегда создавайте резервные копии и используйте программу осознанно — "
            "авторы не несут ответственности за потерю данных или нарушение работы системы."
        )
        warn.setObjectName("warningBanner")
        warn.setWordWrap(True)
        about.add(warn)
        self.lay.addWidget(about)
        self.lay.addStretch(1)

        self._sync()

    # ------------------------------------------------------------------
    def _sync(self):
        self._syncing = True
        cfg = self.main.config
        self.chk_random.setChecked(bool(cfg.get("random_title")))
        self.chk_top.setChecked(bool(cfg.get("always_on_top")))
        self.chk_confirm.setChecked(bool(cfg.get("confirm_actions", True)))
        self.chk_backup.setChecked(bool(cfg.get("backup_before_fix", True)))
        idx = self.window_combo.findData(config_mod.normalize_window_mode(cfg.get("window_mode")))
        if idx >= 0:
            self.window_combo.setCurrentIndex(idx)
        self._update_window_hint()
        idx = self.accent_combo.findData(cfg.get("accent", "violet"))
        if idx >= 0:
            self.accent_combo.setCurrentIndex(idx)
        idx = self.theme_combo.findData(cfg.get("theme", config_mod.DEFAULT_THEME))
        if idx >= 0:
            self.theme_combo.setCurrentIndex(idx)
        self._update_theme_hint()
        self._update_logo_color()
        family = str(cfg.get("font_family") or config_mod.DEFAULT_FONT_FAMILY)
        idx = self.font_combo.findText(family)
        if idx < 0:
            # Font saved on another PC is not installed here: keep it visible instead of losing it.
            self.font_combo.addItem(family)
            idx = self.font_combo.count() - 1
        self.font_combo.setCurrentIndex(idx)
        idx = self.size_combo.findData(cfg.get("font_size", config_mod.DEFAULT_FONT_SIZE))
        if idx >= 0:
            self.size_combo.setCurrentIndex(idx)
        self._update_font_preview()
        self.vt_key_edit.setText(virustotal.normalize_api_key(cfg.get("virustotal_api_key")))
        self.vt_show_btn.setChecked(False)
        self.vt_key_edit.setEchoMode(QLineEdit.Password)
        self.vt_show_btn.setText("Показать")
        self._update_vt_status()
        self._syncing = False

    def _on_window_mode_changed(self, _index: int):
        if self._syncing:
            return
        mode = self.window_combo.currentData()
        if not mode or mode == config_mod.normalize_window_mode(self.main.config.get("window_mode")):
            self._update_window_hint()
            return
        self._save("window_mode", mode)
        self._update_window_hint()

    def _update_window_hint(self):
        mode = self.window_combo.currentData() or config_mod.DEFAULT_WINDOW_MODE
        self.window_hint.setText(window_modes.WINDOW_MODE_HINTS.get(mode, ""))

    def _on_theme_changed(self, _index: int):
        theme_id = self.theme_combo.currentData()
        if not theme_id or theme_id == self.main.config.get("theme"):
            return
        self._save("theme", theme_id)

    def _update_theme_hint(self):
        theme_id = self.theme_combo.currentData() or config_mod.DEFAULT_THEME
        self.theme_hint.setText(THEME_DESCRIPTIONS.get(theme_id, ""))

    def _update_logo_color(self):
        accent = ACCENTS.get(self.main.config.get("accent", "violet"), ACCENTS["violet"])
        self.logo_label.setText(f"totality<span style='color:{accent}'>X</span>")

    def _on_font_changed(self, _index: int):
        family = self.font_combo.currentText()
        if not family or family == self.main.config.get("font_family"):
            return
        self._save("font_family", family)

    def _on_size_changed(self, _index: int):
        size = self.size_combo.currentData()
        if size is None or int(size) == self.main.config.get("font_size"):
            return
        self._save("font_size", int(size))

    def _update_font_preview(self):
        cfg = self.main.config
        family = config_mod.normalize_font_family(cfg.get("font_family"))
        size = config_mod.normalize_font_size(cfg.get("font_size"))
        self.font_preview.setStyleSheet(f"font-size: {size}px;")
        self.font_preview.setText(
            f"{family}: Съешь ещё этих мягких французских булок, да выпей чаю. "
            "Быстрая проверка · totalityX · 0123456789"
        )

    def _save(self, key: str, value, restart_title: bool = False):
        if self._syncing:
            return
        self.main.config[key] = value
        config_mod.save_config(self.main.config)
        self.main.apply_config(restart_title=restart_title)
        if key in ("font_family", "font_size"):
            self._update_font_preview()
        elif key == "theme":
            self._update_theme_hint()
        elif key == "accent":
            self._update_logo_color()
        elif key == "window_mode":
            self._update_window_hint()

    def _reset(self):
        if not confirm(self, "Сброс настроек", "Вернуть настройки totalityX к значениям по умолчанию?", "Сбросить"):
            return
        self.main.config.clear()
        self.main.config.update(dict(config_mod.DEFAULTS))
        config_mod.save_config(self.main.config)
        self._sync()
        self.main.apply_config(restart_title=True)
        self.notify("Настройки сброшены", "ok")

    # ------------------------------------------------------------------
    # VirusTotal API key
    # ------------------------------------------------------------------
    def _update_vt_status(self):
        key = virustotal.normalize_api_key(self.main.config.get("virustotal_api_key"))
        if key:
            self.vt_status_label.setText(
                f"Ключ сохранён: {virustotal.mask_api_key(key)} — в разделе «Проверка файла» доступна кнопка "
                "«Проверить в VirusTotal». Ключ не отображается полностью и не записывается в журнал."
            )
            self.vt_clear_btn.setEnabled(True)
        else:
            self.vt_status_label.setText(
                "Ключ не задан — доступна только офлайн-проверка встроенным движком. Кнопка VirusTotal в разделе "
                "«Проверка файла» не показывается."
            )
            self.vt_clear_btn.setEnabled(False)

    def _toggle_vt_echo(self, checked: bool):
        self.vt_key_edit.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)
        self.vt_show_btn.setText("Скрыть" if checked else "Показать")

    def _save_vt_key(self):
        if self._syncing:
            return
        raw = self.vt_key_edit.text()
        key = virustotal.normalize_api_key(raw)
        if not key:
            if raw.strip():
                self.notify(
                    "Ключ API выглядит некорректно: ожидается 16–128 латинских букв, цифр, «-» и «_» без пробелов",
                    "bad",
                )
            else:
                self.notify("Вставьте ключ API VirusTotal в поле", "warn")
            return
        self.vt_key_edit.setText(key)
        if virustotal.normalize_api_key(self.main.config.get("virustotal_api_key")) == key:
            self._update_vt_status()
            self.notify("Ключ API VirusTotal уже сохранён", "info")
            return
        self.main.config["virustotal_api_key"] = key
        config_mod.save_config(self.main.config)
        self._update_vt_status()
        self.notify("Ключ API VirusTotal сохранён", "ok")

    def _clear_vt_key(self):
        if self._syncing:
            return
        self.vt_key_edit.clear()
        if not virustotal.normalize_api_key(self.main.config.get("virustotal_api_key")):
            self._update_vt_status()
            return
        self.main.config["virustotal_api_key"] = ""
        config_mod.save_config(self.main.config)
        self._update_vt_status()
        self.notify("Ключ API VirusTotal удалён", "ok")

    # ------------------------------------------------------------------
    # Update check (GitHub Releases, manual only)
    # ------------------------------------------------------------------
    def _check_updates(self):
        if self._checking_updates:
            return
        self._checking_updates = True
        self.update_btn.setEnabled(False)
        self.update_open_btn.setVisible(False)
        self._update_url = ""
        self.update_status_label.setText("Проверка обновлений на GitHub…")
        try:
            self.run(updates.check_for_update, on_done=self._apply_update_result, on_error=self._on_update_error)
        except Exception as exc:  # noqa: BLE001 - keep the button usable if the worker cannot start
            self._finish_update_check()
            self.update_status_label.setText(f"Не удалось проверить обновления: {exc}")

    def _finish_update_check(self):
        self._checking_updates = False
        self.update_btn.setEnabled(True)

    def _apply_update_result(self, result):
        self._finish_update_check()
        if not isinstance(result, dict):
            self._on_update_error("неожиданный формат ответа.")
            return
        status = result.get("status")
        current = str(result.get("current") or __version__)
        self._update_url = ""
        self.update_open_btn.setVisible(False)
        if status == "update":
            latest = str(result.get("latest") or "")
            self._update_url = str(result.get("url") or updates.RELEASES_PAGE_URL)
            self.update_status_label.setText(
                f"Доступна новая версия {latest} (установлена {current}). Откройте страницу релиза на GitHub, "
                "скачайте архив вручную и замените файлы программы — автоматическая установка не выполняется."
            )
            self.update_open_btn.setText(f"Открыть релиз {latest}")
            self.update_open_btn.setVisible(True)
        elif status == "current":
            self.update_status_label.setText(f"У вас установлена последняя версия totalityX ({current}).")
        else:
            error = str(result.get("error") or "неизвестная ошибка")
            self.update_status_label.setText(f"Не удалось проверить обновления: {error}")

    def _on_update_error(self, message: str):
        self._finish_update_check()
        self._update_url = ""
        self.update_open_btn.setVisible(False)
        self.update_status_label.setText(f"Не удалось проверить обновления: {message}")

    def _open_update_release(self):
        self._open_url(self._update_url or updates.RELEASES_PAGE_URL)

    def _open_url(self, url: str):
        if not winapi.open_url(url):
            self.notify("Не удалось открыть ссылку в браузере", "bad")

    def _open(self, path):
        try:
            winapi.open_folder(path)
        except Exception as exc:
            self.notify(f"Не удалось открыть папку: {exc}", "bad")

    def on_show(self):
        self._loaded = True
        self._sync()

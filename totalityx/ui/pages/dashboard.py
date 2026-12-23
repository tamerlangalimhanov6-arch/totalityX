"""Dashboard: live system overview and security posture."""
from __future__ import annotations

from datetime import datetime

import psutil
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from ...core import dashboard, winapi
from ..widgets import (
    Card, COLOR_BAD, COLOR_OK, COLOR_WARN, Pill, PageHeader, StatCard, make_button, make_table, ru_plural,
    set_rows,
)
from .base import BasePage, clear_layout


class DashboardPage(BasePage):
    title = "Обзор системы"

    def __init__(self, main):
        super().__init__(main)
        self.static = dashboard.get_static_info()
        self.security_loaded = False

        header = PageHeader("Обзор системы", "Сводка о компьютере, нагрузке и безопасности в реальном времени.")
        self.admin_pill = Pill("", "muted")
        header.actions.addWidget(self.admin_pill)
        self.refresh_btn = make_button("Обновить", "default")
        self.refresh_btn.clicked.connect(self._manual_refresh)
        header.actions.addWidget(self.refresh_btn)
        self.lay.addWidget(header)

        if not self.static.get("is_admin"):
            warn = QLabel(
                "totalityX запущена без прав администратора. Снятие системных ограничений, управление службами, "
                "очистка системных папок, hosts и MBR требуют повышения прав — используйте кнопку в боковой панели."
            )
            warn.setObjectName("warningBanner")
            warn.setWordWrap(True)
            self.lay.addWidget(warn)

        # --- stat cards ---
        self.card_cpu = StatCard("Загрузка ЦП", "—%", "")
        self.card_ram = StatCard("Оперативная память", "—%", "")
        self.card_disk = StatCard("Системный диск", "—%", "")
        self.card_uptime = StatCard("Время работы", "—", "")
        self.card_uptime.bar.hide()
        stats_row = QHBoxLayout()
        stats_row.setSpacing(14)
        for card in (self.card_cpu, self.card_ram, self.card_disk, self.card_uptime):
            stats_row.addWidget(card, 1)
        self.lay.addLayout(stats_row)

        # --- main two-column area ---
        cols = QHBoxLayout()
        cols.setSpacing(14)

        left = QVBoxLayout()
        left.setSpacing(14)
        sys_card = Card("Система")
        self.sys_grid = QGridLayout()
        self.sys_grid.setHorizontalSpacing(18)
        self.sys_grid.setVerticalSpacing(8)
        sys_card.add_layout(self.sys_grid)
        left.addWidget(sys_card)

        sec_card = Card()
        sec_head = QHBoxLayout()
        sec_title = QLabel("Безопасность")
        sec_title.setObjectName("cardTitle")
        sec_head.addWidget(sec_title)
        sec_head.addStretch(1)
        self.sec_refresh = make_button("Проверить", "link")
        self.sec_refresh.clicked.connect(self._load_security)
        sec_head.addWidget(self.sec_refresh)
        sec_card.add_layout(sec_head)
        self.sec_box = QVBoxLayout()
        self.sec_box.setSpacing(8)
        sec_card.add_layout(self.sec_box)
        self.sec_placeholder = QLabel("Состояние UAC, Microsoft Defender, брандмауэра и Secure Boot…")
        self.sec_placeholder.setObjectName("muted")
        self.sec_placeholder.setWordWrap(True)
        self.sec_box.addWidget(self.sec_placeholder)
        left.addWidget(sec_card)
        left.addStretch(1)

        right = QVBoxLayout()
        right.setSpacing(14)
        disks_card = Card("Диски")
        self.disks_box = QVBoxLayout()
        self.disks_box.setSpacing(10)
        disks_card.add_layout(self.disks_box)
        right.addWidget(disks_card)

        proc_card = Card("Процессы — лидеры по памяти")
        self.proc_box = QVBoxLayout()
        self.proc_box.setSpacing(8)
        proc_card.add_layout(self.proc_box)
        right.addWidget(proc_card)
        right.addStretch(1)

        cols.addLayout(left, 5)
        cols.addLayout(right, 4)
        self.lay.addLayout(cols, 1)

        self._fill_static()
        admin = self.static.get("is_admin")
        self.admin_pill.setText("Администратор" if admin else "Ограниченный режим")
        self.admin_pill.set_tone("ok" if admin else "warn")

        # Widgets reused between live refreshes (avoids rebuilding layouts every 2 s)
        self._disk_order: list[str] = []
        self._disk_rows: list[dict] = []
        self._disk_empty: QLabel | None = None
        self._proc_rows: list[dict] = []
        self._proc_empty: QLabel | None = None

        self._timer = QTimer(self)
        self._timer.setInterval(2000)
        self._timer.timeout.connect(self._refresh_live)

    # ------------------------------------------------------------------
    def _fill_static(self):
        s = self.static
        os_line = f"{s['os_name']}{dashboard.windows_edition_label(s['os_name'], s.get('os_edition') or '')}"
        extra = []
        if s.get("os_display"):
            extra.append(s["os_display"])
        if s.get("os_build"):
            extra.append(f"сборка {s['os_build']}")
        if extra:
            os_line += " — " + ", ".join(extra)
        cpu = s["cpu_name"]
        cores = (
            f"{s['cpu_cores_physical']} {ru_plural(s['cpu_cores_physical'], 'ядро', 'ядра', 'ядер')} / "
            f"{s['cpu_cores_logical']} {ru_plural(s['cpu_cores_logical'], 'поток', 'потока', 'потоков')}"
        )
        if s.get("cpu_freq_mhz"):
            cores += f", {s['cpu_freq_mhz']} МГц"
        ram_total = winapi.format_bytes(s["ram_total"])
        rows = [
            ("Операционная система", os_line),
            ("Компьютер", s.get("hostname") or "—"),
            ("Пользователь", s.get("user") or "—"),
            ("Процессор", cpu),
            ("Ядра / потоки", cores),
            ("Оперативная память", f"{ram_total} (доступно {winapi.format_bytes(psutil.virtual_memory().available)})"),
            ("Архитектура", s.get("architecture") or "—"),
        ]
        for i, (k, v) in enumerate(rows):
            kl = QLabel(k)
            kl.setObjectName("muted")
            kl.setMinimumWidth(150)
            kl.setAlignment(Qt.AlignLeft | Qt.AlignTop)
            vl = QLabel(v)
            vl.setWordWrap(True)
            vl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            self.sys_grid.addWidget(kl, i, 0)
            self.sys_grid.addWidget(vl, i, 1)
        self.sys_grid.setColumnStretch(1, 1)

    def _manual_refresh(self):
        self._refresh_live()
        self._load_security()
        self.notify("Данные обновлены", "ok")

    def _load_security(self):
        if self._loading:
            return
        if self.security_loaded:
            self.sec_refresh.setText("Проверка…")
        else:
            self.sec_placeholder.setText("Проверка состояния защиты…")

        def on_error(msg: str):
            if not self.security_loaded:
                self.sec_placeholder.setText(f"Не удалось получить состояние защиты: {msg}")
            else:
                self.notify(f"Не удалось проверить защиту: {msg}", "bad")

        self.run(dashboard.get_security_status, on_done=self._security_done, on_error=on_error,
                 on_finished=lambda: self.sec_refresh.setText("Проверить"))

    def _security_done(self, sec: dict):
        self.security_loaded = True
        clear_layout(self.sec_box)

        def add_row(title: str, pill_text: str, tone: str, detail: str):
            row = QWidget()
            row.setObjectName("secRow")
            lay = QVBoxLayout(row)
            lay.setContentsMargins(12, 10, 12, 10)
            lay.setSpacing(4)
            top = QHBoxLayout()
            tl = QLabel(title)
            tl.setStyleSheet("font-weight: 600; background: transparent;")
            top.addWidget(tl)
            top.addStretch(1)
            top.addWidget(Pill(pill_text, tone))
            lay.addLayout(top)
            if detail:
                dl = QLabel(detail)
                dl.setObjectName("muted")
                dl.setWordWrap(True)
                dl.setStyleSheet("background: transparent; font-size: 12px;")
                lay.addWidget(dl)
            self.sec_box.addWidget(row)

        if sec.get("uac_enabled", True):
            add_row("Контроль учётных записей (UAC)", "Включён", "ok",
                    "Запрос подтверждения при запуске программ с правами администратора.")
        else:
            add_row("Контроль учётных записей (UAC)", "Отключён", "bad",
                    "EnableLUA = 0. Система уязвима для скрытого повышения прав.")

        d = sec.get("defender") or {}
        if d.get("available"):
            if d.get("antivirus") and d.get("realtime"):
                detail = f"Защита в реальном времени активна. Базы: {d.get('signature_age', 0)} дн. назад"
                add_row("Microsoft Defender", "Активен", "ok", detail)
            else:
                add_row("Microsoft Defender", "Отключён", "bad",
                        "Защита в реальном времени или антивирус отключены.")
        else:
            add_row("Microsoft Defender", "Нет данных", "muted",
                    "Не удалось опросить Defender (возможно, используется сторонний антивирус).")

        fw = sec.get("firewall") or []
        if fw:
            names = {"Domain": "Доменный", "Private": "Частный", "Public": "Публичный"}
            disabled = [names.get(p["name"], p["name"]) for p in fw if not p["enabled"]]
            if disabled:
                add_row("Брандмауэр Windows", "Отключён", "bad",
                        "Отключены профили: " + ", ".join(disabled))
            else:
                add_row("Брандмауэр Windows", "Активен", "ok",
                        "Включены все профили: доменный, частный, публичный.")
        else:
            add_row("Брандмауэр Windows", "Нет данных", "muted", "Не удалось получить состояние профилей.")

        sb = sec.get("secure_boot")
        if sb is True:
            add_row("Безопасная загрузка (Secure Boot)", "Включена", "ok",
                    "Загрузка подписанных компонентов контролируется UEFI.")
        elif sb is False:
            add_row("Безопасная загрузка (Secure Boot)", "Отключена", "warn",
                    "Рекомендуется включить Secure Boot в настройках UEFI.")
        else:
            add_row("Безопасная загрузка (Secure Boot)", "Недоступно", "muted",
                    "Прошивка Legacy BIOS или недостаточно прав для проверки.")

    # ------------------------------------------------------------------
    def _refresh_live(self):
        if not self.isVisible():
            return
        try:
            live = dashboard.get_live_stats()
        except Exception:
            return
        s = self.static
        cpu = live["cpu"]
        phys, logical = s["cpu_cores_physical"], s["cpu_cores_logical"]
        self.card_cpu.set_value(
            f"{cpu:.0f}%",
            f"{phys} {ru_plural(phys, 'ядро', 'ядра', 'ядер')} / "
            f"{logical} {ru_plural(logical, 'поток', 'потока', 'потоков')}, "
            f"макс. поток: {max(live.get('per_cpu') or [0]) if live.get('per_cpu') else 0:.0f}%",
            percent=cpu, tone="bad" if cpu >= 90 else ("warn" if cpu >= 70 else "accent"),
        )
        ram_pct = live["ram_percent"]
        self.card_ram.set_value(
            f"{ram_pct:.0f}%",
            f"Использовано {winapi.format_bytes(live['ram_used'])} из {winapi.format_bytes(live['ram_total'])}",
            percent=ram_pct, tone="bad" if ram_pct >= 90 else ("warn" if ram_pct >= 75 else "accent"),
        )
        disks = live.get("disks") or []
        if disks:
            disk = disks[0]
            self.card_disk.set_value(
                f"{disk['percent']:.0f}%",
                f"{disk['mountpoint']} ({disk['fstype']}) — свободно {winapi.format_bytes(disk['free'])} из {winapi.format_bytes(disk['total'])}",
                percent=disk["percent"],
                tone="bad" if disk["percent"] >= 92 else ("warn" if disk["percent"] >= 80 else "accent"),
            )
        boot = datetime.fromtimestamp(s["boot_time"]).strftime("%d.%m.%Y %H:%M")
        extra = f"Процессов: {live['processes']} · Загрузка: {boot}"
        bat = live.get("battery")
        if bat:
            extra += f" · Батарея: {bat['percent']}%"
        self.card_uptime.set_value(winapi.format_duration(live["uptime"]), extra)

        self._update_disks(disks)
        self._update_top_processes(live.get("top_processes") or [])

    @staticmethod
    def _disk_tone(percent: float) -> str:
        if percent >= 92:
            return "bad"
        if percent >= 80:
            return "warn"
        return "accent"

    def _update_disks(self, disks: list[dict]):
        order = [d["mountpoint"] for d in disks]
        if order != self._disk_order:
            # Disk set changed (or first fill): rebuild rows once.
            clear_layout(self.disks_box)
            self._disk_rows = []
            self._disk_empty = None
            self._disk_order = order
            if not disks:
                empty = QLabel("Логические диски не найдены")
                empty.setObjectName("muted")
                self.disks_box.addWidget(empty)
                self._disk_empty = empty
                return
            for disk in disks:
                row = QWidget()
                lay = QVBoxLayout(row)
                lay.setContentsMargins(0, 0, 0, 0)
                lay.setSpacing(4)
                top = QHBoxLayout()
                top.setSpacing(8)
                name = QLabel()
                name.setStyleSheet("font-weight: 600;")
                top.addWidget(name)
                top.addStretch(1)
                pct_label = QLabel()
                pct_label.setStyleSheet("font-weight: 700;")
                top.addWidget(pct_label)
                lay.addLayout(top)
                bar = QProgressBar()
                bar.setRange(0, 100)
                bar.setTextVisible(False)
                bar.setFixedHeight(6)
                lay.addWidget(bar)
                # Explicit numbers: the bar shows used space, so spell out used/total/free.
                detail = QLabel()
                detail.setObjectName("dim")
                lay.addWidget(detail)
                self.disks_box.addWidget(row)
                self._disk_rows.append(
                    {"mountpoint": disk["mountpoint"], "name": name, "pct": pct_label, "bar": bar, "detail": detail}
                )
        for row, disk in zip(self._disk_rows, disks):
            row["name"].setText(dashboard.disk_caption(disk["mountpoint"], disk.get("label") or "", disk["fstype"]))
            pct = int(round(disk["percent"]))
            row["pct"].setText(f"{pct}%")
            row["detail"].setText(
                f"Занято {winapi.format_bytes(disk['used'])} из {winapi.format_bytes(disk['total'])} · "
                f"свободно {winapi.format_bytes(disk['free'])}"
            )
            row["bar"].setValue(pct)
            tone = self._disk_tone(disk["percent"])
            if row["bar"].property("tone") != tone:
                row["bar"].setProperty("tone", tone)
                row["bar"].style().unpolish(row["bar"])
                row["bar"].style().polish(row["bar"])

    def _update_top_processes(self, procs: list[dict]):
        if not procs:
            if self._proc_rows or self._proc_empty is None:
                clear_layout(self.proc_box)
                self._proc_rows = []
                empty = QLabel("Нет данных о процессах")
                empty.setObjectName("muted")
                self.proc_box.addWidget(empty)
                self._proc_empty = empty
            return
        if self._proc_empty is not None:
            self.proc_box.removeWidget(self._proc_empty)
            self._proc_empty.deleteLater()
            self._proc_empty = None
        if len(procs) != len(self._proc_rows):
            # Number of leader rows changed: rebuild (normally once, on first fill).
            clear_layout(self.proc_box)
            self._proc_rows = []
            for _ in range(len(procs)):
                row = QWidget()
                lay = QHBoxLayout(row)
                lay.setContentsMargins(0, 2, 0, 2)
                lay.setSpacing(8)
                name = QLabel()
                name.setStyleSheet("font-weight: 600;")
                name.setMinimumWidth(150)
                lay.addWidget(name)
                pid = QLabel()
                pid.setObjectName("dim")
                lay.addWidget(pid)
                lay.addStretch(1)
                mem = QLabel()
                mem.setObjectName("muted")
                lay.addWidget(mem)
                self.proc_box.addWidget(row)
                self._proc_rows.append({"name": name, "pid": pid, "mem": mem})
        for row, proc in zip(self._proc_rows, procs):
            row["name"].setText(proc["name"])
            row["pid"].setText(f"PID {proc['pid']}")
            row["mem"].setText(winapi.format_bytes(proc["memory_mb"] * 1024 * 1024))

    # ------------------------------------------------------------------
    def on_show(self):
        self._refresh_live()
        if not self._timer.isActive():
            self._timer.start()
        if not self.security_loaded and not self._loading:
            self._load_security()
        self._loaded = True

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

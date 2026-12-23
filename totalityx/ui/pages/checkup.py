"""Quick security check-up page."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar

from ...core.checkup import SEVERITY_RU, apply_fix, run_quick_check
from ..widgets import (
    COLOR_BAD, COLOR_MUTED, COLOR_OK, COLOR_WARN, PageHeader, StatCard, cell, confirm, info,
    make_button, make_table, ru_plural, set_rows, table_card,
)
from .base import BasePage

SEV_COLOR = {"high": COLOR_BAD, "medium": COLOR_WARN, "info": COLOR_MUTED}


class CheckupPage(BasePage):
    title = "Быстрая проверка"
    # (step_index, total_steps, step_label) — emitted from the worker thread, queued to the UI thread.
    progress_changed = Signal(int, int, str)

    def __init__(self, main):
        super().__init__(main)
        self.findings: list[dict] = []
        self.last_stats: dict = {}
        self.has_run = False
        self._recheck = False
        self.progress_changed.connect(self._on_progress)

        header = PageHeader(
            "Быстрая проверка",
            "Комплексная проверка ограничений, автозапуска, hosts, Defender, брандмауэра, UAC, служб и задач планировщика.",
        )
        self.run_btn = make_button("Запустить проверку", "primary")
        self.run_btn.clicked.connect(lambda: self.run_check())
        header.actions.addWidget(self.run_btn)
        self.lay.addWidget(header)

        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.c_high = StatCard("Высокий риск", "—", "Ограничения, автозапуск, отключённая защита")
        self.c_medium = StatCard("Средний риск", "—", "Подозрительные службы, задачи, устаревшие базы")
        self.c_total = StatCard("Всего найдено", "—", "Проверка ещё не запускалась")
        for c in (self.c_high, self.c_medium, self.c_total):
            c.bar.hide()
            cards.addWidget(c, 1)
        self.lay.addLayout(cards)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setFixedHeight(6)
        self.progress.hide()
        self.lay.addWidget(self.progress)

        self.banner = QLabel(
            "Нажмите «Запустить проверку». Проверка выполняется локально, ничего не изменяет и занимает несколько секунд."
        )
        self.banner.setObjectName("infoBanner")
        self.banner.setWordWrap(True)
        self.lay.addWidget(self.banner)

        # Filled after a run with the real scope: how many rules/entries/services/tasks were inspected.
        self.scope_label = QLabel("")
        self.scope_label.setObjectName("dim")
        self.scope_label.setWordWrap(True)
        self.scope_label.hide()
        self.lay.addWidget(self.scope_label)

        tools = QHBoxLayout()
        tools.setSpacing(8)
        self.fix_one_btn = make_button("Исправить выбранное", "success")
        self.fix_one_btn.clicked.connect(self._fix_selected)
        self.fix_one_btn.setEnabled(False)
        tools.addWidget(self.fix_one_btn)
        self.fix_all_btn = make_button("Исправить всё автоматически", "default")
        self.fix_all_btn.clicked.connect(self._fix_all)
        self.fix_all_btn.setEnabled(False)
        tools.addWidget(self.fix_all_btn)
        tools.addStretch(1)
        self.hint_label = QLabel("")
        self.hint_label.setObjectName("muted")
        tools.addWidget(self.hint_label)
        self.lay.addLayout(tools)

        self.table = make_table(["Важность", "Категория", "Проблема", "Подробности"], stretch_col=3,
                                widths={0: 110, 1: 130, 2: 280}, min_height=300)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        self.table.cellDoubleClicked.connect(lambda *_: self._fix_selected())
        self.lay.addWidget(table_card(self.table), 1)

        self._selection_changed()

    # ------------------------------------------------------------------
    def run_check(self, silent: bool = False):
        if self._loading:
            return
        self.run_btn.setEnabled(False)
        self.run_btn.setText("Проверка…")
        if not silent:
            self.hint_label.setText("")
        self.scope_label.hide()
        self.progress.setRange(0, 8)
        self.progress.setValue(0)
        self.progress.show()
        self.banner.setText("Выполняется проверка…")
        self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)
        stats: dict = {}

        def work():
            return run_quick_check(progress=self.progress_changed.emit, stats=stats)

        self.run(work, on_done=lambda f: self._done(f, silent, stats), on_error=self._error,
                 on_finished=self._finish)

    def _on_progress(self, index: int, total: int, label: str):
        if not self._loading:
            return
        self.progress.setRange(0, total)
        self.progress.setValue(index + 1)
        self.banner.setText(f"Проверка {index + 1} из {total}: {label}…")

    def _error(self, msg: str):
        self.banner.setText(f"Ошибка проверки: {msg}")
        self.banner.setObjectName("warningBanner")
        self._restyle(self.banner)

    def _finish(self):
        self.run_btn.setEnabled(True)
        self.run_btn.setText("Запустить проверку")
        self.progress.hide()
        if self.has_run:
            self.fix_all_btn.setEnabled(any(f.get("fix") for f in self.findings))
            self._selection_changed()

    def _restyle(self, widget):
        widget.style().unpolish(widget)
        widget.style().polish(widget)

    def _scope_text(self) -> str:
        st = self.last_stats
        if not st:
            return ""
        parts: list[str] = []
        rules = st.get("restriction_rules") or 0
        if rules:
            text = f"{rules} {ru_plural(rules, 'правило', 'правила', 'правил')} ограничений"
            custom = st.get("custom_rules") or 0
            if custom:
                text += f" (+{custom} {ru_plural(custom, 'пользовательское правило', 'пользовательских правила', 'пользовательских правил')})"
            parts.append(text)
        autoruns = st.get("autoruns")
        if autoruns:
            parts.append(f"{autoruns} {ru_plural(autoruns, 'запись', 'записи', 'записей')} автозапуска")
        hosts = st.get("hosts")
        if hosts:
            parts.append(f"{hosts} {ru_plural(hosts, 'строка', 'строки', 'строк')} hosts")
        if st.get("security"):
            parts.append("UAC, Defender, брандмауэр и SmartScreen")
        services = st.get("services")
        if services is not None:
            parts.append(f"{services} {ru_plural(services, 'служба', 'службы', 'служб')}")
        tasks = st.get("tasks")
        if tasks is not None:
            parts.append(f"{tasks} {ru_plural(tasks, 'задача', 'задачи', 'задач')} планировщика")
        if not parts:
            return ""
        text = "Проверено: " + ", ".join(parts)
        duration = st.get("duration") or 0
        if duration:
            text += f" · {duration:.1f} с".replace(".", ",")
        return text + "."

    def _done(self, findings: list[dict], silent: bool, stats: dict | None = None):
        self.has_run = True
        self.findings = findings
        self.last_stats = dict(stats or {})
        scope = self._scope_text()
        self.scope_label.setText(scope)
        self.scope_label.setVisible(bool(scope))
        high = sum(1 for f in findings if f["severity"] == "high")
        medium = sum(1 for f in findings if f["severity"] == "medium")
        self.c_high.set_value(str(high), "Ограничения, автозапуск, отключённая защита",
                              pill=("требует внимания" if high else "чисто", "bad" if high else "ok"))
        self.c_high.value.setStyleSheet(f"color: {COLOR_BAD if high else COLOR_OK};")
        self.c_medium.set_value(str(medium), "Подозрительные службы, задачи, устаревшие базы",
                                pill=("есть замечания" if medium else "чисто", "warn" if medium else "ok"))
        self.c_medium.value.setStyleSheet(f"color: {COLOR_WARN if medium else COLOR_OK};")
        self.c_total.set_value(str(len(findings)), "автоматически исправимых: "
                              + str(sum(1 for f in findings if f.get("fix"))))
        self.c_total.value.setStyleSheet("color: #ffffff;")
        fixable = sum(1 for f in findings if f.get("fix"))
        self.fix_all_btn.setEnabled(fixable > 0 and not self._loading)
        if findings:
            self.banner.setText(
                f"Обнаружено проблем: {len(findings)} (высокий риск — {high}, средний — {medium}). "
                f"Из них можно исправить автоматически: {fixable}. Выберите строку и нажмите «Исправить выбранное»."
            )
            self.banner.setObjectName("warningBanner" if high else "infoBanner")
        else:
            self.banner.setText("Проблем не обнаружено: ограничений, подозрительного автозапуска и отклонений защиты не найдено.")
            self.banner.setObjectName("infoBanner")
        self._restyle(self.banner)
        rows = []
        for f in findings:
            sev = f["severity"]
            rows.append(
                [
                    cell(SEVERITY_RU.get(sev, sev), SEV_COLOR.get(sev, COLOR_MUTED), data=f, bold=True),
                    cell(f["category"], COLOR_MUTED),
                    cell(f["title"], "#ffffff"),
                    cell(f["fix_hint"] or f["detail"], COLOR_MUTED, tooltip=f["detail"]),
                ]
            )
        set_rows(self.table, rows)
        self._selection_changed()
        if not silent:
            self.notify(f"Проверка завершена: найдено {len(findings)}", "ok" if not findings else ("warn" if not high else "bad"))

    # ------------------------------------------------------------------
    def _selected_finding(self) -> dict | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _selection_changed(self):
        f = self._selected_finding()
        if f is None:
            self.fix_one_btn.setEnabled(False)
            self.fix_one_btn.setText("Исправить выбранное")
            self.hint_label.setText("")
            return
        if f.get("fix"):
            self.fix_one_btn.setEnabled(not self._loading)
            self.fix_one_btn.setText("Исправить выбранное")
            self.hint_label.setText("Проблема исправима автоматически")
        else:
            self.fix_one_btn.setEnabled(False)
            self.hint_label.setText("Автоисправление недоступно — см. рекомендацию")

    def _confirm_fix(self, text: str) -> bool:
        if not self.main.config.get("confirm_actions", True):
            return True
        return confirm(self, "Подтверждение исправления", text, "Исправить", danger=False)

    def _fix_selected(self):
        if self._loading:
            return
        f = self._selected_finding()
        if f is None:
            return
        if not f.get("fix"):
            info(self, "Ручное исправление", f["title"], f.get("fix_hint") or "Исправьте проблему вручную.")
            return
        if not self._confirm_fix(f"Исправить проблему «{f['title']}»?"):
            return
        fix = f["fix"]
        self.fix_one_btn.setEnabled(False)
        self.run(lambda: apply_fix(fix), on_done=self._fix_done, on_finished=self._finish_fix)

    def _fix_done(self, result: tuple[bool, str]):
        ok, msg = result
        self.notify(msg if ok else f"Не удалось: {msg}", "ok" if ok else "bad")
        self._recheck = True

    def _finish_fix(self):
        self._selection_changed()
        if self._recheck:
            self._recheck = False
            self.run_check(silent=True)

    def _fix_all(self):
        if self._loading:
            return
        fixable = [f for f in self.findings if f.get("fix")]
        if not fixable:
            return
        if not self._confirm_fix(f"Автоматически исправить найденные проблемы ({len(fixable)} шт.)?"):
            return

        def work():
            results = []
            for f in fixable:
                ok, msg = apply_fix(f["fix"])
                results.append((f["title"], ok, msg))
            return results

        self.fix_all_btn.setEnabled(False)
        self.fix_one_btn.setEnabled(False)
        self.progress.setRange(0, 0)
        self.progress.show()
        self.banner.setText("Исправление проблем…")
        self._restyle(self.banner)

        def done(results):
            ok_count = sum(1 for _, ok, _ in results if ok)
            failed = [f"{title}: {msg}" for title, ok, msg in results if not ok]
            self.notify(f"Исправлено {ok_count} из {len(results)}", "ok" if not failed else "warn")
            if failed:
                info(self, "Часть проблем не исправлена", f"Исправлено {ok_count} из {len(results)}.",
                     "\n".join(failed[:10]))
            self._recheck = True

        self.run(work, on_done=done, on_error=lambda m: self.notify(f"Ошибка: {m}", "bad"),
                 on_finished=self._finish_all)

    def _finish_all(self):
        self.progress.hide()
        if self._recheck:
            self._recheck = False
            self.run_check(silent=True)
            return
        self.fix_all_btn.setEnabled(any(f.get("fix") for f in self.findings))
        self._selection_changed()

    def on_show(self):
        self._loaded = True
        if not self.has_run and not self._loading:
            self.run_check()

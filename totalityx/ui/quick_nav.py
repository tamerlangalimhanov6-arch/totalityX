"""Quick section switcher (Ctrl+K): search pages by title, section and keywords."""
from __future__ import annotations

from typing import Iterable, NamedTuple

from PySide6.QtCore import QEvent, QSize, Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget,
)

EMPTY_TEXT = "Ничего не найдено — попробуйте другое слово"


class NavEntry(NamedTuple):
    page_id: str
    title: str
    icon: str
    section: str
    keywords: str


def normalize_text(text) -> str:
    """Case-fold text, treat «ё» as «е» and hyphens as spaces so queries match naturally."""
    folded = str(text or "").casefold().replace("ё", "е").replace("-", " ")
    return " ".join(folded.split())


def _haystack(entry: NavEntry) -> str:
    return normalize_text(" ".join((entry.title, entry.section, entry.page_id, entry.keywords)))


def _words_match(tokens: list[str], words: list[str]) -> bool:
    """Every query word must be a prefix of some word in the text.

    Prefix matching handles Russian inflections («вирус» → «вирусы», «настройк» → «настройки»)
    without false substring hits («тема» must not match «система»).
    """
    return all(any(token.startswith(word) for token in tokens) for word in words)


def filter_entries(entries: Iterable[NavEntry], query: str) -> list[NavEntry]:
    """Return entries matching every word of the query, best title matches first."""
    items = list(entries)
    phrase = normalize_text(query)
    if not phrase:
        return items
    words = phrase.split()
    scored: list[tuple[int, int, NavEntry]] = []
    for index, entry in enumerate(items):
        title = normalize_text(entry.title)
        section = normalize_text(entry.section)
        tokens = _haystack(entry).split(" ")
        if not _words_match(tokens, words):
            continue
        if title == phrase:
            rank = 0
        elif title.startswith(phrase):
            rank = 1
        elif phrase in title:
            rank = 2
        elif _words_match(title.split(" "), words):
            rank = 3
        elif _words_match(section.split(" "), words):
            rank = 4
        else:
            rank = 5
        scored.append((rank, index, entry))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [entry for _rank, _index, entry in scored]


def _row_widget(entry: NavEntry, current: bool) -> QWidget:
    row = QWidget()
    row.setObjectName("quickNavRow")
    row.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    lay = QHBoxLayout(row)
    lay.setContentsMargins(10, 7, 10, 7)
    lay.setSpacing(10)

    icon = QLabel(entry.icon)
    icon.setObjectName("quickNavIcon")
    icon.setAlignment(Qt.AlignCenter)
    icon.setFixedWidth(24)
    icon.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    lay.addWidget(icon)

    title = QLabel(entry.title)
    title.setObjectName("quickNavTitle")
    title.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    lay.addWidget(title)
    lay.addStretch(1)

    section = QLabel("открыт" if current else entry.section)
    section.setObjectName("quickNavSection")
    section.setAttribute(Qt.WA_TransparentForMouseEvents, True)
    lay.addWidget(section)
    return row


class QuickNavDialog(QDialog):
    """Modal palette listing every section, filtered as the user types.

    Focus always stays in the search field: ↑/↓ move the highlight, PageUp/PageDown jump by
    five rows, Enter opens the highlighted section, Esc closes the dialog, double click opens.
    """

    def __init__(self, entries: Iterable[NavEntry], parent=None, current_page: str | None = None):
        super().__init__(parent)
        self.setObjectName("quickNavDialog")
        self.setWindowTitle("Переход к разделу")
        self.setModal(True)
        self.resize(620, 460)
        self.setMinimumSize(420, 300)

        self._entries = list(entries)
        self._current_page = current_page
        self.selected_page: str | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 12)
        lay.setSpacing(10)

        self.input = QLineEdit(self)
        self.input.setObjectName("quickNavInput")
        self.input.setPlaceholderText("Поиск раздела: название или ключевое слово…")
        self.input.setClearButtonEnabled(True)
        self.input.setToolTip("Например: «журнал», «hosts», «вирус», «тема», «MBR»")
        self.input.textChanged.connect(self._refresh)
        self.input.installEventFilter(self)
        lay.addWidget(self.input)

        self.list = QListWidget(self)
        self.list.setObjectName("quickNavList")
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.setSelectionMode(QListWidget.SingleSelection)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list.setUniformItemSizes(False)
        self.list.itemDoubleClicked.connect(self._accept_item)
        lay.addWidget(self.list, 1)

        self.hint = QLabel("↑↓ — выбор · Enter — открыть · Esc — отмена", self)
        self.hint.setObjectName("quickNavHint")
        lay.addWidget(self.hint)

        self._current_matches: list[NavEntry] = []
        self._refresh("")
        self.input.setFocus()

    # ------------------------------------------------------------------
    def visible_page_ids(self) -> list[str]:
        """Page ids currently listed (in display order); useful for tests and accessibility."""
        return [entry.page_id for entry in self._current_matches]

    def _refresh(self, text: str):
        self._current_matches = filter_entries(self._entries, text)
        self.list.clear()
        if not self._current_matches:
            placeholder = QListWidgetItem(EMPTY_TEXT)
            placeholder.setFlags(Qt.NoItemFlags)
            placeholder.setForeground(QColor("#8b94aa"))
            self.list.addItem(placeholder)
            self.list.setCurrentRow(-1)
            return
        for entry in self._current_matches:
            item = QListWidgetItem()
            item.setData(Qt.UserRole, entry.page_id)
            row = _row_widget(entry, entry.page_id == self._current_page)
            item.setSizeHint(QSize(row.sizeHint().width(), max(40, row.sizeHint().height())))
            self.list.addItem(item)
            self.list.setItemWidget(item, row)
        self.list.setCurrentRow(0)

    def _move_selection(self, delta: int):
        count = len(self._current_matches)
        if count <= 0:
            return
        row = self.list.currentRow()
        if row < 0:
            row = 0 if delta > 0 else count - 1
        else:
            row = (row + delta) % count
        self.list.setCurrentRow(row)
        item = self.list.item(row)
        if item is not None:
            self.list.scrollToItem(item)

    def _accept_item(self, item):
        if item is None:
            return
        page_id = item.data(Qt.UserRole)
        if isinstance(page_id, str) and page_id:
            self.selected_page = page_id
            self.accept()

    def _accept_current(self):
        self._accept_item(self.list.currentItem())

    def eventFilter(self, watched, event):
        if watched is self.input and event.type() == QEvent.KeyPress:
            key = event.key()
            if key in (Qt.Key_Return, Qt.Key_Enter):
                self._accept_current()
                return True
            if key == Qt.Key_Down:
                self._move_selection(1)
                return True
            if key == Qt.Key_Up:
                self._move_selection(-1)
                return True
            if key == Qt.Key_PageDown:
                self._move_selection(5)
                return True
            if key == Qt.Key_PageUp:
                self._move_selection(-5)
                return True
        return super().eventFilter(watched, event)

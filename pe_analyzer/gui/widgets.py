"""공용 위젯: 필터/정렬/복사가 되는 데이터 뷰, 파일 드롭 영역."""
from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QBrush, QColor, QFont, QGuiApplication, QKeySequence, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QTreeView, QVBoxLayout, QWidget,
)

SORT_ROLE = Qt.ItemDataRole.UserRole + 1

WARN_BG = QColor("#ffe9c7")
DANGER_BG = QColor("#ffd6d6")
DARK_TEXT = QColor("#202020")


def hx(value: int, width: int = 0) -> str:
    return f"0x{value:0{width}X}"


class DataView(QWidget):
    """QTreeView + 필터 입력창. 표(평면)와 트리 모두 이 위젯 하나로 표현한다."""

    def __init__(self, headers: Sequence[str], *, filterable: bool = False, tree: bool = False,
                 filter_hint: str = "필터 (대소문자 무시)", parent: QWidget | None = None):
        super().__init__(parent)
        self._tree = tree
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        self.model = QStandardItemModel(0, len(headers), self)
        self.model.setHorizontalHeaderLabels(list(headers))

        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(SORT_ROLE)
        self.proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.proxy.setFilterKeyColumn(-1)
        self.proxy.setRecursiveFilteringEnabled(True)
        self.proxy.setAutoAcceptChildRows(True)

        self.filter_edit: QLineEdit | None = None
        if filterable:
            self.filter_edit = QLineEdit(self)
            self.filter_edit.setPlaceholderText(filter_hint)
            self.filter_edit.setClearButtonEnabled(True)
            self.filter_edit.textChanged.connect(self._apply_filter)
            layout.addWidget(self.filter_edit)

        self.view = QTreeView(self)
        self.view.setModel(self.proxy)
        self.view.setRootIsDecorated(tree)
        self.view.setAlternatingRowColors(True)
        self.view.setUniformRowHeights(True)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(-1, Qt.SortOrder.AscendingOrder)  # 원래 순서 유지
        layout.addWidget(self.view)

        copy_action = QAction("복사", self.view)
        copy_action.setShortcut(QKeySequence.StandardKey.Copy)
        copy_action.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy_action.triggered.connect(self.copy_selection)
        self.view.addAction(copy_action)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)

    # ------------------------------------------------------------------ #
    def clear(self) -> None:
        self.model.removeRows(0, self.model.rowCount())
        if self.filter_edit:
            self.filter_edit.clear()
        self.view.sortByColumn(-1, Qt.SortOrder.AscendingOrder)

    def add_row(self, values: Sequence[object], *, parent: QStandardItem | None = None,
                sort_keys: Sequence[object] | None = None, background: QColor | None = None,
                bold: bool = False) -> QStandardItem:
        items = []
        for col, value in enumerate(values):
            item = QStandardItem("" if value is None else str(value))
            key = sort_keys[col] if sort_keys is not None and col < len(sort_keys) else None
            item.setData(key if key is not None else item.text().lower(), SORT_ROLE)
            if background is not None:
                item.setBackground(QBrush(background))
                item.setForeground(QBrush(DARK_TEXT))
            if bold:
                font = QFont()
                font.setBold(True)
                item.setFont(font)
            items.append(item)
        (parent or self.model.invisibleRootItem()).appendRow(items)
        return items[0]

    def finish(self, *, expanded: bool = False) -> None:
        # 접힌 자식 행은 너비 계산에서 빠지므로, 펼친 상태로 계산한 뒤 원하는 상태로 되돌린다.
        if self._tree:
            self.view.expandAll()
        for col in range(self.model.columnCount()):
            self.view.resizeColumnToContents(col)
            if self.view.columnWidth(col) > 600:
                self.view.setColumnWidth(col, 600)
        if self._tree and not expanded:
            self.view.collapseAll()

    # ------------------------------------------------------------------ #
    def _apply_filter(self, text: str) -> None:
        self.proxy.setFilterFixedString(text)
        if self._tree and text:
            self.view.expandAll()

    def copy_selection(self) -> None:
        rows = self.view.selectionModel().selectedRows()
        if not rows:
            return
        cols = self.proxy.columnCount()
        lines = ["\t".join(str(idx.sibling(idx.row(), c).data() or "") for c in range(cols)) for idx in rows]
        QGuiApplication.clipboard().setText("\n".join(lines))


class DropZone(QFrame):
    """파일이 열리기 전 보여주는 안내 영역. 클릭하면 파일 선택 창을 연다."""

    clicked = Signal()

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet(
            "#dropZone { border: 3px dashed #8a8a8a; border-radius: 16px; margin: 40px; }"
            "#dropZone[active=\"true\"] { border-color: #2f7de1; background: rgba(47,125,225,0.08); }"
        )
        label = QLabel(
            "<div style='font-size:22pt; font-weight:600'>PE 파일을 여기에 끌어다 놓으세요</div>"
            "<div style='font-size:12pt; color:#808080; margin-top:12px'>"
            "또는 클릭해서 선택 — EXE, DLL, SYS, OCX, CPL, SCR 등 (PE32 / PE32+)</div>",
            self,
        )
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout = QVBoxLayout(self)
        layout.addWidget(label)

    def set_active(self, active: bool) -> None:
        self.setProperty("active", "true" if active else "false")
        self.style().unpolish(self)
        self.style().polish(self)

    def mousePressEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


# --------------------------------------------------------------------------- #
# 문자열 뷰: 수만 개 행을 다루므로 QStandardItemModel 대신 가벼운 전용 모델 사용
# --------------------------------------------------------------------------- #
class StringsModel(QAbstractTableModel):
    HEADERS = ["오프셋", "인코딩", "분류", "문자열"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows: list = []
        self._labels: dict[str, str] = {}

    def set_rows(self, rows: list, labels: dict[str, str]) -> None:
        self.beginResetModel()
        self._rows, self._labels = rows, labels
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def row(self, index: int):
        return self._rows[index]

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        s = self._rows[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return (f"0x{s.offset:08X}", "UTF-16" if s.encoding == "utf16" else "ASCII",
                    self._labels.get(s.category, ""), s.value)[col]
        if role == SORT_ROLE:
            return (s.offset, s.encoding, s.category or "~", s.value.lower())[col]
        if role == Qt.ItemDataRole.BackgroundRole and s.category in ("url", "ip", "suspicious"):
            return QBrush(WARN_BG)
        if role == Qt.ItemDataRole.ForegroundRole and s.category in ("url", "ip", "suspicious"):
            return QBrush(DARK_TEXT)
        return None


class StringsProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.category: str | None = None  # None = 전체, "*" = 분류된 것만
        self.text = ""
        self.setSortRole(SORT_ROLE)

    def set_filter(self, category: str | None, text: str) -> None:
        self.category, self.text = category, text.lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent) -> bool:  # noqa: N802
        s = self.sourceModel().row(row)
        if self.category == "*" and not s.category:
            return False
        if self.category not in (None, "*") and s.category != self.category:
            return False
        return not self.text or self.text in s.value.lower()


class StringsView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        bar = QHBoxLayout()
        self.category_box = QComboBox(self)
        self.filter_edit = QLineEdit(self)
        self.filter_edit.setPlaceholderText("문자열 검색 (대소문자 무시)")
        self.filter_edit.setClearButtonEnabled(True)
        self.count_label = QLabel(self)
        bar.addWidget(self.category_box)
        bar.addWidget(self.filter_edit, 1)
        bar.addWidget(self.count_label)
        layout.addLayout(bar)

        self.model = StringsModel(self)
        self.proxy = StringsProxy(self)
        self.proxy.setSourceModel(self.model)
        self.view = QTreeView(self)
        self.view.setModel(self.proxy)
        self.view.setRootIsDecorated(False)
        self.view.setUniformRowHeights(True)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        layout.addWidget(self.view)

        copy_action = QAction("복사", self.view)
        copy_action.setShortcut(QKeySequence.StandardKey.Copy)
        copy_action.setShortcutContext(Qt.ShortcutContext.WidgetShortcut)
        copy_action.triggered.connect(self._copy)
        self.view.addAction(copy_action)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)

        self._timer = QTimer(self)  # 입력할 때마다 10만 행을 다시 거르지 않도록 지연
        self._timer.setSingleShot(True)
        self._timer.setInterval(250)
        self._timer.timeout.connect(self._apply)
        self.filter_edit.textChanged.connect(lambda _: self._timer.start())
        self.category_box.currentIndexChanged.connect(self._apply)

    def set_strings(self, rows: list, labels: dict[str, str], total: int) -> None:
        self._total = total
        self.model.set_rows(rows, labels)
        counts: dict[str, int] = {}
        for s in rows:
            if s.category:
                counts[s.category] = counts.get(s.category, 0) + 1
        self.category_box.blockSignals(True)
        self.category_box.clear()
        self.category_box.addItem(f"전체 ({len(rows):,})", None)
        self.category_box.addItem(f"분류된 문자열만 ({sum(counts.values()):,})", "*")
        for key, label in labels.items():
            if counts.get(key):
                self.category_box.addItem(f"{label} ({counts[key]:,})", key)
        self.category_box.blockSignals(False)
        self.filter_edit.blockSignals(True)
        self.filter_edit.clear()
        self.filter_edit.blockSignals(False)
        self._apply()
        self.view.setColumnWidth(0, 100)
        self.view.setColumnWidth(1, 70)
        self.view.setColumnWidth(2, 100)

    def _apply(self) -> None:
        self.proxy.set_filter(self.category_box.currentData(), self.filter_edit.text())
        shown = self.proxy.rowCount()
        note = f" (전체 {self._total:,}개 중 앞부분만 보관)" if self._total > self.model.rowCount() else ""
        self.count_label.setText(f"{shown:,}개 표시{note}")

    def _copy(self) -> None:
        rows = self.view.selectionModel().selectedRows(3)
        if rows:
            QGuiApplication.clipboard().setText("\n".join(str(i.data()) for i in rows))

"""'행위 요약' 탭: 분류별 행위(확인/정적), 실행 흐름, IOC."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget

from .widgets import DANGER_BG, WARN_BG, DataView

_SEVERITY = {3: "높음", 2: "주의", 1: "정보"}


class BehaviorPanel(QWidget):
    emulate_clicked = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        desc = QLabel(
            "정적 분석(자체 규칙, capa, FLOSS, 문자열)과 에뮬레이션에서 관찰한 행위를 분류별로 모았습니다. "
            "<b>●</b>는 에뮬레이션에서 실제로 일어난 행위, <b>○</b>는 코드·문자열로만 보이는 가능성입니다.", self)
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #808080")
        layout.addWidget(desc)

        head = QHBoxLayout()
        self.summary_label = QLabel(self)
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.emulate_button = QPushButton("에뮬레이션으로 확인하기 →", self)
        self.emulate_button.clicked.connect(self.emulate_clicked)
        head.addWidget(self.summary_label, 1)
        head.addWidget(self.emulate_button)
        layout.addLayout(head)

        split = QSplitter(Qt.Orientation.Vertical, self)
        self.behavior_view = DataView(["행위 / 근거", "확인", "출처", "ATT&CK", "심각도"], tree=True, filterable=True,
                                      filter_hint="행위, 근거, ATT&CK ID로 필터")
        self.timeline_view = DataView(["순서", "분류", "행위"])
        self.ioc_view = DataView(["종류", "값", "확인", "출처"], filterable=True, filter_hint="IOC 필터")
        copy = QPushButton("IOC 전체 복사", self)
        copy.clicked.connect(self.copy_iocs)
        split.addWidget(self._titled("행위", self.behavior_view))
        split.addWidget(self._titled("실행 흐름 (에뮬레이션)", self.timeline_view))
        split.addWidget(self._titled("IOC", self.ioc_view, copy))
        split.setSizes([420, 160, 200])
        layout.addWidget(split, 1)
        self._iocs = []

    def _titled(self, title: str, view: QWidget, extra: QWidget | None = None) -> QWidget:
        box = QWidget(self)
        v = QVBoxLayout(box)
        v.setContentsMargins(0, 4, 0, 0)
        head = QHBoxLayout()
        head.addWidget(QLabel(f"<b>{title}</b>", box), 1)
        if extra is not None:
            head.addWidget(extra)
        v.addLayout(head)
        v.addWidget(view)
        return box

    # ------------------------------------------------------------------ #
    def show_report(self, br, can_emulate: bool) -> None:
        for v in (self.behavior_view, self.timeline_view, self.ioc_view):
            v.clear()
        self._iocs = []
        if br is None:
            self.summary_label.setText("")
            self.emulate_button.setVisible(False)
            return
        self.summary_label.setText(f"<b>{br.summary()}</b>")
        self.emulate_button.setVisible(can_emulate and not br.emulated)

        bv = self.behavior_view
        for category, items in br.by_category():
            confirmed = sum(1 for b in items if b.confirmed)
            mark = f"● 확인 {confirmed}" if confirmed else "○ 정적"
            top = max(b.severity for b in items)
            parent = bv.add_row([f"{category} ({len(items)})", mark, "", "", _SEVERITY.get(top, "")],
                                sort_keys=[None, -confirmed, None, None, -top], bold=True)
            for b in items:
                bg = (DANGER_BG if b.severity >= 3 else WARN_BG) if b.confirmed else None
                sources = ", ".join(dict.fromkeys(e.source for e in b.evidence))
                row = bv.add_row([b.title, "●" if b.confirmed else "○", sources, ", ".join(b.attack),
                                  _SEVERITY.get(b.severity, "")], parent=parent,
                                 sort_keys=[None, not b.confirmed, None, None, -b.severity], background=bg)
                for e in b.evidence:
                    bv.add_row([e.text, "●" if e.confirmed else "", e.source, "", ""], parent=row)
        if not br.behaviors:
            bv.add_row(["눈에 띄는 행위가 없습니다.", "", "", "", ""])
        bv.finish()
        # 분류와 항목까지만 펼쳐 둔다
        model = bv.proxy
        for i in range(model.rowCount()):
            bv.view.expand(model.index(i, 0))

        tv = self.timeline_view
        for n, step in enumerate(br.timeline, 1):
            tv.add_row([n, step.category, step.text], sort_keys=[n])
        if not br.timeline:
            tv.add_row(["", "", "에뮬레이션을 실행하면 실제 동작 순서가 여기에 나옵니다." if not br.emulated
                        else "에뮬레이션에서 눈에 띄는 행위가 관찰되지 않았습니다."])
        tv.finish()

        iv = self.ioc_view
        self._iocs = sorted(br.iocs, key=lambda i: (not i.confirmed, i.kind, i.value.lower()))
        for i in self._iocs:
            iv.add_row([i.kind, i.value, "●" if i.confirmed else "○", i.source],
                       background=WARN_BG if i.confirmed else None)
        if not self._iocs:
            iv.add_row(["", "IOC가 없습니다.", "", ""])
        iv.finish()

    def copy_iocs(self) -> None:
        lines = [f"{i.kind}\t{i.value}\t{'확인' if i.confirmed else '정적'}\t{i.source}" for i in self._iocs]
        QGuiApplication.clipboard().setText("\n".join(lines))

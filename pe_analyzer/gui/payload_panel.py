"""'숨겨진 페이로드' 탭: 엔트로피 그래프, 고엔트로피 구간, 복원된 페이로드."""
from __future__ import annotations

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from .widgets import DANGER_BG, WARN_BG, DataView, hx

_SECTION_COLORS = ["#cfe3ff", "#d9f2d0", "#fde2c8", "#e6d8f5", "#fff3b0", "#d0f0f0", "#f5d0dc"]


class EntropyGraph(QWidget):
    """구간별 엔트로피(0~8) 막대 그래프. 배경 띠는 섹션, 빨간 테두리는 의심 구간."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(150)
        self._profile: list[float] = []
        self._window = 1024
        self._size = 1
        self._sections: list[tuple[str, int, int]] = []
        self._regions: list[tuple[int, int, bool]] = []
        self.setMouseTracking(True)

    def set_data(self, profile, window, size, sections, regions) -> None:
        self._profile, self._window, self._size = profile, window, max(size, 1)
        self._sections, self._regions = sections, regions
        self.update()

    def _x(self, offset: int, width: float) -> float:
        return 40 + (width - 50) * offset / self._size

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        if not self._profile:
            return
        w = self.width()
        frac = (event.position().x() - 40) / max(w - 50, 1)
        if 0 <= frac <= 1:
            off = int(frac * self._size)
            idx = min(off // self._window, len(self._profile) - 1)
            sec = next((n for n, s, e in self._sections if s <= off < e), "-")
            self.setToolTip(f"오프셋 0x{off:X}  섹션 {sec}  엔트로피 {self._profile[idx]:.2f}")

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QPainter(self)
        w, h = self.width(), self.height()
        top, bottom = 8, h - 22
        p.fillRect(self.rect(), QColor("#ffffff"))
        for i, (name, start, end) in enumerate(self._sections):
            x0, x1 = self._x(start, w), self._x(end, w)
            p.fillRect(QRectF(x0, top, max(x1 - x0, 1), bottom - top), QColor(_SECTION_COLORS[i % len(_SECTION_COLORS)]))
            p.setPen(QColor("#555555"))
            if x1 - x0 > 30:
                p.drawText(QRectF(x0, bottom + 2, x1 - x0, 18), Qt.AlignmentFlag.AlignCenter, name)
        # 축과 기준선
        p.setPen(QPen(QColor("#999999"), 1, Qt.PenStyle.DashLine))
        for level in (6, 7.2, 8):
            y = bottom - (bottom - top) * level / 8
            p.drawLine(40, int(y), w - 10, int(y))
            p.drawText(4, int(y) + 4, f"{level:g}")
        # 엔트로피 막대
        n = len(self._profile)
        if n:
            bar_w = (w - 50) / n
            for i, e in enumerate(self._profile):
                color = QColor("#c62828") if e >= 7.2 else QColor("#ef6c00") if e >= 6.8 else QColor("#1565c0")
                y = bottom - (bottom - top) * e / 8
                p.fillRect(QRectF(40 + i * bar_w, y, max(bar_w, 1), bottom - y), color)
        # 의심 구간 표시
        for start, size, suspicious in self._regions:
            if not suspicious:
                continue
            x0, x1 = self._x(start, w), self._x(start + size, w)
            p.setPen(QPen(QColor("#b71c1c"), 2))
            p.drawRect(QRectF(x0, top, max(x1 - x0, 2), bottom - top))
        p.end()


class PayloadPanel(QWidget):
    emulate_clicked = Signal()
    save_clicked = Signal(int)  # 페이로드 인덱스
    analyze_clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        desc = QLabel("파일을 1KB 단위로 나눠 엔트로피를 계산합니다. 암호화·압축된 데이터는 8에 가깝습니다. "
                      "섹션 안의 큰 고엔트로피 블롭은 암호화된 페이로드일 수 있습니다. XOR 인코딩된 PE는 자동으로 복원합니다. "
                      "그 밖의 암호화는 [에뮬레이션] 탭에서 샘플 자신의 복호화 코드를 실행해 풉니다.", self)
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #808080")
        layout.addWidget(desc)

        self.graph = EntropyGraph(self)
        layout.addWidget(self.graph)

        split = QSplitter(Qt.Orientation.Vertical, self)
        self.region_view = DataView(["오프셋", "크기", "엔트로피", "위치", "판단", "비고"])
        self.payload_view = DataView(["방법", "오프셋 / 주소", "크기", "결과", "키 / 출처"])
        split.addWidget(self._titled("고엔트로피 구간", self.region_view))
        split.addWidget(self._titled("복원된 페이로드", self.payload_view, self._payload_buttons()))
        layout.addWidget(split, 1)

        # 에뮬레이션 안내
        bar = QHBoxLayout()
        self.status_label = QLabel(self)
        self.status_label.setWordWrap(True)
        self.emulate_button = QPushButton("에뮬레이션으로 언패킹 →", self)
        self.emulate_button.clicked.connect(self.emulate_clicked)
        bar.addWidget(self.status_label, 1)
        bar.addWidget(self.emulate_button)
        layout.addLayout(bar)

    def _titled(self, title: str, view: QWidget, extra: QWidget | None = None) -> QWidget:
        box = QWidget(self)
        v = QVBoxLayout(box)
        v.setContentsMargins(0, 4, 0, 0)
        head = QHBoxLayout()
        label = QLabel(f"<b>{title}</b>", box)
        head.addWidget(label, 1)
        if extra is not None:
            head.addWidget(extra)
        v.addLayout(head)
        v.addWidget(view)
        return box

    def _payload_buttons(self) -> QWidget:
        w = QWidget(self)
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        self.save_button = QPushButton("선택한 페이로드 저장...", w)
        self.analyze_button = QPushButton("선택한 페이로드 분석", w)
        h.addWidget(self.save_button)
        h.addWidget(self.analyze_button)
        self.save_button.clicked.connect(lambda: self._emit_selected(self.save_clicked))
        self.analyze_button.clicked.connect(lambda: self._emit_selected(self.analyze_clicked))
        return w

    def _emit_selected(self, signal) -> None:
        rows = self.payload_view.view.selectionModel().selectedRows()
        if rows:
            idx = self.payload_view.proxy.mapToSource(rows[0])
            row = idx.row() if not idx.parent().isValid() else idx.parent().row()
            signal.emit(row)
        elif self.payload_view.model.rowCount() == 1:
            signal.emit(0)

    # ------------------------------------------------------------------ #
    def set_status(self, text: str) -> None:
        self.status_label.setText(text)

    def show_scan(self, report) -> None:
        scan = report.payload_scan
        sections = [(s.name, s.raw_offset, s.raw_offset + s.raw_size) for s in report.sections if s.raw_size]
        if report.overlay_size:
            sections.append(("오버레이", report.overlay_offset, report.file_size))
        if scan is None:
            self.graph.set_data([], 1024, 1, [], [])
            self.region_view.clear()
            self.payload_view.clear()
            return
        from ..core.payloads import PROFILE_WINDOW

        self.graph.set_data(scan.profile, PROFILE_WINDOW, report.file_size, sections,
                            [(g.offset, g.size, g.suspicious) for g in scan.regions])
        rv = self.region_view
        rv.clear()
        for g in scan.regions:
            bg = DANGER_BG if g.suspicious else None
            rv.add_row([hx(g.offset, 8), f"{g.size:,}", f"{g.entropy:.3f}", g.location, g.verdict, g.note],
                       sort_keys=[g.offset, g.size, g.entropy], background=bg)
        if not scan.regions:
            rv.add_row(["-", "", "", "", "고엔트로피 구간 없음", ""])
        rv.finish()
        self.show_payloads(scan.payloads)
        if scan.emulated:
            self.set_status(scan.emulation_summary)
        elif any(g.suspicious for g in scan.regions):
            self.set_status("<b>암호화된 것으로 보이는 블롭이 있습니다.</b> 에뮬레이션으로 샘플이 스스로 복호화하게 해 보세요.")
        else:
            self.set_status("")

    def show_payloads(self, payloads) -> None:
        pv = self.payload_view
        pv.clear()
        for p in payloads:
            pv.add_row([p.method, hx(p.offset, 8), f"{p.size:,}", p.description, p.key],
                       sort_keys=[None, p.offset, p.size], background=WARN_BG)
        if not payloads:
            pv.add_row(["-", "", "", "복원된 페이로드 없음", ""])
        pv.finish()

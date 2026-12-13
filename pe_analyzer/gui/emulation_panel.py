"""'에뮬레이션' 탭: 샘플의 코드를 에뮬레이터로 실행해 메모리에 풀린 페이로드를 덤프한다."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox, QHBoxLayout, QLabel, QPushButton, QSpinBox, QSplitter, QVBoxLayout, QWidget,
)

from ..core import emulate
from .widgets import DANGER_BG, WARN_BG, DataView, hx

_KIND_TEXT = {"pe": "PE", "code": "실행된 코드", "data": "데이터"}


class EmulationPanel(QWidget):
    run_clicked = Signal(str, int)  # 실행 대상(emulate.ENTRY_* 또는 export 이름), 시간 제한(초)
    cancel_clicked = Signal()
    save_clicked = Signal(int)  # 덤프 인덱스
    analyze_clicked = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        desc = QLabel(
            "샘플의 코드를 에뮬레이터(Mandiant speakeasy)로 실행해, 샘플이 스스로 복호화해 메모리에 풀어 놓은 페이로드를 "
            "덤프합니다. 키가 스택 문자열이나 연산으로 만들어지든, 암호 알고리즘이 변형되었든 상관없습니다. "
            "실제 CPU에서 실행하지 않지만, 덤프한 페이로드는 실제 악성코드이므로 격리된 환경에서만 사용하세요.", self)
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #808080")
        layout.addWidget(desc)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("실행 대상", self))
        self.entry_box = QComboBox(self)
        self.entry_box.setMinimumContentsLength(24)
        self.entry_box.setToolTip("DLL은 DllMain 다음에 export를 차례로 실행합니다. "
                                  "특정 export를 고르면 DllMain 뒤에 그 export만 인자 0으로 호출합니다.")
        bar.addWidget(self.entry_box)
        bar.addWidget(QLabel("시간 제한", self))
        self.timeout_box = QSpinBox(self)
        self.timeout_box.setRange(5, 900)
        self.timeout_box.setValue(60)
        self.timeout_box.setSuffix(" 초")
        bar.addWidget(self.timeout_box)
        self.run_button = QPushButton("에뮬레이션 실행", self)
        self.cancel_button = QPushButton("취소", self)
        bar.addWidget(self.run_button)
        bar.addWidget(self.cancel_button)
        self.status_label = QLabel(self)
        self.status_label.setWordWrap(True)
        bar.addWidget(self.status_label, 1)
        layout.addLayout(bar)
        self.run_button.clicked.connect(
            lambda: self.run_clicked.emit(self.entry_box.currentData() or emulate.ENTRY_ALL, self.timeout_box.value()))
        self.cancel_button.clicked.connect(self.cancel_clicked)

        split = QSplitter(Qt.Orientation.Vertical, self)
        self.dump_view = DataView(["종류", "메모리 주소", "크기", "내용", "출처"])
        self.run_view = DataView(["#", "종류", "이름", "시작 주소", "API 호출", "오류"])
        self.call_view = DataView(["#", "호출 위치", "API", "인자", "반환값"], filterable=True,
                                  filter_hint="API 이름, 인자로 필터 (예: VirtualAlloc, http)")
        split.addWidget(self._titled("메모리에서 찾은 페이로드", self.dump_view, self._dump_buttons()))
        split.addWidget(self._titled("실행 단위", self.run_view))
        split.addWidget(self._titled("API 호출 순서", self.call_view))
        split.setSizes([200, 120, 300])
        layout.addWidget(split, 1)
        self._has_dumps = False
        self.set_busy(False)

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

    def _dump_buttons(self) -> QWidget:
        w = QWidget(self)
        h = QHBoxLayout(w)
        h.setContentsMargins(0, 0, 0, 0)
        save = QPushButton("선택한 덤프 저장...", w)
        analyze = QPushButton("선택한 PE 분석", w)
        h.addWidget(save)
        h.addWidget(analyze)
        save.clicked.connect(lambda: self._emit_selected(self.save_clicked))
        analyze.clicked.connect(lambda: self._emit_selected(self.analyze_clicked))
        return w

    def _emit_selected(self, signal) -> None:
        rows = self.dump_view.view.selectionModel().selectedRows()
        if rows:
            signal.emit(self.dump_view.proxy.mapToSource(rows[0]).row())
        elif self.dump_view.model.rowCount() == 1 and self._has_dumps:
            signal.emit(0)

    # ------------------------------------------------------------------ #
    def set_busy(self, busy: bool) -> None:
        self.run_button.setEnabled(not busy and self.entry_box.count() > 0)
        self.cancel_button.setEnabled(busy)
        self.entry_box.setEnabled(not busy)
        self.timeout_box.setEnabled(not busy)

    def set_status(self, text: str) -> None:
        self.status_label.setText(text)

    def set_target(self, report) -> None:
        """새 파일을 열었을 때: 실행 대상 목록을 채운다."""
        self.entry_box.clear()
        if report is None:
            self.set_busy(False)
            return
        reason = emulate.available()
        is_dll = "DLL" in (report.file_type or "")
        names = [e.name for e in report.exports if e.name]
        if is_dll:
            self.entry_box.addItem(f"DllMain + 모든 export ({len(names)}개)", emulate.ENTRY_ALL)
            self.entry_box.addItem("DllMain만", emulate.ENTRY_MAIN)
            for n in names:
                self.entry_box.addItem(f"DllMain → {n}", n)
        else:
            self.entry_box.addItem("진입점", emulate.ENTRY_ALL)
        self.set_busy(False)
        if reason:
            self.run_button.setEnabled(False)
            self.set_status(reason)
        elif report.machine not in ("I386", "AMD64"):
            self.run_button.setEnabled(False)
            self.set_status(f"x86/x64만 에뮬레이션할 수 있습니다 (이 파일: {report.machine}).")
        elif report.is_dotnet:
            self.run_button.setEnabled(False)
            self.set_status(".NET 어셈블리는 에뮬레이션할 수 없습니다.")
        else:
            self.set_status("")

    def show_result(self, result) -> None:
        self.dump_view.clear()
        self.run_view.clear()
        self.call_view.clear()
        self._has_dumps = bool(result and result.payloads)
        if result is None:
            self.dump_view.add_row(["", "", "", "아직 실행하지 않았습니다. [에뮬레이션 실행]을 누르세요.", ""])
            self.dump_view.finish()
            return
        for p in result.payloads:
            bg = DANGER_BG if p.kind in ("pe", "code") else WARN_BG
            self.dump_view.add_row([_KIND_TEXT.get(p.kind, p.kind), hx(p.offset), f"{p.size:,}", p.description, p.key],
                                   sort_keys=[p.kind, p.offset, p.size], background=bg)
        if not result.payloads:
            self.dump_view.add_row(["", "", "", "메모리에서 페이로드를 찾지 못했습니다.", ""])
        for run in result.runs:
            self.run_view.add_row([run.index, run.kind, run.name, hx(run.start), run.api_calls, run.error],
                                  sort_keys=[run.index, None, None, run.start, run.api_calls],
                                  background=WARN_BG if run.error else None)
        for c in result.calls:
            self.call_view.add_row([c.run, hx(c.return_address), c.name, c.args, c.result],
                                   sort_keys=[c.run, c.return_address])
        if result.calls_total > len(result.calls):
            self.call_view.add_row(["", "", f"... 외 {result.calls_total - len(result.calls):,}회 생략", "", ""])
        for v in (self.dump_view, self.run_view, self.call_view):
            v.finish()
        self.set_status(result.summary())

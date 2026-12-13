"""메인 창: 파일 드래그앤드롭/선택, 백그라운드 분석, 결과 탭 표시."""
from __future__ import annotations

import dataclasses
import html
import json
import os
import tempfile

from PySide6.QtCore import QObject, QRunnable, QSettings, Qt, QThreadPool, Signal
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QLabel, QMainWindow, QMessageBox, QSplitter, QStackedWidget, QTabWidget,
    QVBoxLayout, QWidget,
)

from ..core import emulate, external, payloads
from ..core.analyzer import EncodedPEError, NotPEError, PEReport, analyze_bytes, refresh_with_external
from ..core.capabilities import suspicious_api_index
from ..core.packers import KIND_LABELS
from ..core.strings import CATEGORY_LABELS
from .behavior_panel import BehaviorPanel
from .emulation_panel import EmulationPanel
from .external_panel import ExternalToolPanel, FuncTask
from .payload_panel import PayloadPanel
from .widgets import DANGER_BG, WARN_BG, DataView, DropZone, StringsView, hx

FLOSS_KIND_LABELS = {"decoded": "디코딩", "stack": "스택", "tight": "타이트", "language": "언어별"}

SEVERITY_LABELS = {3: "높음", 2: "주의", 1: "정보"}
SEVERITY_BG = {3: DANGER_BG, 2: WARN_BG}
LEVEL_COLORS = {"위험": "#c62828", "의심": "#e65100", "주의": "#f9a825", "낮음": "#2e7d32"}

APP_NAME = "PE Analyzer"
PE_FILTER = "PE 파일 (*.exe *.dll *.sys *.ocx *.cpl *.scr *.drv *.efi *.mui *.com);;모든 파일 (*)"


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:,.0f} {unit}" if unit == "B" else f"{size:,.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _entropy_color(entropy: float):
    if entropy >= 7.2:
        return DANGER_BG
    if entropy >= 6.8:
        return WARN_BG
    return None


# --------------------------------------------------------------------------- #
# 백그라운드 분석 작업
# --------------------------------------------------------------------------- #
class _TaskSignals(QObject):
    finished = Signal(int, object, object)  # job, report, data
    failed = Signal(int, str)
    encoded = Signal(int, str, object)  # job, path, RecoveredPayload


class AnalyzeTask(QRunnable):
    def __init__(self, job_id: int, path: str, data: bytes | None = None, origin: str | None = None):
        super().__init__()
        self.job_id = job_id
        self.path = path
        self.data = data
        self.origin = origin
        self.signals = _TaskSignals()

    def run(self) -> None:
        try:
            if self.data is None:
                with open(self.path, "rb") as fp:
                    data = fp.read()
                report = analyze_bytes(data, self.path, check_signature=True)
            else:
                data = self.data
                report = analyze_bytes(data, self.path, origin=self.origin)
        except EncodedPEError as exc:
            self.signals.encoded.emit(self.job_id, self.path, exc.payload)
        except NotPEError as exc:
            self.signals.failed.emit(self.job_id, str(exc))
        except OSError as exc:
            self.signals.failed.emit(self.job_id, f"파일을 읽을 수 없습니다: {exc}")
        except Exception as exc:  # 손상된 파일에서 pefile이 예기치 않은 예외를 낼 수 있음
            self.signals.failed.emit(self.job_id, f"분석 중 오류: {type(exc).__name__}: {exc}")
        else:
            self.signals.finished.emit(self.job_id, report, data)


# --------------------------------------------------------------------------- #
# 메인 창
# --------------------------------------------------------------------------- #
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1280, 820)
        self.setAcceptDrops(True)

        self.report: PEReport | None = None
        self._data: bytes = b""  # 현재 보고서의 원본 바이트
        self._emu_task: FuncTask | None = None
        self._job_id = 0
        self._tasks: dict[int, AnalyzeTask] = {}
        self._pool = QThreadPool.globalInstance()
        self._settings = QSettings("PE-Analyzer", "PE-Analyzer")
        self._ext_tasks: dict[str, tuple[FuncTask, str]] = {}  # 도구 → (작업, 대상 sha256)
        self._ext_cache: dict[str, dict[str, object]] = {}  # sha256 → {"capa": ..., "floss": ...}
        self._install_tasks: dict[str, FuncTask] = {}

        self._build_menu()
        self._build_pages()
        self.statusBar().showMessage("파일을 끌어다 놓거나 [파일 > 열기]로 선택하세요.")

    # ------------------------------------------------------------------ #
    # UI 구성
    # ------------------------------------------------------------------ #
    def _build_menu(self) -> None:
        menu = self.menuBar().addMenu("파일(&F)")

        open_action = QAction("열기(&O)...", self)
        open_action.setShortcut(QKeySequence.StandardKey.Open)
        open_action.triggered.connect(self.choose_file)
        menu.addAction(open_action)

        self.save_action = QAction("JSON 보고서 저장(&S)...", self)
        self.save_action.setShortcut(QKeySequence.StandardKey.Save)
        self.save_action.setEnabled(False)
        self.save_action.triggered.connect(self.save_json)
        menu.addAction(self.save_action)

        menu.addSeparator()
        quit_action = QAction("종료(&X)", self)
        quit_action.triggered.connect(self.close)
        menu.addAction(quit_action)

        tools = self.menuBar().addMenu("도구(&T)")
        for key, shortcut in (("capa", "F5"), ("floss", "F6")):
            action = QAction(f"{external.TOOLS[key].title} 실행", self)
            action.setShortcut(shortcut)
            action.triggered.connect(lambda _=False, k=key: self.run_external(k))
            tools.addAction(action)
        emu_action = QAction("에뮬레이션 언패킹 실행", self)
        emu_action.setShortcut("F7")
        emu_action.triggered.connect(self._run_emulation_from_menu)
        tools.addAction(emu_action)
        tools.addSeparator()
        self.auto_action = QAction("파일을 열 때 capa / FLOSS 자동 실행", self)
        self.auto_action.setCheckable(True)
        self.auto_action.setChecked(self._settings.value("auto_external", False, type=bool))
        self.auto_action.toggled.connect(lambda on: self._settings.setValue("auto_external", on))
        tools.addAction(self.auto_action)
        tools.addSeparator()
        for key in external.TOOLS:
            action = QAction(f"{external.TOOLS[key].title} 설치 / 업데이트", self)
            action.triggered.connect(lambda _=False, k=key: self.install_tool(k))
            tools.addAction(action)

    def _build_pages(self) -> None:
        self.stack = QStackedWidget(self)
        self.setCentralWidget(self.stack)

        self.drop_zone = DropZone(self)
        self.drop_zone.clicked.connect(self.choose_file)
        self.stack.addWidget(self.drop_zone)

        page = QWidget(self)
        layout = QVBoxLayout(page)
        self.title_label = QLabel(page)
        self.title_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.title_label)

        self.tabs = QTabWidget(page)
        layout.addWidget(self.tabs)

        self.overview_view = DataView(["항목", "값"])
        self.observation_view = DataView(["구분", "내용"])
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.overview_view)
        splitter.addWidget(self.observation_view)
        splitter.setSizes([520, 200])

        self.header_view = DataView(["필드", "파일 오프셋", "값 (hex)", "값 (dec)"], tree=True, filterable=True)
        self.section_view = DataView(
            ["이름", "Virtual Address", "Virtual Size", "Raw Offset", "Raw Size", "엔트로피", "권한", "Characteristics"]
        )
        self.import_view = DataView(
            ["DLL / 함수", "Ordinal", "Hint", "IAT 주소 (VA)", "비고"], tree=True, filterable=True,
            filter_hint="DLL 또는 함수 이름으로 필터 (예: VirtualAlloc)",
        )
        self.export_view = DataView(["Ordinal", "이름", "RVA", "Forwarder"], filterable=True)
        self.resource_view = DataView(["유형", "이름", "언어", "RVA", "크기", "엔트로피", "데이터 형식"],
                                      filterable=True)
        self.version_view = DataView(["키", "값"])
        self.capability_view = DataView(
            ["기능 / 근거", "분류", "ATT&CK", "심각도"], tree=True, filterable=True,
            filter_hint="기능, 분류, ATT&CK ID, 근거로 필터",
        )
        self.strings_view = StringsView()
        self._suspicious_apis = suspicious_api_index()
        self.ext_panels = {
            "capa": ExternalToolPanel(
                "capa", "capa", "Mandiant capa: 디스어셈블한 코드의 명령어·API 호출·상수를 규칙과 대조해 기능을 찾습니다. "
                "파일 크기에 따라 수십 초~수 분이 걸립니다.",
                ["규칙 / 매치 위치", "Namespace", "ATT&CK", "MBC", "매치 수"], tree=True),
            "floss": ExternalToolPanel(
                "floss", "FLOSS", "Mandiant FLOSS: 코드를 에뮬레이션해 런타임에 복호화되는 문자열, 스택에서 조립되는 문자열"
                "(stack/tight)을 복원합니다. 결과는 기능 탐지 규칙에도 다시 반영됩니다.",
                ["종류", "문자열", "분류", "위치 / 함수", "디코딩 루틴", "인코딩"], tree=False),
        }
        self.payload_panel = PayloadPanel()
        self.payload_panel.emulate_clicked.connect(lambda: self.tabs.setCurrentWidget(self.emulation_panel))
        self.payload_panel.save_clicked.connect(lambda i: self.save_payload(self._payload(i)))
        self.payload_panel.analyze_clicked.connect(lambda i: self.analyze_payload(self._payload(i)))
        self.behavior_panel = BehaviorPanel()
        self.behavior_panel.emulate_clicked.connect(self._run_emulation_from_menu)
        self.emulation_panel = EmulationPanel()
        self.emulation_panel.run_clicked.connect(self.run_emulation)
        self.emulation_panel.cancel_clicked.connect(self.cancel_emulation)
        self.emulation_panel.save_clicked.connect(lambda i: self.save_payload(self._emu_payload(i)))
        self.emulation_panel.analyze_clicked.connect(lambda i: self.analyze_payload(self._emu_payload(i)))
        for panel in self.ext_panels.values():
            panel.run_clicked.connect(self.run_external)
            panel.cancel_clicked.connect(self.cancel_external)
            panel.install_clicked.connect(self.install_tool)

        self._tab_defs = [
            (splitter, "개요"),
            (self.behavior_panel, "행위 요약"),
            (self.capability_view, "기능 탐지"),
            (self.payload_panel, "숨겨진 페이로드"),
            (self.emulation_panel, "에뮬레이션"),
            (self.ext_panels["capa"], "capa"),
            (self.ext_panels["floss"], "FLOSS"),
            (self.strings_view, "문자열"),
            (self.header_view, "헤더"),
            (self.section_view, "섹션"),
            (self.import_view, "Imports"),
            (self.export_view, "Exports"),
            (self.resource_view, "리소스"),
            (self.version_view, "버전 정보"),
        ]
        for widget, title in self._tab_defs:
            self.tabs.addTab(widget, title)
        self.stack.addWidget(page)
        for key in external.TOOLS:
            self._update_panel(key)

    def _set_tab_title(self, widget: QWidget, title: str) -> None:
        self.tabs.setTabText(self.tabs.indexOf(widget), title)

    # ------------------------------------------------------------------ #
    # 파일 열기 / 드래그앤드롭
    # ------------------------------------------------------------------ #
    def choose_file(self) -> None:
        start = os.path.dirname(self.report.path) if self.report else ""
        path, _ = QFileDialog.getOpenFileName(self, "PE 파일 선택", start, PE_FILTER)
        if path:
            self.open_path(path)

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if self._local_file(event.mimeData()):
            event.acceptProposedAction()
            self.drop_zone.set_active(True)

    def dragLeaveEvent(self, event) -> None:  # noqa: N802
        self.drop_zone.set_active(False)

    def dropEvent(self, event) -> None:  # noqa: N802
        self.drop_zone.set_active(False)
        path = self._local_file(event.mimeData())
        if path:
            event.acceptProposedAction()
            self.open_path(path)

    @staticmethod
    def _local_file(mime) -> str | None:
        if not mime.hasUrls():
            return None
        for url in mime.urls():
            if url.isLocalFile() and os.path.isfile(url.toLocalFile()):
                return url.toLocalFile()
        return None

    def open_path(self, path: str) -> None:
        self._start_analysis(AnalyzeTask(self._job_id + 1, path))

    def open_bytes(self, data: bytes, label: str, origin: str) -> None:
        """복원한 페이로드처럼 디스크에 없는 데이터를 분석한다."""
        self._start_analysis(AnalyzeTask(self._job_id + 1, label, data, origin))

    def _start_analysis(self, task: AnalyzeTask) -> None:
        for key in list(self._ext_tasks):
            self.cancel_external(key)
        self.cancel_emulation()
        self._job_id += 1
        path = task.path
        task.signals.finished.connect(self._on_finished)
        task.signals.failed.connect(self._on_failed)
        task.signals.encoded.connect(self._on_encoded)
        self._tasks[self._job_id] = task
        self.statusBar().showMessage(f"분석 중: {path}")
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        self._pool.start(task)

    def _end_task(self, job_id: int) -> bool:
        """작업을 정리하고, 이것이 가장 최근 요청인지 돌려준다."""
        self._tasks.pop(job_id, None)
        QApplication.restoreOverrideCursor()
        return job_id == self._job_id

    def _on_failed(self, job_id: int, message: str) -> None:
        if not self._end_task(job_id):
            return
        self.statusBar().showMessage("분석 실패")
        QMessageBox.warning(self, APP_NAME, message)

    def _on_encoded(self, job_id: int, path: str, payload) -> None:
        if not self._end_task(job_id):
            return
        self.statusBar().showMessage("인코딩된 PE 발견")
        answer = QMessageBox.question(
            self, APP_NAME,
            f"PE 파일은 아니지만 XOR로 인코딩된 PE로 보입니다.\n\n"
            f"키: {payload.key}\n결과: {payload.description}, {payload.size:,}바이트\n\n복원해서 분석할까요?",
        )
        if answer == QMessageBox.StandardButton.Yes:
            name = os.path.basename(path)
            self.open_bytes(payload.data, f"{path} [XOR 디코딩]", f"XOR 인코딩 파일 {name}, {payload.key}")

    def _on_finished(self, job_id: int, report: PEReport, data: bytes) -> None:
        if not self._end_task(job_id):
            return
        self.report = report
        self._data = data
        cached = self._ext_cache.get(report.sha256, {})
        report.capa, report.floss = cached.get("capa"), cached.get("floss")
        if cached:
            refresh_with_external(report)
        self._populate(report)
        self.stack.setCurrentIndex(1)
        for key in external.TOOLS:
            self._update_panel(key)
        if self.auto_action.isChecked():
            for key in external.TOOLS:
                if getattr(report, key) is None and external.find_tool(key):
                    self.run_external(key)
        self.save_action.setEnabled(True)
        self.setWindowTitle(f"{report.file_name} — {APP_NAME}")
        self.statusBar().showMessage(f"분석 완료: {report.path}")

    def save_json(self) -> None:
        if not self.report:
            return
        default = os.path.splitext(self.report.path)[0] + "_report.json"
        path, _ = QFileDialog.getSaveFileName(self, "JSON 보고서 저장", default, "JSON (*.json)")
        if not path:
            return
        def without_bytes(items):  # 페이로드 원본 바이트는 보고서에 넣지 않는다
            return {k: v for k, v in items if not isinstance(v, (bytes, bytearray))}

        try:
            with open(path, "w", encoding="utf-8") as fp:
                json.dump(dataclasses.asdict(self.report, dict_factory=without_bytes), fp, ensure_ascii=False,
                          indent=2)
        except OSError as exc:
            QMessageBox.warning(self, APP_NAME, f"저장 실패: {exc}")
            return
        self.statusBar().showMessage(f"저장됨: {path}")

    # ------------------------------------------------------------------ #
    # 결과 표시
    # ------------------------------------------------------------------ #
    def _populate(self, r: PEReport) -> None:
        self._fill_title(r)
        self._fill_overview(r)
        self._fill_headers(r)
        self._fill_sections(r)
        self._fill_imports(r)
        self._fill_exports(r)
        self._fill_resources(r)
        self._fill_version(r)
        self._fill_capabilities(r)
        self._fill_payloads(r)
        self._fill_behavior(r)
        self.emulation_panel.set_target(r)
        self.emulation_panel.show_result(r.emulation)
        self._set_tab_title(self.emulation_panel, "에뮬레이션")
        self._fill_capa(r)
        self._fill_floss(r)
        self.strings_view.set_strings(r.strings, CATEGORY_LABELS, r.strings_total)
        self._set_tab_title(self.strings_view, f"문자열 ({len(r.strings):,})")
        self.tabs.setCurrentIndex(0)

    def _fill_title(self, r: PEReport) -> None:
        bits = "PE32+ (64-bit)" if r.is_pe_plus else "PE32 (32-bit)"
        badges = [bits, r.machine, r.file_type, r.subsystem, _human_size(r.file_size)]
        if r.is_dotnet:
            badges.append(".NET")
        risk_html = ""
        if r.risk is not None:
            color = LEVEL_COLORS.get(r.risk.level, "#808080")
            risk_html = (f"&nbsp;&nbsp;<span style='background:{color}; color:white; font-weight:600'>"
                         f"&nbsp;위험도 {r.risk.score} · {r.risk.level}&nbsp;</span>")
        self.title_label.setText(
            f"<span style='font-size:15pt; font-weight:600'>{html.escape(r.file_name)}</span>"
            f"&nbsp;&nbsp;<span style='color:#808080'>{' · '.join(badges)}</span>{risk_html}"
        )

    def _fill_overview(self, r: PEReport) -> None:
        w = 16 if r.is_pe_plus else 8
        v = self.overview_view
        v.clear()
        ep_text = hx(r.entry_point, 8) + (f"  (섹션 {r.entry_section})" if r.entry_section else "  (섹션 밖)")
        checksum = f"{hx(r.checksum_declared, 8)} (실제 {hx(r.checksum_actual, 8)})"
        overlay = (f"{r.overlay_size:,} 바이트 @ {hx(r.overlay_offset)}" if r.overlay_size else "없음")
        exports = f"{len(r.exports)}개" + (f" ({r.export_name})" if r.export_name else "")
        sig = r.signature
        if sig is None:
            sig_text = "내장 서명 있음 (검증 안 함)" if r.has_signature else "내장 서명 없음 (검증 안 함)"
        elif sig.status == "NotSigned":
            sig_text = "서명 없음"
        else:
            kind = {"Catalog": "카탈로그", "Authenticode": "내장"}.get(sig.signature_type, sig.signature_type)
            sig_text = f"{sig.status} ({kind}) — {sig.signer or '?'} / 발급자 {sig.issuer or '?'}"
            if sig.not_after:
                sig_text += f" / 만료 {sig.not_after}"
        tools = ", ".join(f"{p.name} [{KIND_LABELS[p.kind]}]" for p in r.packers if p.kind != "heuristic")
        risk_text = f"{r.risk.score} / 100 ({r.risk.level})" if r.risk else "-"
        caps3 = sum(1 for c in r.capabilities if c.severity == 3)
        caps2 = sum(1 for c in r.capabilities if c.severity == 2)
        rows = [
            ("위험도", f"{risk_text}  — 높음 {caps3}개 / 주의 {caps2}개 / 전체 {len(r.capabilities)}개 기능 탐지"),
            ("서명 검증", sig_text),
            ("패커 / 컴파일러", tools or "식별되지 않음"),
            *([("분석 대상 출처", r.origin)] if r.origin else []),
            ("파일 이름", r.file_name),
            ("경로", r.path),
            ("크기", f"{r.file_size:,} 바이트 ({_human_size(r.file_size)})"),
            ("MD5", r.md5),
            ("SHA-1", r.sha1),
            ("SHA-256", r.sha256),
            ("Imphash", r.imphash or "-"),
            ("형식", "PE32+ (64-bit)" if r.is_pe_plus else "PE32 (32-bit)"),
            ("머신", r.machine),
            ("파일 유형", r.file_type + (" (.NET 어셈블리)" if r.is_dotnet else "")),
            ("서브시스템", r.subsystem),
            ("컴파일 시간", f"{r.timestamp_utc}  ({hx(r.timestamp, 8)})"),
            ("Image Base", hx(r.image_base, w)),
            ("Entry Point (RVA)", ep_text),
            ("링커 버전", r.linker_version),
            ("최소 OS 버전", r.os_version),
            ("CheckSum", checksum),
            ("Characteristics", ", ".join(r.characteristics) or "-"),
            ("DLL Characteristics", ", ".join(r.dll_characteristics) or "-"),
            ("TLS 콜백", "있음" if r.has_tls else "없음"),
            ("PDB 경로", r.pdb_path or "-"),
            ("오버레이", overlay),
            ("Imports", f"DLL {len(r.imports)}개 / 함수 {r.import_function_count}개"),
            ("Exports", exports),
            ("리소스", f"{len(r.resources)}개"),
        ]
        for key, value in rows:
            v.add_row([key, value])
        v.finish()

        o = self.observation_view
        o.clear()
        if r.risk is not None:
            for f in r.risk.factors:
                bg = DANGER_BG if f.points >= 15 else WARN_BG if f.points > 0 else None
                o.add_row([f"위험도 {f.points:+d}", f.reason], background=bg)
        for p in r.packers:
            o.add_row([KIND_LABELS[p.kind], f"{p.name} — {p.evidence}"])
        for note in r.observations:
            o.add_row(["구조", note])
        for warning in r.parser_warnings:
            o.add_row(["파서 경고", warning], background=WARN_BG)
        if o.model.rowCount() == 0:
            o.add_row(["-", "특이 사항 없음"])
        o.finish()

    def _fill_headers(self, r: PEReport) -> None:
        v = self.header_view
        v.clear()
        for group in r.header_groups:
            parent = v.add_row([group.title], bold=True)
            for f in group.fields:
                off = hx(f.offset) if f.offset is not None else ""
                if isinstance(f.value, int):
                    v.add_row([f.name, off, hx(f.value), f.value], parent=parent,
                              sort_keys=[None, f.offset, f.value, f.value])
                else:
                    v.add_row([f.name, off, f.value, ""], parent=parent, sort_keys=[None, f.offset])
        parent = v.add_row(["Data Directories"], bold=True)
        for d in r.data_directories:
            v.add_row([d.name, "", f"RVA {hx(d.rva, 8)}", f"크기 {d.size:,}"], parent=parent,
                      sort_keys=[None, None, d.rva, d.size])
        v.finish(expanded=True)

    def _fill_sections(self, r: PEReport) -> None:
        v = self.section_view
        v.clear()
        for s in r.sections:
            bg = _entropy_color(s.entropy)
            if "W" in s.flags and "X" in s.flags:
                bg = DANGER_BG
            v.add_row(
                [s.name, hx(s.virtual_address, 8), hx(s.virtual_size, 8), hx(s.raw_offset, 8),
                 hx(s.raw_size, 8), f"{s.entropy:.3f}", s.flags, hx(s.characteristics, 8)],
                sort_keys=[None, s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size, s.entropy,
                           None, s.characteristics],
                background=bg,
            )
        v.finish()
        self._set_tab_title(self.section_view, f"섹션 ({len(r.sections)})")

    def _fill_imports(self, r: PEReport) -> None:
        w = 16 if r.is_pe_plus else 8
        v = self.import_view
        v.clear()
        for dll in r.imports:
            note = "지연 로드" if dll.delay_loaded else ""
            parent = v.add_row([dll.dll, "", "", "", f"{len(dll.functions)}개 함수  {note}".strip()],
                               sort_keys=[None, None, None, None, len(dll.functions)], bold=True)
            for fn in dll.functions:
                name = fn.name or f"Ordinal #{fn.ordinal}"
                flag = self._suspicious_apis.get(fn.name.lower()) if fn.name else None
                v.add_row(
                    [name, fn.ordinal if fn.ordinal is not None else "", fn.hint if fn.hint is not None else "",
                     hx(fn.iat_va, w), f"의심 API: {flag[0]}" if flag else ""],
                    parent=parent, sort_keys=[None, fn.ordinal or -1, fn.hint or -1, fn.iat_va],
                    background=SEVERITY_BG.get(flag[1]) if flag else None,
                )
        v.finish()
        self._set_tab_title(self.import_view, f"Imports ({len(r.imports)} / {r.import_function_count})")

    def _fill_exports(self, r: PEReport) -> None:
        v = self.export_view
        v.clear()
        for e in r.exports:
            v.add_row([e.ordinal, e.name or "(이름 없음)", hx(e.rva, 8), e.forwarder or ""],
                      sort_keys=[e.ordinal, None, e.rva])
        v.finish()
        self._set_tab_title(self.export_view, f"Exports ({len(r.exports)})")

    def _fill_resources(self, r: PEReport) -> None:
        v = self.resource_view
        v.clear()
        for res in r.resources:
            if res.magic == "PE":
                bg = DANGER_BG  # 리소스 안에 실행 파일
            elif res.size >= 1024 and res.magic not in ("PNG", "JPEG", "GIF", "ZIP", "CAB", "7z", "GZIP"):
                bg = _entropy_color(res.entropy)
            else:
                bg = None
            v.add_row([res.type, res.name, res.language, hx(res.rva, 8), f"{res.size:,}", f"{res.entropy:.3f}",
                       res.magic], sort_keys=[None, None, None, res.rva, res.size, res.entropy], background=bg)
        v.finish()
        self._set_tab_title(self.resource_view, f"리소스 ({len(r.resources)})")

    def _fill_version(self, r: PEReport) -> None:
        v = self.version_view
        v.clear()
        for key, value in r.version_info.items():
            v.add_row([key, value])
        v.finish()
        self._set_tab_title(self.version_view, f"버전 정보 ({len(r.version_info)})")

    def _fill_capabilities(self, r: PEReport) -> None:
        v = self.capability_view
        v.clear()
        evidence_labels = {"import": "Import", "dynamic": "문자열(동적 로딩 추정)", "string": "문자열"}
        for c in r.capabilities:
            parent = v.add_row([c.name, c.category, c.attack, SEVERITY_LABELS[c.severity]],
                               sort_keys=[None, None, None, c.severity],
                               background=SEVERITY_BG.get(c.severity), bold=c.severity >= 2)
            for e in c.evidence:
                v.add_row([f"{evidence_labels[e.kind]}: {e.text}", "", "", ""], parent=parent)
        v.finish()
        high = sum(1 for c in r.capabilities if c.severity >= 2)
        self._set_tab_title(self.capability_view, f"기능 탐지 ({high} / {len(r.capabilities)})")

    # ------------------------------------------------------------------ #
    # capa / FLOSS
    # ------------------------------------------------------------------ #
    def _update_panel(self, key: str) -> None:
        panel = self.ext_panels[key]
        exe = external.find_tool(key)
        if key in self._install_tasks:
            state = "installing"
        elif key in self._ext_tasks:
            state = "running"
        else:
            state = "idle"
        if exe is None:
            info = f"{panel.title}가 설치되어 있지 않습니다. [{panel.title} 설치]를 누르면 공식 GitHub 릴리스에서 받습니다."
        else:
            version_file = external.TOOLS_DIR / f"{key}.version"
            version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else ""
            info = f"{panel.title} {version}  ({exe})"
        panel.set_state(state, installed=exe is not None, has_file=self.report is not None, info=info)

    def run_external(self, key: str) -> None:
        if self.report is None or key in self._ext_tasks:
            return
        if external.find_tool(key) is None:
            self.install_tool(key)
            return
        path, sha = self._tool_target_path(), self.report.sha256
        if path is None:
            return
        panel = self.ext_panels[key]
        parse = external.parse_capa if key == "capa" else external.parse_floss
        task = FuncTask(lambda log, cancel: parse(external.run_tool(key, path, on_log=log, cancel=cancel)),
                        external.Cancelled)
        task.signals.log.connect(panel.set_status)
        task.signals.finished.connect(lambda result, k=key, h=sha: self._on_external_done(k, h, result))
        task.signals.failed.connect(lambda msg, k=key: self._on_external_end(k, f"실패: {msg}", error=msg))
        task.signals.cancelled.connect(lambda k=key: self._on_external_end(k, "취소됨"))
        self._ext_tasks[key] = (task, sha)
        panel.set_status("시작하는 중...")
        self._update_panel(key)
        self._pool.start(task)

    def cancel_external(self, key: str) -> None:
        if key in self._install_tasks:
            self._install_tasks[key].cancel_event.set()
        entry = self._ext_tasks.get(key)
        if entry:
            entry[0].cancel_event.set()

    def _on_external_end(self, key: str, status: str, error: str | None = None) -> None:
        self._ext_tasks.pop(key, None)
        self.ext_panels[key].set_status(status)
        self._update_panel(key)
        if error:
            QMessageBox.warning(self, APP_NAME, f"{external.TOOLS[key].title} 실행 중 오류:\n{error}")

    def _on_external_done(self, key: str, sha: str, result) -> None:
        self._ext_tasks.pop(key, None)
        self._ext_cache.setdefault(sha, {})[key] = result
        r = self.report
        if r is not None and r.sha256 == sha:
            setattr(r, key, result)
            refresh_with_external(r)
            self._fill_title(r)
            self._fill_overview(r)
            self._fill_capabilities(r)
            self._fill_behavior(r)
            (self._fill_capa if key == "capa" else self._fill_floss)(r)
        self._update_panel(key)

    def install_tool(self, key: str) -> None:
        if key in self._install_tasks or key in self._ext_tasks:
            return
        spec = external.TOOLS[key]
        answer = QMessageBox.question(
            self, APP_NAME,
            f"{spec.title} 최신 Windows 릴리스를 GitHub(github.com/{spec.repo})에서 내려받아\n"
            f"{external.TOOLS_DIR} 에 설치할까요? (약 35~45MB)",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        panel = self.ext_panels[key]

        def work(log, cancel):
            def progress(done, total):
                log(f"다운로드 중... {done / 1048576:.1f} / {total / 1048576:.1f} MB" if total else
                    f"다운로드 중... {done / 1048576:.1f} MB")
            return external.download_tool(key, progress=progress, cancel=cancel)

        task = FuncTask(work, external.Cancelled)
        task.signals.log.connect(panel.set_status)
        task.signals.finished.connect(lambda _p, k=key: self._on_install_end(k, "설치 완료"))
        task.signals.failed.connect(lambda msg, k=key: self._on_install_end(k, f"설치 실패: {msg}", error=msg))
        task.signals.cancelled.connect(lambda k=key: self._on_install_end(k, "설치 취소됨"))
        self._install_tasks[key] = task
        self.tabs.setCurrentWidget(panel)
        self._update_panel(key)
        self._pool.start(task)

    def _on_install_end(self, key: str, status: str, error: str | None = None) -> None:
        self._install_tasks.pop(key, None)
        self.ext_panels[key].set_status(status)
        self._update_panel(key)
        if error:
            QMessageBox.warning(self, APP_NAME, f"{external.TOOLS[key].title} 설치 실패:\n{error}")

    def _fill_capa(self, r: PEReport) -> None:
        panel = self.ext_panels["capa"]
        v = panel.view
        v.clear()
        res = r.capa
        if res is None:
            panel.set_status("아직 실행하지 않았습니다. [capa 실행] 또는 F5")
            self._set_tab_title(panel, "capa")
            return
        for rule in res.rules:
            parent = v.add_row(
                [rule.name, rule.namespace, "; ".join(rule.attack), "; ".join(rule.mbc), rule.match_count],
                sort_keys=[None, None, None, None, rule.match_count],
                background=SEVERITY_BG.get(rule.severity), bold=rule.severity >= 2,
            )
            for m in rule.matches:
                v.add_row([f"{m.location}: " + "; ".join(m.features), "", "", "", ""], parent=parent)
            if rule.match_count > len(rule.matches):
                v.add_row([f"… 외 {rule.match_count - len(rule.matches)}곳", "", "", "", ""], parent=parent)
        v.finish()
        attack = sum(1 for x in res.rules if x.attack)
        panel.set_status(f"capa {res.version} — 규칙 {len(res.rules)}개 매치 (ATT&CK 매핑 {attack}개), "
                         f"{res.format}/{res.arch}")
        self._set_tab_title(panel, f"capa ({len(res.rules)})")

    def _fill_floss(self, r: PEReport) -> None:
        panel = self.ext_panels["floss"]
        v = panel.view
        v.clear()
        res = r.floss
        if res is None:
            panel.set_status("아직 실행하지 않았습니다. [FLOSS 실행] 또는 F6")
            self._set_tab_title(panel, "FLOSS")
            return
        from ..core.strings import classify

        counts: dict[str, int] = {}
        for s in res.strings:
            counts[s.kind] = counts.get(s.kind, 0) + 1
            cat = classify(s.value)
            bg = DANGER_BG if cat in ("url", "ip", "suspicious") else WARN_BG if cat else None
            v.add_row([FLOSS_KIND_LABELS.get(s.kind, s.kind), s.value, CATEGORY_LABELS.get(cat, ""), s.location,
                       s.routine, s.encoding], background=bg)
        if not res.strings:
            v.add_row(["-", "숨겨진 문자열을 찾지 못했습니다.", "", "", "", ""])
        v.finish()
        summary = ", ".join(f"{FLOSS_KIND_LABELS.get(k, k)} {n}" for k, n in counts.items()) or "없음"
        lang = f", 언어 {res.language}" if res.language else ""
        panel.set_status(f"FLOSS {res.version} — {summary} ({res.seconds:.0f}초{lang})")
        self._set_tab_title(panel, f"FLOSS ({res.total})")

    def closeEvent(self, event) -> None:  # noqa: N802
        # 외부 도구 프로세스가 남지 않도록 실행 중인 작업을 모두 취소하고 잠시 기다린다
        for key in list(self._ext_tasks) + list(self._install_tasks):
            self.cancel_external(key)
        self.cancel_emulation()
        self._pool.waitForDone(5000)
        super().closeEvent(event)

    # ------------------------------------------------------------------ #
    # 숨겨진 페이로드
    # ------------------------------------------------------------------ #
    def _tool_target_path(self) -> str | None:
        """외부 도구에 넘길 파일 경로. 메모리에서 분석 중인 데이터는 임시 파일로 쓴다."""
        r = self.report
        if r is None:
            return None
        if not r.origin:
            return r.path
        folder = os.path.join(tempfile.gettempdir(), "pe-analyzer")
        os.makedirs(folder, exist_ok=True)
        target = os.path.join(folder, f"{r.sha256}.bin")
        try:
            with open(target, "wb") as fp:
                fp.write(self._data)
        except OSError as exc:
            QMessageBox.warning(self, APP_NAME, f"임시 파일을 만들 수 없습니다 (백신이 차단했을 수 있음): {exc}")
            return None
        return target

    def _fill_payloads(self, r: PEReport) -> None:
        self.payload_panel.show_scan(r)
        scan = r.payload_scan
        found = len(scan.payloads) if scan else 0
        sus = sum(1 for g in scan.regions if g.suspicious) if scan else 0
        title = "숨겨진 페이로드"
        if found or sus:
            title += f" ({found} / {sus})"
        self._set_tab_title(self.payload_panel, title)

    def _fill_behavior(self, r: PEReport) -> None:
        br = r.behavior
        can_emulate = emulate.available() is None and r.machine in ("I386", "AMD64") and not r.is_dotnet
        self.behavior_panel.show_report(br, can_emulate)
        confirmed = sum(1 for _, items in br.by_category() if any(b.confirmed for b in items)) if br else 0
        self._set_tab_title(self.behavior_panel, f"행위 요약 (확인 {confirmed})" if confirmed else "행위 요약")

    def _refresh_after_payload_change(self) -> None:
        r = self.report
        refresh_with_external(r)  # 위험도·행위 요약 재계산
        self._fill_title(r)
        self._fill_overview(r)
        self._fill_payloads(r)
        self._fill_behavior(r)

    def _run_emulation_from_menu(self) -> None:
        self.tabs.setCurrentWidget(self.emulation_panel)
        if self.emulation_panel.run_button.isEnabled():
            self.emulation_panel.run_button.click()

    def run_emulation(self, entry: str, timeout: int) -> None:
        r = self.report
        if self._emu_task is not None:
            self.emulation_panel.set_status("이미 에뮬레이션 중입니다.")
            return
        if r is None:
            QMessageBox.information(self, APP_NAME, "먼저 파일을 열어 분석하세요.")
            return
        data, sha = self._data, r.sha256
        name = os.path.basename(r.path).split(" ")[0] or "sample.dll"

        def work(log, cancel):
            return emulate.emulate(data, filename=name, entry=entry, timeout=timeout, cancel=cancel, on_log=log)

        task = FuncTask(work, payloads.Cancelled)
        task.signals.log.connect(self.emulation_panel.set_status)
        task.signals.finished.connect(lambda result, h=sha: self._on_emulation_done(h, result))
        task.signals.failed.connect(lambda msg: self._on_emulation_end(f"실패: {msg.splitlines()[0] if msg else ''}",
                                                                       msg))
        task.signals.cancelled.connect(lambda: self._on_emulation_end("취소됨"))
        self._emu_task = task
        self.emulation_panel.set_busy(True)
        self.emulation_panel.set_status("에뮬레이터를 준비하는 중...")
        self._pool.start(task)

    def cancel_emulation(self) -> None:
        if self._emu_task is not None:
            self._emu_task.cancel_event.set()

    def _on_emulation_end(self, status: str, detail: str | None = None) -> None:
        self._emu_task = None
        self.emulation_panel.set_busy(False)
        self.emulation_panel.set_status(status)
        if detail:
            QMessageBox.warning(self, APP_NAME, f"에뮬레이션 실패\n\n{detail[:3000]}")

    def _on_emulation_done(self, sha: str, result: emulate.EmulationResult) -> None:
        self._on_emulation_end(result.summary())
        r = self.report
        if r is None or r.sha256 != sha:
            return
        r.emulation = result
        if r.payload_scan is not None:
            # 이전 에뮬레이션 결과를 이번 결과로 바꾼다 (데이터 덤프는 에뮬레이션 탭에만 둔다)
            r.payload_scan.payloads = [p for p in r.payload_scan.payloads if p.method != "에뮬레이션"]
            r.payload_scan.payloads += [p for p in result.payloads if p.kind in ("pe", "code")]
            r.payload_scan.emulated = True
            r.payload_scan.emulation_summary = result.summary()
        self._refresh_after_payload_change()
        self.emulation_panel.show_result(result)
        hits = [p for p in result.payloads if p.kind in ("pe", "code")]
        self._set_tab_title(self.emulation_panel, f"에뮬레이션 ({len(hits)})" if hits else "에뮬레이션")
        if not hits:
            errors = "\n".join(f"• {e}" for e in result.errors[:5])
            QMessageBox.information(
                self, APP_NAME,
                "에뮬레이션에서 PE나 실행된 코드를 찾지 못했습니다.\n\n"
                + (f"실행 중 오류:\n{errors}\n\n" if errors else "")
                + "가능한 원인:\n"
                "• 복호화가 특정 export를 특정 인자로 호출해야 시작됨 → [실행 대상]에서 export를 골라 보세요\n"
                "• 시간 제한 안에 끝나지 않음 → 시간 제한을 늘려 보세요\n"
                "• 에뮬레이터가 지원하지 않는 API나 안티 에뮬레이션 기법에 막힘 → [실행 단위]의 오류와 "
                "[API 호출 순서]의 마지막 호출을 확인하세요\n"
                "• 페이로드를 파일이나 레지스트리에서 읽어 옴 (파일 하나만으로는 복호화되지 않음)")

    def _emu_payload(self, index: int):
        res = self.report.emulation if self.report else None
        if res is None or not 0 <= index < len(res.payloads):
            return None
        return res.payloads[index]

    def _payload(self, index: int):
        scan = self.report.payload_scan if self.report else None
        if scan is None or not 0 <= index < len(scan.payloads):
            return None
        return scan.payloads[index]

    def save_payload(self, p) -> None:
        if p is None:
            return
        default = os.path.join(os.path.dirname(self.report.path) if not self.report.origin else "",
                               f"{os.path.basename(self.report.path).split(' ')[0]}_payload_{p.offset:X}.bin")
        path, _ = QFileDialog.getSaveFileName(self, "페이로드 저장 (실행하지 마세요)", default, "모든 파일 (*)")
        if path:
            try:
                with open(path, "wb") as fp:
                    fp.write(p.data)
                self.statusBar().showMessage(f"저장됨: {path}")
            except OSError as exc:
                QMessageBox.warning(self, APP_NAME, f"저장 실패 (백신이 차단했을 수 있음): {exc}")

    def analyze_payload(self, p) -> None:
        if p is None:
            return
        if payloads.describe_pe(p.data[:0x2000]) is None:
            QMessageBox.information(self, APP_NAME, "PE 파일이 아니라 이 도구로 분석할 수 없습니다.\n"
                                    "[저장]한 뒤 디스어셈블러(IDA, Ghidra 등)에서 셸코드/데이터로 확인하세요.")
            return
        src = os.path.basename(self.report.path)
        self.open_bytes(p.data, f"{src} @0x{p.offset:X} [{p.method}]",
                        f"{src} 내부 0x{p.offset:X}에서 복원 ({p.method})")


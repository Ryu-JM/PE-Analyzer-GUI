"""capa / FLOSS 탭: 실행·취소·설치 버튼, 진행 상태, 결과 뷰."""
from __future__ import annotations

import threading
from collections.abc import Callable

from PySide6.QtCore import QObject, QRunnable, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from .widgets import DataView


class _FuncSignals(QObject):
    log = Signal(str)
    finished = Signal(object)
    failed = Signal(str)
    cancelled = Signal()


class FuncTask(QRunnable):
    """fn(log, cancel_event) 을 백그라운드에서 실행한다."""

    def __init__(self, fn: Callable, cancelled_exc: type[Exception]):
        super().__init__()
        self.fn = fn
        self.cancel_event = threading.Event()
        self._cancelled_exc = cancelled_exc
        self.signals = _FuncSignals()

    def run(self) -> None:
        try:
            result = self.fn(self.signals.log.emit, self.cancel_event)
        except self._cancelled_exc:
            self.signals.cancelled.emit()
        except Exception as exc:  # 네트워크 / 프로세스 / 파싱 오류를 그대로 보여준다
            self.signals.failed.emit(f"{type(exc).__name__}: {exc}" if not str(exc).startswith(("capa", "FLOSS"))
                                     else str(exc))
        else:
            self.signals.finished.emit(result)


class ExternalToolPanel(QWidget):
    run_clicked = Signal(str)
    cancel_clicked = Signal(str)
    install_clicked = Signal(str)

    def __init__(self, key: str, title: str, description: str, headers: list[str], *, tree: bool,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.key = key
        self.title = title
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        bar = QHBoxLayout()
        self.info_label = QLabel(self)
        self.run_button = QPushButton(f"{title} 실행", self)
        self.cancel_button = QPushButton("취소", self)
        self.install_button = QPushButton(f"{title} 설치", self)
        bar.addWidget(self.info_label, 1)
        bar.addWidget(self.install_button)
        bar.addWidget(self.run_button)
        bar.addWidget(self.cancel_button)
        layout.addLayout(bar)

        self.desc_label = QLabel(description, self)
        self.desc_label.setWordWrap(True)
        self.desc_label.setStyleSheet("color: #808080")
        layout.addWidget(self.desc_label)

        self.status_label = QLabel(self)
        self.status_label.setStyleSheet("font-family: Consolas, monospace")
        layout.addWidget(self.status_label)

        self.view = DataView(headers, tree=tree, filterable=True)
        layout.addWidget(self.view, 1)

        self.run_button.clicked.connect(lambda: self.run_clicked.emit(self.key))
        self.cancel_button.clicked.connect(lambda: self.cancel_clicked.emit(self.key))
        self.install_button.clicked.connect(lambda: self.install_clicked.emit(self.key))
        self.set_state("idle", installed=False, has_file=False)

    def set_state(self, state: str, *, installed: bool, has_file: bool, info: str = "") -> None:
        """state: idle | running | installing"""
        busy = state in ("running", "installing")
        self.run_button.setEnabled(installed and has_file and not busy)
        self.cancel_button.setEnabled(busy)
        self.install_button.setEnabled(not busy)
        self.install_button.setText(f"{self.title} {'업데이트' if installed else '설치'}")
        if info:
            self.info_label.setText(info)

    def set_status(self, text: str) -> None:
        self.status_label.setText(text[:200])

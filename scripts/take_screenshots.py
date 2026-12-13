"""README용 스크린샷 촬영:  .venv\Scripts\python scripts\take_screenshots.py

무해한 테스트 DLL 두 개(tests/의 생성기로 만듦)와 C:\Windows\System32\notepad.exe만 연다.
capa / FLOSS 화면은 tools\capa.exe, tools\floss.exe가 설치되어 있어야 채워진다.
결과: docs/images/*.png (1440x900)
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
SHOTS = os.path.join(ROOT, "build", "shots")
OUT = os.path.join(ROOT, "docs", "images")


def make_samples() -> None:
    """dropper_test.dll: 행위 분석용(뮤텍스, Run 키, 파일 드롭, HTTP, 명령 실행)
    packed_test.dll: 스택 문자열 키 + 변형 암호로 숨긴 PE를 VirtualAlloc 버퍼에 복호화"""
    import behavior_sample
    import test_emulate

    os.makedirs(SHOTS, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(SHOTS, "dropper_test.dll"), "wb") as fp:
        fp.write(behavior_sample.build())
    with open(os.path.join(SHOTS, "packed_test.dll"), "wb") as fp:
        fp.write(test_emulate._sample())


def main():
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QMessageBox

    from pe_analyzer.gui.main_window import MainWindow

    make_samples()

    QMessageBox.information = staticmethod(lambda *a, **k: print("INFO:", a[2][:120]))
    QMessageBox.warning = staticmethod(lambda *a, **k: print("WARN:", a[2][:200]))
    app = QApplication(sys.argv)
    w = MainWindow()
    w.resize(1440, 900)
    w.show()
    st = {"i": 0, "wait": 0}

    def shot(name, widget=None):
        if widget is not None:
            w.tabs.setCurrentWidget(widget)
        w.statusBar().clearMessage()
        app.processEvents()
        w.grab().save(os.path.join(OUT, f"{name}.png"))
        print("saved", name)

    def opened(path):
        return w.report is not None and w._data and w.report.path == path and not w._tasks

    def emu_done():
        return w._emu_task is None and w.report is not None and w.report.emulation is not None

    def ext_done():
        return not w._ext_tasks

    dropper = os.path.join(SHOTS, "dropper_test.dll")
    packed = os.path.join(SHOTS, "packed_test.dll")
    notepad = r"C:\Windows\System32\notepad.exe"
    steps = [
        (lambda: True, lambda: shot("01_start")),
        (lambda: True, lambda: w.open_path(dropper)),
        (lambda: opened(dropper), lambda: shot("02_behavior_static", w.behavior_panel)),
        (lambda: True, lambda: w.run_emulation("all", 30)),
        (emu_done, lambda: w.run_external("capa")),
        (ext_done, lambda: w.run_external("floss")),
        (ext_done, lambda: None),
        (lambda: True, lambda: shot("03_overview", w.tabs.widget(0))),
        (lambda: True, lambda: shot("04_behavior", w.behavior_panel)),
        (lambda: True, lambda: shot("05_capabilities", w.capability_view)),
        (lambda: True, lambda: shot("06_capa", w.ext_panels["capa"])),
        (lambda: True, lambda: shot("07_floss", w.ext_panels["floss"])),
        (lambda: True, lambda: shot("08_strings", w.strings_view)),
        (lambda: True, lambda: w.open_path(packed)),
        (lambda: opened(packed), lambda: shot("09_payload_before", w.payload_panel)),
        (lambda: True, lambda: w.run_emulation("all", 30)),
        (emu_done, lambda: shot("10_emulation", w.emulation_panel)),
        (lambda: True, lambda: shot("11_payload_after", w.payload_panel)),
        (lambda: True, lambda: w.analyze_payload(w.report.emulation.payloads[0])),
        (lambda: w.report is not None and w.report.origin and not w._tasks, lambda: shot("12_recovered_overview",
                                                                                         w.tabs.widget(0))),
        (lambda: True, lambda: w.open_path(notepad)),
        (lambda: opened(notepad), lambda: [w.import_view.view.expand(w.import_view.proxy.index(i, 0)) for i in (0, 1)]),
        (lambda: True, lambda: shot("13_imports", w.import_view)),
        (lambda: True, lambda: shot("14_headers", w.header_view)),
        (lambda: True, lambda: shot("15_sections", w.section_view)),
        (lambda: True, lambda: shot("16_resources", w.resource_view)),
        (lambda: True, lambda: app.quit()),
    ]

    def tick():
        st["wait"] += 1
        if st["wait"] > 3000:
            print("TIMEOUT at step", st["i"])
            app.quit()
            return
        if st["i"] >= len(steps):
            return
        cond, action = steps[st["i"]]
        if cond():
            st["i"] += 1
            st["wait"] = 0
            action()

    t = QTimer()
    t.timeout.connect(tick)
    t.start(150)
    app.exec()


if __name__ == "__main__":
    main()

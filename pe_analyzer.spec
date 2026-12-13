# PyInstaller 빌드 설정:  .venv\Scripts\python -m PyInstaller pe_analyzer.spec --noconfirm
# 결과: dist\PE-Analyzer\PE-Analyzer.exe (폴더째 배포, Python 불필요)
# capa/FLOSS는 포함하지 않는다. 실행 파일 옆 tools\ 폴더에 앱의 [설치] 버튼으로 받는다.
# 에뮬레이터(speakeasy)는 API 처리 모듈을 동적으로 불러오고, 데이터 파일과 Unicorn/Capstone 네이티브 DLL이 필요하다.
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules

EMU_HIDDEN = collect_submodules("speakeasy") + collect_submodules("unicorn") + collect_submodules("capstone")
EMU_DATAS = collect_data_files("speakeasy", include_py_files=True)  # API 모듈 폴더를 디스크에서 나열함
EMU_BINARIES = collect_dynamic_libs("unicorn") + collect_dynamic_libs("capstone")

# 사용하지 않는 Qt 모듈 (용량 절감)
QT_EXCLUDES = [
    "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtQuickWidgets", "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets", "PySide6.QtWebChannel", "PySide6.QtMultimedia", "PySide6.QtPdf", "PySide6.QtSvg",
    "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets", "PySide6.QtSql", "PySide6.QtTest", "PySide6.Qt3DCore",
    "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtBluetooth", "PySide6.QtPositioning",
    "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtXml", "PySide6.QtDBus", "PySide6.QtConcurrent",
    "PySide6.QtPrintSupport", "PySide6.QtUiTools", "PySide6.QtSerialPort", "PySide6.QtRemoteObjects",
]

a = Analysis(
    ["main.py"],
    hiddenimports=EMU_HIDDEN,
    datas=EMU_DATAS,
    binaries=EMU_BINARIES,
    excludes=QT_EXCLUDES + ["tkinter", "unittest", "pydoc", "matplotlib", "numpy", "PyInstaller"],
)

# 큰 불필요 파일 제거: 소프트웨어 OpenGL, 번역 파일, 사용하지 않는 플러그인
_DROP = ("opengl32sw.dll", "Qt6Network", "Qt6Qml", "Qt6Quick", "Qt6Pdf", "Qt6Svg", "Qt6OpenGL", "Qt6VirtualKeyboard",
         "translations", "qtwebengine", "Qt6Multimedia")
a.binaries = [b for b in a.binaries if not any(d.lower() in b[0].lower() for d in _DROP)]
a.datas = [d for d in a.datas if not any(x.lower() in d[0].lower() for x in _DROP)]

pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="PE-Analyzer", console=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="PE-Analyzer", upx=False)


# PyInstaller 부트로더는 Control Flow Guard(CFG)를 켠 채 빌드되어 있다. CFG가 켜진 프로세스에서는
# Unicorn(QEMU)이 JIT으로 만든 코드를 호출할 때 0xC0000409로 강제 종료된다. python.exe처럼 CFG 플래그를 끈다.
import os
import pefile

_exe = os.path.join(DISTPATH, "PE-Analyzer", "PE-Analyzer.exe")
_pe = pefile.PE(_exe)
_pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x4000  # IMAGE_DLLCHARACTERISTICS_GUARD_CF
_pe.OPTIONAL_HEADER.CheckSum = _pe.generate_checksum()
_patched = _pe.write()
_pe.close()
with open(_exe, "wb") as _fp:
    _fp.write(_patched)
print("CFG 플래그 해제:", _exe)

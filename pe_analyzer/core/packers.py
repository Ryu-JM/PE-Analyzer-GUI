"""패커 / 프로텍터 / 인스톨러 / 컴파일러 식별과 패킹 정황 탐지."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .analyzer import PEReport

KIND_LABELS = {
    "packer": "패커",
    "protector": "프로텍터",
    "installer": "인스톨러 / SFX",
    "compiler": "컴파일러 / 런타임",
    "heuristic": "패킹 정황",
    "embedded": "내장 PE",
}


@dataclass
class PackerHit:
    name: str
    kind: str  # KIND_LABELS의 키
    evidence: str


# 섹션 이름 → (도구 이름, 종류)
_SECTION_SIGNATURES: dict[str, tuple[str, str]] = {
    "UPX0": ("UPX", "packer"), "UPX1": ("UPX", "packer"), "UPX2": ("UPX", "packer"), ".UPX": ("UPX", "packer"),
    ".aspack": ("ASPack", "packer"), ".adata": ("ASPack", "packer"),
    ".MPRESS1": ("MPRESS", "packer"), ".MPRESS2": ("MPRESS", "packer"),
    ".petite": ("Petite", "packer"), "PEC2": ("PECompact", "packer"), "PECompact2": ("PECompact", "packer"),
    ".nsp0": ("NsPack", "packer"), ".nsp1": ("NsPack", "packer"), ".nsp2": ("NsPack", "packer"),
    ".packed": ("RLPack", "packer"), ".RLPack": ("RLPack", "packer"), ".Upack": ("Upack", "packer"),
    "MEW": ("MEW", "packer"), ".boom": ("The Boomerang", "packer"), ".shrink1": ("Shrinker", "packer"),
    "kkrunchy": ("kkrunchy", "packer"), ".neolit": ("NeoLite", "packer"), ".perplex": ("Perplex", "packer"),
    ".themida": ("Themida", "protector"), ".winlice": ("WinLicense", "protector"),
    ".vmp0": ("VMProtect", "protector"), ".vmp1": ("VMProtect", "protector"), ".vmp2": ("VMProtect", "protector"),
    ".enigma1": ("Enigma Protector", "protector"), ".enigma2": ("Enigma Protector", "protector"),
    ".yP": ("Y0da Protector", "protector"), ".y0da": ("Y0da Protector", "protector"),
    ".spack": ("Simple Pack", "packer"), ".ccg": ("CCG", "packer"), ".svkp": ("SVKP", "protector"),
    ".ndata": ("NSIS", "installer"),
    ".gopclntab": ("Go", "compiler"), ".symtab": ("Go / MinGW", "compiler"),
    "CODE": ("Delphi / Borland", "compiler"), "BSS": ("Delphi / Borland", "compiler"),
}

# 파일 내용의 바이트 패턴 → (도구 이름, 종류)
_BYTE_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"UPX!", "UPX", "packer"),
    (b"$Id: UPX", "UPX", "packer"),
    (b"NullsoftInst", "NSIS", "installer"),
    (b"Inno Setup Setup Data", "Inno Setup", "installer"),
    (b";!@Install@!UTF-8!", "7-Zip SFX", "installer"),
    (b"WinRAR SFX", "WinRAR SFX", "installer"),
    (b"AU3!EA06", "AutoIt", "compiler"),
    (b"AutoIt v3", "AutoIt", "compiler"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller", "compiler"),
    (b"PYZ-00.pyz", "PyInstaller", "compiler"),
    (b"PYTHONSCRIPT", "py2exe", "compiler"),
    (b"Go build ID:", "Go", "compiler"),
    (b"runtime.gopanic", "Go", "compiler"),
    (b"/rustc/", "Rust", "compiler"),
    (b"Embarcadero Delphi", "Delphi", "compiler"),
    (b"Borland C++", "Borland C++", "compiler"),
    (b"Nim runtime", "Nim", "compiler"),
    (b"ConfuserEx", "ConfuserEx (.NET 난독화)", "protector"),
    (b"SmartAssembly", "SmartAssembly (.NET 난독화)", "protector"),
    (b"Costura", "Costura.Fody (.NET 어셈블리 내장)", "compiler"),
    (b".NETFramework,Version=", ".NET Framework", "compiler"),
    (b"Themida", "Themida", "protector"),
    (b"Enigma protector", "Enigma Protector", "protector"),
]

_MZ_RE = re.compile(rb"MZ")
MAX_EMBEDDED = 10
_DLL_COUNT_FEW_IMPORTS = 10


def detect(report: PEReport, data: bytes) -> list[PackerHit]:
    hits: list[PackerHit] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, kind: str, evidence: str) -> None:
        if (name, kind) not in seen:
            seen.add((name, kind))
            hits.append(PackerHit(name, kind, evidence))

    for s in report.sections:
        sig = _SECTION_SIGNATURES.get(s.name)
        if sig:
            add(sig[0], sig[1], f"섹션 이름 '{s.name}'")

    overlay_start = report.overlay_offset if report.overlay_size else len(data)
    for pattern, name, kind in _BYTE_SIGNATURES:
        # 인스톨러 데이터는 오버레이에 붙는다. 본문의 같은 문자열은 호환성 코드 등일 수 있음
        start = overlay_start if kind == "installer" and name != "WinRAR SFX" else 0
        pos = data.find(pattern, start)
        if pos >= 0:
            add(name, kind, f"시그니처 {pattern[:24]!r} @ 0x{pos:X}")

    if report.is_dotnet:
        add(".NET (CLR)", "compiler", "COM Descriptor(CLR) 디렉터리 존재")

    _heuristics(report, add)
    _embedded_pe(data, add)
    return hits


def _heuristics(report: PEReport, add) -> None:
    executable = [s for s in report.sections if "X" in s.flags]
    if any(s.raw_size == 0 and s.virtual_size > 0 for s in executable) and any(
        s.entropy >= 7.0 for s in report.sections
    ):
        add("일반 패커 정황", "heuristic", "디스크 크기 0인 실행 섹션 + 고엔트로피 섹션 (UPX류 구조)")

    ep = next((s for s in report.sections if s.name == report.entry_section), None)
    if ep is not None:
        if ep.entropy >= 7.0:
            add("엔트리 섹션 압축/암호화", "heuristic", f"엔트리 섹션 '{ep.name}' 엔트로피 {ep.entropy:.2f}")
        if "W" in ep.flags and "X" in ep.flags:
            add("자기 수정 코드 정황", "heuristic", f"엔트리 섹션 '{ep.name}' 이(가) W+X")
        if len(report.sections) > 1 and ep is report.sections[-1] and not report.is_dotnet:
            add("엔트리가 마지막 섹션에 위치", "heuristic", f"엔트리 섹션 '{ep.name}' — 패커 스텁의 전형적인 배치")

    names = {fn.name.lower() for d in report.imports for fn in d.functions if fn.name}
    if (0 < report.import_function_count <= _DLL_COUNT_FEW_IMPORTS
            and {"getprocaddress"} & names and names & {"loadlibrarya", "loadlibraryw", "loadlibraryexa",
                                                        "loadlibraryexw", "getmodulehandlea", "getmodulehandlew"}):
        add("최소 Import (API를 런타임에 해석)", "heuristic",
            f"함수 {report.import_function_count}개뿐이며 LoadLibrary/GetProcAddress 포함")

    total_raw = sum(s.raw_size for s in report.sections)
    if total_raw:
        weighted = sum(s.entropy * s.raw_size for s in report.sections) / total_raw
        if weighted >= 7.0:
            add("전체 섹션 고엔트로피", "heuristic", f"섹션 평균 엔트로피(크기 가중) {weighted:.2f}")

    if report.resources:
        from .analyzer import COMPRESSED_MAGICS  # 순환 import 방지

        big = [r for r in report.resources
               if r.size >= 32 * 1024 and r.entropy >= 7.5 and r.magic not in COMPRESSED_MAGICS]
        if big:
            r = max(big, key=lambda x: x.size)
            add("형식을 알 수 없는 고엔트로피 리소스", "heuristic",
                f"{r.type}/{r.name} {r.size:,} 바이트, 엔트로피 {r.entropy:.2f}")


def _embedded_pe(data: bytes, add) -> None:
    found = []
    for m in _MZ_RE.finditer(data, 1):
        pos = m.start()
        if pos + 0x40 > len(data):
            break
        (lfanew,) = struct.unpack_from("<I", data, pos + 0x3C)
        if 0x40 <= lfanew <= 0x1000 and data[pos + lfanew: pos + lfanew + 4] == b"PE\x00\x00":
            found.append(pos)
            if len(found) >= MAX_EMBEDDED:
                break
    if found:
        offsets = ", ".join(f"0x{p:X}" for p in found)
        add(f"내장된 PE {len(found)}개{'+' if len(found) >= MAX_EMBEDDED else ''}", "embedded", f"오프셋 {offsets}")

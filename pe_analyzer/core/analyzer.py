"""PE / PE+ 정적 분석 엔진 (pefile 기반).

GUI와 독립적으로 동작하며, analyze_file()이 반환하는 PEReport 하나에
화면에 필요한 모든 정보가 담긴다. 이후 단계(악성 행위 탐지, capa/FLOSS 연동)는
이 보고서를 입력으로 받아 확장한다.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import math
import os
from collections import Counter
from dataclasses import dataclass, field

import pefile

from . import behavior, capabilities, packers, payloads, risk
from .capabilities import CapabilityMatch
from .packers import PackerHit
from .risk import RiskAssessment
from .emulate import EmulationResult
from .external import CapaResult, FlossResult
from .signature import SignatureInfo, verify as verify_signature
from .strings import classify
from .strings import ExtractedString, extract_strings

# 섹션 Characteristics 플래그
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# FILE_HEADER.Characteristics
IMAGE_FILE_DLL = 0x2000

OPTIONAL_MAGIC_PE32_PLUS = 0x20B
SUBSYSTEM_NATIVE = 1

_DIR = pefile.DIRECTORY_ENTRY
_PARSED_DIRECTORIES = [
    _DIR["IMAGE_DIRECTORY_ENTRY_EXPORT"],
    _DIR["IMAGE_DIRECTORY_ENTRY_IMPORT"],
    _DIR["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
    _DIR["IMAGE_DIRECTORY_ENTRY_DEBUG"],
    _DIR["IMAGE_DIRECTORY_ENTRY_TLS"],
    _DIR["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
]

MAX_PARSER_WARNINGS = 50

# Ordinal로만 import되는 경우가 많은 DLL의 ordinal → 이름
_ORDINAL_NAMES = {
    "ws2_32.dll": {
        1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername", 6: "getsockname",
        7: "getsockopt", 8: "htonl", 9: "htons", 10: "ioctlsocket", 11: "inet_addr", 12: "inet_ntoa",
        13: "listen", 14: "ntohl", 15: "ntohs", 16: "recv", 17: "recvfrom", 18: "select", 19: "send",
        20: "sendto", 21: "setsockopt", 22: "shutdown", 23: "socket", 51: "gethostbyaddr",
        52: "gethostbyname", 57: "gethostname", 111: "WSAGetLastError", 115: "WSAStartup", 116: "WSACleanup",
    },
    "oleaut32.dll": {2: "SysAllocString", 4: "SysAllocStringLen", 6: "SysFreeString", 7: "SysStringLen",
                     8: "VariantInit", 9: "VariantClear"},
}
_ORDINAL_NAMES["wsock32.dll"] = _ORDINAL_NAMES["ws2_32.dll"]


class NotPEError(Exception):
    """PE 형식이 아니거나 헤더가 손상된 파일."""


class EncodedPEError(NotPEError):
    """PE는 아니지만 XOR로 인코딩된 PE로 보이는 파일. payload에 복원 결과가 들어 있다."""

    def __init__(self, message: str, payload: payloads.RecoveredPayload):
        super().__init__(message)
        self.payload = payload


# --------------------------------------------------------------------------- #
# 데이터 모델
# --------------------------------------------------------------------------- #
@dataclass
class HeaderField:
    name: str
    offset: int | None  # 파일 오프셋
    value: int | str


@dataclass
class HeaderGroup:
    title: str
    fields: list[HeaderField]


@dataclass
class DataDirectory:
    name: str
    rva: int
    size: int


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    characteristics: int
    flags: str  # 예: "R-X"


@dataclass
class ImportedFunction:
    name: str | None
    ordinal: int | None
    hint: int | None
    iat_va: int


@dataclass
class ImportedDll:
    dll: str
    delay_loaded: bool
    functions: list[ImportedFunction]


@dataclass
class ExportedFunction:
    ordinal: int
    name: str | None
    rva: int
    forwarder: str | None


@dataclass
class Resource:
    type: str
    name: str
    language: str
    rva: int
    size: int
    entropy: float
    magic: str = ""  # 데이터 앞부분으로 판별한 형식 (PE, PNG, ZIP ...)


# 리소스 데이터 앞부분 → 형식 이름
_MAGICS = [
    (b"MZ", "PE"), (b"\x89PNG", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"BM", "BMP"),
    (b"PK\x03\x04", "ZIP"), (b"7z\xbc\xaf", "7z"), (b"Rar!", "RAR"), (b"MSCF", "CAB"), (b"\x1f\x8b", "GZIP"),
    (b"BZh", "BZIP2"), (b"\xfd7zXZ", "XZ"), (b"%PDF", "PDF"), (b"\xd0\xcf\x11\xe0", "OLE (Office)"),
    (b"{\\rtf", "RTF"), (b"<?xml", "XML"), (b"\x00\x00\x01\x00", "ICO"), (b"RIFF", "RIFF"),
    (b"\xef\xbb\xbf<", "XML"), (b"<assembly", "Manifest"),
]
COMPRESSED_MAGICS = {"PNG", "JPEG", "GIF", "ZIP", "7z", "RAR", "CAB", "GZIP", "BZIP2", "XZ", "PDF"}


def _magic(head: bytes) -> str:
    for prefix, name in _MAGICS:
        if head.startswith(prefix):
            return name
    return ""


@dataclass
class PEReport:
    # 파일
    path: str
    file_name: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    imphash: str
    # 헤더 요약
    is_pe_plus: bool
    machine: str
    file_type: str  # EXE / DLL / Driver
    subsystem: str
    timestamp: int
    timestamp_utc: str
    image_base: int
    entry_point: int
    entry_section: str | None
    linker_version: str
    os_version: str
    checksum_declared: int
    checksum_actual: int
    characteristics: list[str]
    dll_characteristics: list[str]
    is_dotnet: bool
    has_signature: bool  # 파일에 내장된 서명 디렉터리 존재 여부
    has_tls: bool
    pdb_path: str | None
    overlay_offset: int | None
    overlay_size: int
    # 세부
    header_groups: list[HeaderGroup] = field(default_factory=list)
    data_directories: list[DataDirectory] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    imports: list[ImportedDll] = field(default_factory=list)
    export_name: str | None = None
    exports: list[ExportedFunction] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    version_info: dict[str, str] = field(default_factory=dict)
    observations: list[str] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)
    # 악성코드 분석
    strings: list[ExtractedString] = field(default_factory=list)
    strings_total: int = 0
    capabilities: list[CapabilityMatch] = field(default_factory=list)
    packers: list[PackerHit] = field(default_factory=list)
    risk: RiskAssessment | None = None
    payload_scan: payloads.PayloadScan | None = None
    origin: str | None = None  # 디코딩/추출해서 분석한 경우 그 출처 설명
    signature: SignatureInfo | None = None  # 실제 서명 검증 결과 (카탈로그 포함)
    # 외부 도구 (실행했을 때만 채워짐)
    capa: CapaResult | None = None
    floss: FlossResult | None = None
    emulation: EmulationResult | None = None  # 에뮬레이션 언패킹 (실행했을 때만)
    behavior: behavior.BehaviorReport | None = None  # 행위 요약 (정적 + 에뮬레이션)

    @property
    def import_function_count(self) -> int:
        return sum(len(d.functions) for d in self.imports)


# --------------------------------------------------------------------------- #
# 유틸리티
# --------------------------------------------------------------------------- #
def shannon_entropy(data: bytes) -> float:
    """바이트열의 섀넌 엔트로피 (0.0 ~ 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in Counter(data).values())


def _decode(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    return raw.rstrip(b"\x00").decode("utf-8", errors="replace")


def _flag_names(table: dict, value: int, prefix: str) -> list[str]:
    """pefile의 양방향 플래그 사전에서 설정된 플래그 이름을 뽑는다."""
    names = []
    for name, bit in table.items():
        if isinstance(name, str) and isinstance(bit, int) and bit and value & bit == bit:
            names.append(name.removeprefix(prefix))
    return sorted(set(names))


def _header_group(title: str, struct: pefile.Structure) -> HeaderGroup:
    fields = []
    for keys in struct.__keys__:
        name = keys[0]
        value = getattr(struct, name, None)
        if isinstance(value, bytes):
            value = value.hex(" ")
        try:
            offset = struct.get_field_absolute_offset(name)
        except Exception:
            offset = None
        fields.append(HeaderField(name, offset, value))
    return HeaderGroup(title, fields)


# --------------------------------------------------------------------------- #
# 분석
# --------------------------------------------------------------------------- #
def analyze_file(path: str, *, check_signature: bool = True) -> PEReport:
    with open(path, "rb") as fp:
        data = fp.read()
    return analyze_bytes(data, path, check_signature=check_signature)


def analyze_bytes(data: bytes, path: str, *, check_signature: bool = False, origin: str | None = None) -> PEReport:
    """메모리의 데이터를 분석한다. path는 표시용(서명 검증 시에는 실제 파일이어야 함)."""
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=_PARSED_DIRECTORIES)
    except pefile.PEFormatError as exc:
        decoded = payloads.decode_xor_pe(data)
        if decoded is not None:
            raise EncodedPEError(
                f"PE 파일은 아니지만 XOR로 인코딩된 PE로 보입니다 ({decoded.key}, {decoded.description}).",
                decoded) from exc
        raise NotPEError(f"PE 파일이 아닙니다: {exc}") from exc

    try:
        report = _build_report(path, data, pe)
    finally:
        pe.close()
    report.origin = origin
    if origin:
        report.path = path  # 메모리에서 꺼낸 데이터: 경로가 아니라 표시용 이름이므로 현재 폴더를 붙이지 않는다
    if check_signature:
        report.signature = verify_signature(path)
    report.behavior = behavior.build(report)  # 위험도가 행위 요약을 참고하므로 먼저 만든다
    report.risk = risk.assess(report)
    return report


def refresh_with_external(report: PEReport) -> None:
    """capa / FLOSS 결과가 들어온 뒤 기능 탐지와 위험도를 다시 계산한다.

    FLOSS가 복원한 문자열(디코딩/스택/타이트)도 자체 규칙의 입력으로 넣는다.
    """
    extra = []
    if report.floss is not None:
        extra = [ExtractedString(0, f"floss-{s.kind}", s.value, classify(s.value))
                 for s in report.floss.strings if s.kind != "language"]
    report.capabilities = capabilities.detect(
        report.imports, report.strings + extra, own_names={e.name for e in report.exports if e.name}
    )
    report.behavior = behavior.build(report)  # 위험도가 행위 요약을 참고하므로 먼저 만든다
    report.risk = risk.assess(report)


def _build_report(path: str, data: bytes, pe: pefile.PE) -> PEReport:
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER

    is_pe_plus = oh.Magic == OPTIONAL_MAGIC_PE32_PLUS
    if oh.Subsystem == SUBSYSTEM_NATIVE and not fh.Characteristics & IMAGE_FILE_DLL:
        file_type = "Driver"
    elif fh.Characteristics & IMAGE_FILE_DLL:
        file_type = "DLL"
    else:
        file_type = "EXE"

    try:
        ts_utc = dt.datetime.fromtimestamp(fh.TimeDateStamp, tz=dt.timezone.utc)
        ts_text = ts_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        ts_utc, ts_text = None, "(변환 불가)"

    ep = oh.AddressOfEntryPoint
    ep_section = pe.get_section_by_rva(ep)

    try:
        imphash = pe.get_imphash()
    except Exception:
        imphash = ""

    dirs = oh.DATA_DIRECTORY
    sec_dir = dirs[_DIR["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    clr_dir = dirs[_DIR["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]

    # Authenticode 서명 블록(보안 디렉터리의 주소는 파일 오프셋)은 파일 끝에 붙으므로
    # pefile은 이를 오버레이로 본다. 서명 뒤에 남는 데이터만 진짜 오버레이로 취급한다.
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset is not None and sec_dir.Size and sec_dir.VirtualAddress == overlay_offset:
        after_cert = sec_dir.VirtualAddress + sec_dir.Size
        overlay_offset = after_cert if len(data) - after_cert > 8 else None  # 8바이트 정렬 패딩 허용
    overlay_size = len(data) - overlay_offset if overlay_offset is not None else 0

    report = PEReport(
        path=os.path.abspath(path),
        file_name=os.path.basename(path),
        file_size=len(data),
        md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        imphash=imphash,
        is_pe_plus=is_pe_plus,
        machine=pefile.MACHINE_TYPE.get(fh.Machine, hex(fh.Machine)).removeprefix("IMAGE_FILE_MACHINE_"),
        file_type=file_type,
        subsystem=pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)).removeprefix("IMAGE_SUBSYSTEM_"),
        timestamp=fh.TimeDateStamp,
        timestamp_utc=ts_text,
        image_base=oh.ImageBase,
        entry_point=ep,
        entry_section=_decode(ep_section.Name) if ep_section else None,
        linker_version=f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        os_version=f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
        checksum_declared=oh.CheckSum,
        checksum_actual=pe.generate_checksum(),
        characteristics=_flag_names(pefile.IMAGE_CHARACTERISTICS, fh.Characteristics, "IMAGE_FILE_"),
        dll_characteristics=_flag_names(
            pefile.DLL_CHARACTERISTICS, oh.DllCharacteristics, "IMAGE_DLLCHARACTERISTICS_"
        ),
        is_dotnet=clr_dir.VirtualAddress != 0 and clr_dir.Size != 0,
        has_signature=sec_dir.VirtualAddress != 0 and sec_dir.Size != 0,
        has_tls=hasattr(pe, "DIRECTORY_ENTRY_TLS"),
        pdb_path=_pdb_path(pe),
        overlay_offset=overlay_offset,
        overlay_size=overlay_size,
    )

    report.header_groups = [
        _header_group("DOS Header", pe.DOS_HEADER),
        _header_group("NT Headers", pe.NT_HEADERS),
        _header_group("File Header", fh),
        _header_group("Optional Header", oh),
    ]
    report.data_directories = [
        DataDirectory(d.name.removeprefix("IMAGE_DIRECTORY_ENTRY_"), d.VirtualAddress, d.Size) for d in dirs
    ]
    report.sections = _sections(pe)
    report.imports = _imports(pe)
    report.export_name, report.exports = _exports(pe)
    report.resources = _resources(pe)
    report.version_info = _version_info(pe)
    report.parser_warnings = pe.get_warnings()[:MAX_PARSER_WARNINGS]
    report.observations = _observations(report, ts_utc)

    report.strings, report.strings_total = extract_strings(data)
    report.capabilities = capabilities.detect(
        report.imports, report.strings, own_names={e.name for e in report.exports if e.name}
    )
    report.packers = packers.detect(report, data)
    report.payload_scan = payloads.scan(data, report)
    return report


def _sections(pe: pefile.PE) -> list[Section]:
    result = []
    for s in pe.sections:
        c = s.Characteristics
        flags = ("R" if c & SCN_MEM_READ else "-") + ("W" if c & SCN_MEM_WRITE else "-") + (
            "X" if c & SCN_MEM_EXECUTE else "-"
        )
        result.append(
            Section(
                name=_decode(s.Name) or "",
                virtual_address=s.VirtualAddress,
                virtual_size=s.Misc_VirtualSize,
                raw_offset=s.PointerToRawData,
                raw_size=s.SizeOfRawData,
                entropy=round(shannon_entropy(s.get_data()), 3),
                characteristics=c,
                flags=flags,
            )
        )
    return result


def _imports(pe: pefile.PE) -> list[ImportedDll]:
    result = []
    for attr, delayed in (("DIRECTORY_ENTRY_IMPORT", False), ("DIRECTORY_ENTRY_DELAY_IMPORT", True)):
        for entry in getattr(pe, attr, []):
            dll_name = _decode(entry.dll) or "?"
            by_ordinal = _ORDINAL_NAMES.get(dll_name.lower(), {})
            funcs = [
                ImportedFunction(
                    name=_decode(imp.name) or by_ordinal.get(imp.ordinal),
                    ordinal=imp.ordinal if imp.import_by_ordinal else None,
                    hint=imp.hint,
                    iat_va=imp.address or 0,
                )
                for imp in entry.imports
            ]
            result.append(ImportedDll(dll_name, delayed, funcs))
    return result


def _exports(pe: pefile.PE) -> tuple[str | None, list[ExportedFunction]]:
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp is None:
        return None, []
    symbols = [
        ExportedFunction(
            ordinal=sym.ordinal,
            name=_decode(sym.name),
            rva=sym.address or 0,
            forwarder=_decode(sym.forwarder),
        )
        for sym in exp.symbols
    ]
    return _decode(exp.name), symbols


def _resources(pe: pefile.PE) -> list[Resource]:
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return []

    def entry_label(entry, id_table=None) -> str:
        if entry.name is not None:
            return str(entry.name)
        if id_table is not None:
            known = id_table.get(entry.struct.Id)
            if known:
                return known.removeprefix("RT_")
        return f"#{entry.struct.Id}"

    result = []
    for type_entry in root.entries:
        type_name = entry_label(type_entry, pefile.RESOURCE_TYPE)
        for name_entry in getattr(getattr(type_entry, "directory", None), "entries", []):
            res_name = entry_label(name_entry)
            for lang_entry in getattr(getattr(name_entry, "directory", None), "entries", []):
                rdata = getattr(lang_entry, "data", None)
                if rdata is None:
                    continue
                lang = pefile.LANG.get(rdata.lang, str(rdata.lang)).removeprefix("LANG_")
                sublang = pefile.get_sublang_name_for_lang(rdata.lang, rdata.sublang).removeprefix("SUBLANG_")
                rva, size = rdata.struct.OffsetToData, rdata.struct.Size
                try:
                    blob = pe.get_data(rva, size)
                except Exception:
                    blob = b""
                result.append(Resource(type_name, res_name, f"{lang} / {sublang}", rva, size,
                                       round(shannon_entropy(blob), 3), _magic(blob[:16])))
    return result


def _version_info(pe: pefile.PE) -> dict[str, str]:
    info: dict[str, str] = {}
    for group in getattr(pe, "FileInfo", None) or []:
        for item in group:
            if getattr(item, "Key", b"") != b"StringFileInfo":
                continue
            for table in getattr(item, "StringTable", []):
                for key, value in table.entries.items():
                    info[_decode(key) or ""] = _decode(value) or ""
    return info


def _pdb_path(pe: pefile.PE) -> str | None:
    for dbg in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        entry = getattr(dbg, "entry", None)
        pdb = getattr(entry, "PdbFileName", None)
        if pdb:
            return _decode(pdb)
    return None


def _observations(r: PEReport, ts_utc: dt.datetime | None) -> list[str]:
    """기본적인 구조 이상 징후. (본격적인 악성 행위 탐지는 2단계에서 추가)"""
    notes = []
    for s in r.sections:
        if "W" in s.flags and "X" in s.flags:
            notes.append(f"섹션 '{s.name}' 이(가) 쓰기+실행(W+X) 권한을 가짐")
        if s.entropy >= 7.2:
            notes.append(f"섹션 '{s.name}' 엔트로피가 높음 ({s.entropy:.2f}) — 압축/암호화 가능성")
        if s.raw_size == 0 and s.virtual_size > 0 and "X" in s.flags:
            notes.append(f"섹션 '{s.name}' 은(는) 디스크 크기 0인 실행 섹션 — 언패킹 대상 공간일 수 있음")
    if r.entry_section is None and r.entry_point:
        notes.append("엔트리 포인트가 어떤 섹션에도 속하지 않음")
    elif r.entry_section and r.sections and r.entry_section != r.sections[0].name:
        ep = next((s for s in r.sections if s.name == r.entry_section), None)
        if ep and "X" not in ep.flags:
            notes.append(f"엔트리 포인트가 실행 권한 없는 섹션 '{r.entry_section}' 에 있음")
    if r.file_type != "DLL" and not r.imports and not r.is_dotnet:
        notes.append("Import가 없음 — 패킹 또는 동적 API 해석 가능성")
    if r.checksum_declared and r.checksum_declared != r.checksum_actual:
        notes.append("헤더의 CheckSum이 실제 값과 다름")
    if r.overlay_size:
        notes.append(f"오버레이 데이터 {r.overlay_size:,} 바이트 존재 (offset 0x{r.overlay_offset:X})")
    if ts_utc is not None and ts_utc > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
        notes.append("컴파일 시간이 미래로 설정됨 (재현 가능 빌드의 해시값일 수도 있음)")
    if r.has_tls:
        notes.append("TLS 디렉터리 존재 — 엔트리 포인트 이전에 실행되는 콜백이 있을 수 있음")
    if "DYNAMIC_BASE" not in r.dll_characteristics:
        notes.append("ASLR(DYNAMIC_BASE) 비활성")
    if "NX_COMPAT" not in r.dll_characteristics:
        notes.append("DEP(NX_COMPAT) 비활성")
    return notes

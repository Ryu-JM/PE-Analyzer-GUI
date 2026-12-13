"""숨겨진(암호화/인코딩된) 페이로드 탐지와 복원.

1. 엔트로피 프로파일: 파일을 일정 구간으로 나눠 엔트로피를 계산하고, 섹션 안에 섞인 고엔트로피 블롭을 찾는다.
2. XOR 인코딩 PE: 표준 DOS 헤더/스텁을 알려진 평문으로 삼아 반복 XOR 키를 역산한다.
   - decode_xor_pe(): 파일 전체가 인코딩된 경우 (예: Lazarus PyPI 캠페인의 test.py, NTUSER.DAT)
   - find_xor_embedded_pe(): 파일 안에 XOR로 숨긴 PE
3. 에뮬레이션 언패킹(emulate.py): 샘플 자신의 복호화 코드를 에뮬레이터로 돌려 메모리에 풀린 페이로드를 덤프한다.
   키 난독화, 변형된 암호 알고리즘과 관계없이 동작한다.

복원 결과는 RecoveredPayload로 돌려주며, 실제 바이트(data)는 보고서 JSON에는 넣지 않는다.
"""
from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .ciphers import xor_bytes

if TYPE_CHECKING:
    from .analyzer import PEReport

# --------------------------------------------------------------------------- #
# 데이터 모델
# --------------------------------------------------------------------------- #
PROFILE_WINDOW = 1024
REGION_THRESHOLD = 7.2  # 1KB 무작위 데이터의 엔트로피는 약 7.8, 일반 코드는 6.0~6.6
MIN_REGION_SIZE = 2048
SUSPICIOUS_BLOB_SIZE = 8192  # 정상 바이너리에도 수 KB짜리 고엔트로피 테이블(해시, 내장 압축 데이터)이 흔하다


@dataclass
class EntropyRegion:
    offset: int
    size: int
    entropy: float
    location: str  # 섹션 이름 / "오버레이" / "헤더"
    verdict: str  # "의심" / "정상 압축 데이터" / "서명" ...
    note: str = ""

    @property
    def suspicious(self) -> bool:
        return self.verdict == "의심"


@dataclass
class RecoveredPayload:
    method: str  # "XOR" / "에뮬레이션"
    offset: int  # XOR: 원본 파일 오프셋, 에뮬레이션: 에뮬레이터 메모리 주소
    size: int
    key: str  # XOR: 키, 에뮬레이션: 메모리 영역과 실행 단위
    description: str  # "PE32+ DLL (AMD64)" 등
    data: bytes = field(default=b"", repr=False)
    kind: str = "pe"  # pe: PE 파일, code: 실행된 코드(셸코드), data: 그 밖의 메모리 덤프


@dataclass
class PayloadScan:
    profile: list[float] = field(default_factory=list)  # PROFILE_WINDOW 단위 엔트로피
    regions: list[EntropyRegion] = field(default_factory=list)
    payloads: list[RecoveredPayload] = field(default_factory=list)
    emulated: bool = False  # 에뮬레이션 언패킹을 실행했는지
    emulation_summary: str = ""


class Cancelled(Exception):
    pass


# --------------------------------------------------------------------------- #
# 공통 유틸
# --------------------------------------------------------------------------- #
def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in Counter(buf).values())


def describe_pe(buf: bytes) -> tuple[str, int] | None:
    """buf가 PE로 시작하면 (설명, 추정 파일 크기)를, 아니면 None."""
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return None
    (lfanew,) = struct.unpack_from("<I", buf, 0x3C)
    if not 0x40 <= lfanew <= 0x1000 or buf[lfanew:lfanew + 4] != b"PE\x00\x00" or len(buf) < lfanew + 24:
        return None
    machine, nsect, _, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", buf, lfanew + 4)
    opt = lfanew + 24
    if len(buf) < opt + 2:
        return None
    (magic,) = struct.unpack_from("<H", buf, opt)
    kind = "DLL" if chars & 0x2000 else "EXE"
    bits = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, f"PE(magic 0x{magic:X})")
    arch = {0x14C: "I386", 0x8664: "AMD64", 0xAA64: "ARM64", 0x1C0: "ARM"}.get(machine, f"0x{machine:X}")
    # 섹션 테이블로 파일 크기 추정
    end = 0
    sect = opt + opt_size
    for i in range(min(nsect, 96)):
        base = sect + i * 40
        if len(buf) < base + 40:
            break
        raw_size, raw_ptr = struct.unpack_from("<II", buf, base + 16)
        end = max(end, raw_ptr + raw_size)
    return f"{bits} {kind} ({arch}), 섹션 {nsect}개", end


def _section_for(report: PEReport, offset: int) -> str:
    for s in report.sections:
        if s.raw_offset <= offset < s.raw_offset + s.raw_size:
            return s.name
    if report.overlay_size and offset >= report.overlay_offset:
        return "오버레이"
    first_raw = min((s.raw_offset for s in report.sections if s.raw_size), default=None)
    if first_raw is not None and offset < first_raw:
        return "헤더"
    return "?"


# --------------------------------------------------------------------------- #
# 1. 엔트로피 프로파일 / 고엔트로피 블롭
# --------------------------------------------------------------------------- #
_COMPRESSED_MAGIC = [
    (b"\x89PNG", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"PK\x03\x04", "ZIP"), (b"7z\xbc\xaf", "7z"),
    (b"Rar!", "RAR"), (b"MSCF", "CAB"), (b"\x1f\x8b", "GZIP"), (b"BZh", "BZIP2"), (b"\xfd7zXZ", "XZ"),
    (b"\x28\xb5\x2f\xfd", "Zstandard"), (b"%PDF", "PDF"),
]


def entropy_profile(data: bytes, window: int = PROFILE_WINDOW) -> list[float]:
    return [round(_entropy(data[i:i + window]), 3) for i in range(0, len(data), window)]


def _refine(data: bytes, start: int, end: int) -> tuple[int, int]:
    """1KB 단위로 찾은 경계를 64바이트 단위로 다듬는다."""
    step, win = 64, 256
    s = start
    while s - step >= 0 and _entropy(data[s - step:s - step + win]) >= 6.9:
        s -= step
    while s < end and _entropy(data[s:s + win]) < 6.9:
        s += step
    e = end
    while e + step <= len(data) and _entropy(data[e + step - win:e + step]) >= 6.9:
        e += step
    while e > s and _entropy(data[e - win:e]) < 6.9:
        e -= step
    return s, max(e, s)


def find_regions(data: bytes, report: PEReport, profile: list[float]) -> list[EntropyRegion]:
    # 고엔트로피 창을 이어 붙인다 (창 하나 정도의 끊김은 허용)
    spans: list[list[int]] = []
    for i, e in enumerate(profile):
        if e < REGION_THRESHOLD:
            continue
        if spans and i - spans[-1][1] <= 2:
            spans[-1][1] = i
        else:
            spans.append([i, i])

    sec = report.data_directories[4] if len(report.data_directories) > 4 else None  # SECURITY
    cert = (sec.rva, sec.rva + sec.size) if sec and sec.size else None
    res_ranges = _resource_ranges(report)

    regions = []
    for first, last in spans:
        start, end = first * PROFILE_WINDOW, min((last + 1) * PROFILE_WINDOW, len(data))
        start, end = _refine(data, start, end)
        if end - start < MIN_REGION_SIZE:
            continue
        ent = round(_entropy(data[start:end]), 3)
        loc = _section_for(report, start)
        verdict, note = "의심", ""
        head = data[start:start + 8]
        magic = next((name for sig, name in _COMPRESSED_MAGIC if head.startswith(sig)), None)
        if cert and start >= cert[0] - PROFILE_WINDOW and end <= cert[1] + PROFILE_WINDOW:
            verdict, note = "서명", "Authenticode 인증서 블록"
        elif magic:
            verdict, note = "정상 압축 데이터", f"{magic} 시그니처로 시작"
        else:
            for r_start, r_end, label, r_magic in res_ranges:
                if r_start - 64 <= start < r_end:
                    if r_magic in ("PNG", "JPEG", "GIF", "ZIP", "CAB", "7z", "GZIP", "ICO"):
                        verdict, note = "정상 압축 데이터", f"리소스 {label} ({r_magic})"
                    else:
                        note = f"리소스 {label}" + (f" ({r_magic})" if r_magic else " (형식 불명)")
                    break
        if verdict == "의심" and end - start < SUSPICIOUS_BLOB_SIZE:
            verdict = "작은 고엔트로피 데이터"
        regions.append(EntropyRegion(start, end - start, ent, loc, verdict, note))
    return regions


def _resource_ranges(report: PEReport) -> list[tuple[int, int, str, str]]:
    out = []
    for r in report.resources:
        off = _rva_to_offset(report, r.rva)
        if off is not None:
            out.append((off, off + r.size, f"{r.type}/{r.name}", r.magic))
    return out


def _rva_to_offset(report: PEReport, rva: int) -> int | None:
    for s in report.sections:
        if s.virtual_address <= rva < s.virtual_address + max(s.virtual_size, s.raw_size):
            return rva - s.virtual_address + s.raw_offset
    return None


# --------------------------------------------------------------------------- #
# 2. XOR 인코딩된 PE
# --------------------------------------------------------------------------- #
_STUB_TEXT = b"This program cannot be run in DOS mode."
# MSVC 링커가 만드는 표준 DOS 헤더 + 스텁 (0x3C~0x3F e_lfanew 제외)
_MSVC_HEADER = (bytes.fromhex("4d5a90000300000004000000ffff0000b800000000000000400000000000000000")
                + bytes(0x3C - 0x21))
_MSVC_STUB = bytes.fromhex("0e1fba0e00b409cd21b8014ccd21") + _STUB_TEXT + b"\r\r\n$" + bytes(7)
_KNOWN_MSVC = {i: b for i, b in enumerate(_MSVC_HEADER)} | {0x40 + i: b for i, b in enumerate(_MSVC_STUB)}
# 링커가 달라도 대부분 같은 최소 평문: MZ, e_lfarlc=0x40 부근의 0, 예약 필드(0x1C~0x3B)는 0
_KNOWN_MINIMAL = {0: 0x4D, 1: 0x5A} | {i: 0 for i in range(0x1C, 0x3C)}
MAX_XOR_KEY = 128  # 알려진 평문(0x00~0x7F)이 덮는 범위


def _key_from_known(data: bytes, base: int, known: dict[int, int], length: int) -> list[int | None] | None:
    key: list[int | None] = [None] * length
    for pos, plain in known.items():
        if base + pos >= len(data):
            return None
        k = data[base + pos] ^ plain
        slot = pos % length
        if key[slot] is None:
            key[slot] = k
        elif key[slot] != k:
            return None
    return key


def _try_xor_key(data: bytes, base: int, key: list[int | None]) -> tuple[bytes, str, int] | None:
    """빈 키 바이트(e_lfanew 위치 등)는 후보 e_lfanew 값으로 채워 본다."""
    length = len(key)
    missing = [i for i, k in enumerate(key) if k is None]
    lfanew_guesses = [None] if not missing else range(0x40, 0x400, 8)
    for guess in lfanew_guesses:
        trial = list(key)
        if guess is not None:
            plain = struct.pack("<I", guess)
            for j in range(4):
                slot = (0x3C + j) % length
                if trial[slot] is None:
                    trial[slot] = data[base + 0x3C + j] ^ plain[j]
            if any(k is None for k in trial):
                return None
        kb = bytes(trial)
        if not any(kb):
            return None  # 키가 0 = 평문
        head = xor_bytes(data[base:base + 0x1000], kb)
        info = describe_pe(head)
        if info:
            return kb, info[0], info[1]
    return None


def _minimal_period(key: bytes) -> bytes:
    for p in range(1, len(key) + 1):
        if len(key) % p == 0 and key == key[:p] * (len(key) // p):
            return key[:p]
    return key


def decode_xor_pe(data: bytes, base: int = 0) -> RecoveredPayload | None:
    """data[base:]가 반복 XOR로 인코딩된 PE이면 복원한다."""
    for known in (_KNOWN_MSVC, _KNOWN_MINIMAL):
        max_len = MAX_XOR_KEY if known is _KNOWN_MSVC else 32
        for length in range(1, max_len + 1):
            key = _key_from_known(data, base, known, length)
            if key is None:
                continue
            hit = _try_xor_key(data, base, key)
            if hit is None:
                continue
            kb, desc, size = hit
            kb = _minimal_period(kb)
            # 키 정렬은 base 기준
            decoded = xor_bytes(data[base:], kb)
            size = min(size or len(decoded), len(decoded))
            return RecoveredPayload("XOR", base, size, f"{len(kb)}바이트 키 {kb.hex()}", desc, decoded[:size])
    return None


def find_xor_embedded_pe(data: bytes, max_key: int = 24, limit: int = 10) -> list[RecoveredPayload]:
    """파일 안에서 반복 XOR(키 길이 1~max_key)로 숨긴 PE를 찾는다.

    키 길이 L이면 암호문 d와 평문 c 사이에 d[i]^d[i+L] == c[i]^c[i+L] 가 성립하므로
    DOS 스텁 문자열로 만든 패턴을 d ^ (d를 L만큼 민 것)에서 검색한다 (키를 몰라도 됨).
    """
    found: list[RecoveredPayload] = []
    seen: set[int] = set()
    n = len(data)
    crib = _STUB_TEXT
    for length in range(1, max_key + 1):
        if len(crib) - length < 12:
            break
        shifted = xor_bytes(data[:-length], data[length:]) if n > length else b""
        pattern = xor_bytes(crib[:-length], crib[length:])
        pos = shifted.find(pattern)
        while pos != -1 and len(found) < limit:
            base = pos - 0x4E
            if base >= 0 and base not in seen:
                key = [None] * length
                for i in range(len(crib)):
                    key[(base + 0x4E + i - base) % length] = data[pos + i] ^ crib[i]
                hit = _try_xor_key(data, base, key)
                if hit:
                    seen.add(base)
                    kb, desc, size = hit
                    kb = _minimal_period(kb)
                    decoded = xor_bytes(data[base:base + (size or n - base)], kb)
                    found.append(RecoveredPayload("XOR", base, len(decoded),
                                                  f"{len(kb)}바이트 키 {kb.hex()}", desc, decoded))
            pos = shifted.find(pattern, pos + 1)
    return found


# --------------------------------------------------------------------------- #
# 분석 파이프라인에서 호출
# --------------------------------------------------------------------------- #
def scan(data: bytes, report: PEReport) -> PayloadScan:
    result = PayloadScan()
    result.profile = entropy_profile(data)
    result.regions = find_regions(data, report, result.profile)
    result.payloads = find_xor_embedded_pe(data)
    return result

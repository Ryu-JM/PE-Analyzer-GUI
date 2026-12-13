"""에뮬레이션 언패킹: 샘플 자신의 복호화 코드를 에뮬레이터로 실행해 메모리에 풀린 페이로드를 덤프한다.

키가 스택 문자열이나 연산으로 만들어지든, 암호 알고리즘이 변형되었든 샘플이 스스로 복호화하므로
알고리즘을 몰라도 된다. 실제 CPU에서 실행하지 않고 Mandiant speakeasy(Unicorn 기반 Windows 에뮬레이터)로
명령어와 Windows API를 흉내 낸다.

에뮬레이션은 별도 프로세스에서 돌린다. 시간 제한을 넘기거나 취소하면 프로세스째 종료하고,
에뮬레이터가 비정상 종료해도 GUI에는 영향이 없다.

에뮬레이션이 끝나면 메모리를 다음 기준으로 살핀다.
- 샘플이 할당한 메모리(VirtualAlloc, HeapAlloc 등): PE 헤더가 있으면 PE, 그 안에서 코드가 실행됐으면
  셸코드, 그 밖에 내용이 큰 영역은 데이터로 덤프한다.
- 샘플 자신의 이미지: 원래 매핑과 비교해 바뀐 구간(제자리 복호화)을 찾는다.
"""
from __future__ import annotations

import hashlib
import logging
import math
import multiprocessing
import os
import queue
import struct
import threading
import time
import traceback
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from .payloads import Cancelled, RecoveredPayload, describe_pe

ENTRY_ALL = "all"  # 진입점(DllMain) + 모든 export
ENTRY_MAIN = "main"  # 진입점(DllMain)만

MAX_API_CALLS = 5000  # 보고서에 남길 API 호출 수
MAX_DATA_DUMPS = 20
MIN_DATA_SIZE = 4096  # 이보다 작은 할당 메모리는 데이터 덤프로 보고하지 않음
MIN_CHANGED = 1024  # 이미지에서 이만큼 이상 연속으로 바뀌어야 제자리 복호화로 봄
MAX_REGION_READ = 64 * 1024 * 1024
MAX_EVENTS = 2000
MAX_EVENT_DATA = 64 * 1024  # 이벤트마다 남길 데이터(파일 쓰기 내용, 레지스트리 값, HTTP 본문) 상한


@dataclass
class ApiCall:
    run: int
    return_address: int
    name: str
    args: str
    result: str
    seq: int = 0  # API 호출과 이벤트를 합친 실행 순서


@dataclass
class EmuEvent:
    """파일·레지스트리·네트워크·프로세스 등 에뮬레이터가 구조화해 기록한 행위."""
    seq: int
    run: int
    kind: str  # speakeasy 이벤트 종류: file_write, reg_write_value, net_http, process_create ...
    target: str  # 파일 경로, 레지스트리 키, 호스트, 프로세스 경로
    detail: str = ""  # 값 이름, 포트, 명령줄, HTTP 헤더 첫 줄 등
    data: bytes = field(default=b"", repr=False)  # 쓴 내용 (상한 MAX_EVENT_DATA)
    size: int = 0


@dataclass
class EmuRun:
    index: int
    kind: str  # DLL_ENTRY / EXPORT / CALL / THREAD ...
    name: str
    start: int
    api_calls: int
    error: str


@dataclass
class EmulationResult:
    arch: str = ""
    seconds: float = 0.0
    runs: list[EmuRun] = field(default_factory=list)
    calls: list[ApiCall] = field(default_factory=list)
    calls_total: int = 0
    payloads: list[RecoveredPayload] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    events: list[EmuEvent] = field(default_factory=list)

    def summary(self) -> str:
        kinds = Counter(p.kind for p in self.payloads)
        found = ", ".join(f"{_KIND_LABEL[k]} {n}개" for k, n in kinds.items()) or "덤프 없음"
        errs = f", 오류 {len(self.errors)}건" if self.errors else ""
        return (f"에뮬레이션 {self.seconds:.1f}초 ({self.arch}): 실행 단위 {len(self.runs)}개, "
                f"API 호출 {self.calls_total:,}회 — {found}{errs}")


_KIND_LABEL = {"pe": "PE", "code": "실행된 코드", "data": "데이터"}


def available() -> str | None:
    """에뮬레이터를 쓸 수 있으면 None, 아니면 이유."""
    try:
        import speakeasy  # noqa: F401
    except Exception as e:  # pragma: no cover - 설치 문제
        return f"speakeasy를 불러오지 못했습니다: {e}"
    return None


# --------------------------------------------------------------------------- #
# 부모 프로세스 쪽
# --------------------------------------------------------------------------- #
def emulate(data: bytes, *, filename: str = "sample.dll", entry: str = ENTRY_ALL, timeout: float = 60,
            cancel: threading.Event | None = None,
            on_log: Callable[[str], None] | None = None) -> EmulationResult:
    """data(PE)를 에뮬레이션한다. entry: ENTRY_ALL / ENTRY_MAIN / export 이름."""
    if os.environ.get("PEA_EMU_INPROC"):  # 문제 진단용: 같은 프로세스에서 실행
        return _with_big_stack(run_emulation, data, filename=filename, entry=entry, timeout=timeout)
    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    proc = ctx.Process(target=_child, args=(data, filename, entry, timeout, q), daemon=True)
    proc.start()
    started = time.monotonic()
    hard_limit = timeout + 90  # 메모리 분석과 결과 전송 시간 여유
    try:
        while True:
            try:
                status, payload = q.get(timeout=0.3)
                break
            except queue.Empty:
                pass
            elapsed = time.monotonic() - started
            if cancel is not None and cancel.is_set():
                raise Cancelled("취소됨")
            if not proc.is_alive():
                try:
                    status, payload = q.get(timeout=2)
                    break
                except queue.Empty:
                    raise RuntimeError(f"에뮬레이터 프로세스가 비정상 종료했습니다 (종료 코드 {proc.exitcode}).")
            if elapsed > hard_limit:
                raise RuntimeError(f"에뮬레이션이 {hard_limit:.0f}초 안에 끝나지 않아 중단했습니다.")
            if on_log:
                on_log(f"에뮬레이션 중... {elapsed:.0f}초 (제한 {timeout:.0f}초)")
    finally:
        if proc.is_alive():
            proc.terminate()
        proc.join(timeout=5)
    if status == "error":
        raise RuntimeError(payload)
    return payload


# --------------------------------------------------------------------------- #
# 자식 프로세스 쪽
# --------------------------------------------------------------------------- #
def _child(data: bytes, filename: str, entry: str, timeout: float, q) -> None:
    try:
        q.put(("ok", _with_big_stack(run_emulation, data, filename=filename, entry=entry, timeout=timeout)))
    except Exception as e:
        q.put(("error", f"{type(e).__name__}: {e}\n\n{traceback.format_exc(limit=6)}"))


EMU_STACK_SIZE = 64 * 1024 * 1024


def _with_big_stack(fn, *args, **kwargs):
    """Unicorn(QEMU)은 스택을 많이 쓴다. python.exe(2MB)보다 작은 PyInstaller 실행 파일의 기본 스택(1MB)에서는
    초기화 중에 접근 위반으로 죽으므로, 큰 스택을 가진 스레드에서 실행한다."""
    box: dict = {}

    def target():
        try:
            box["result"] = fn(*args, **kwargs)
        except BaseException as e:  # noqa: BLE001 - 호출한 쪽에서 다시 던진다
            box["error"] = e

    previous = threading.stack_size(EMU_STACK_SIZE)
    try:
        t = threading.Thread(target=target, name="emulator", daemon=True)
        t.start()
    finally:
        threading.stack_size(previous)
    t.join()
    if "error" in box:
        raise box["error"]
    return box["result"]


def run_emulation(data: bytes, *, filename: str = "sample.dll", entry: str = ENTRY_ALL,
                  timeout: float = 60) -> EmulationResult:
    """현재 프로세스에서 에뮬레이션한다 (테스트와 자식 프로세스에서 사용)."""
    import speakeasy

    for name in ("speakeasy", "unicorn"):
        lg = logging.getLogger(name)
        lg.setLevel(logging.CRITICAL)
        lg.propagate = False
        lg.addHandler(logging.NullHandler())

    cfg = {
        "limits": {"per_run_time": timeout, "total_time": timeout},
        "runs": {"exports": entry == ENTRY_ALL, "children": False},
        "memory": {"accesses": False, "strings": False, "final_contents": False,
                   "dynamic_code_contents": {"enabled": False}},
        "code": {"coverage": False},
    }
    result = EmulationResult()
    started = time.monotonic()
    se = speakeasy.Speakeasy(config=cfg)
    filename = _safe_filename(filename, se)
    module = se.load_module(data=data, filename=filename)
    result.arch = "x64" if se.get_ptr_size() == 8 else "x86"
    se.run_module(module)
    if entry not in (ENTRY_ALL, ENTRY_MAIN):
        exp = module.get_export_by_name(entry)
        if exp is None:
            raise ValueError(f"export '{entry}'를 찾을 수 없습니다.")
        se.call(exp.address, [0, 0, 0, 0])
    result.seconds = time.monotonic() - started

    report = se.get_report()
    executed: set[int] = set()
    seq = 0
    for i, run in enumerate(report.runs):
        err = ""
        if run.error is not None:
            err = str(getattr(run.error.type, "value", run.error.type))
            if run.error.api_name:
                err += f" ({run.error.api_name})"
            result.errors.append(f"#{i} {run.name or ''}: {err}")
        result.runs.append(EmuRun(i, str(getattr(run.type, "value", run.type)), run.name or "",
                                  int(run.start_address), run.api_call_count, err))
        executed.add(int(run.start_address))
        for ev in run.events:
            seq += 1
            ev_type = str(getattr(ev.event, "value", ev.event))
            if ev_type == "api":
                result.calls_total += 1
                ret_addr = int(ev.return_address or 0)
                executed.add(ret_addr)
                if len(result.calls) < MAX_API_CALLS:
                    ret = "" if ev.return_value is None else f"0x{int(ev.return_value):X}"
                    result.calls.append(ApiCall(i, ret_addr, ev.api_name,
                                                ", ".join(a.display for a in ev.args), ret, seq))
                continue
            if ev_type == "thread_create":
                executed.add(int(ev.start_address))
            if len(result.events) < MAX_EVENTS:
                converted = _convert_event(ev, ev_type, i, seq, report, run.pid)
                if converted is not None:
                    result.events.append(converted)

    result.payloads = _collect(se, module, data, executed)
    result.payloads += _dropped_files(se, data, {hashlib.sha256(p.data).hexdigest() for p in result.payloads})
    return result


def _dropped_files(se, original: bytes, seen: set[str]) -> list[RecoveredPayload]:
    """샘플이 에뮬레이터의 가짜 파일 시스템에 쓴 파일. PE면 2단계 페이로드로 본다."""
    out = []
    try:
        files = se.get_dropped_files()
    except Exception:
        return out
    original_sha = hashlib.sha256(original).hexdigest()
    for f in files:
        try:
            body = f.get_contents()
        except Exception:
            continue
        if not body:
            continue
        h = hashlib.sha256(body).hexdigest()
        if h in seen or h == original_sha:
            continue
        seen.add(h)
        info = describe_pe(body[:0x2000])
        if info:
            out.append(RecoveredPayload("에뮬레이션", 0, len(body), f"드롭 파일 {f.path}", info[0], body, "pe"))
        else:
            out.append(RecoveredPayload("에뮬레이션", 0, len(body), f"드롭 파일 {f.path}",
                                        f"샘플이 쓴 파일, 엔트로피 {_entropy(body):.2f}", body, "data"))
    return out


def _event_data(report, ref: str | None) -> tuple[bytes, int]:
    if not ref or not report.data or ref not in report.data:
        return b"", 0
    art = report.data[ref]
    try:
        import base64
        import zlib

        raw = zlib.decompress(base64.b64decode(art.data))
    except Exception:
        return b"", art.size
    return raw[:MAX_EVENT_DATA], art.size


def _convert_event(ev, kind: str, run: int, seq: int, report, run_pid) -> EmuEvent | None:
    """speakeasy 이벤트 중 행위 분석에 쓰는 것만 EmuEvent로 바꾼다."""
    g = lambda name, default=None: getattr(ev, name, default)  # noqa: E731
    if kind.startswith(("file_", "directory_")):
        data, size = _event_data(report, g("data_ref"))
        flags = ", ".join((g("open_flags") or []) + (g("access_flags") or []))
        return EmuEvent(seq, run, kind, g("path", ""), flags, data, size or g("size") or 0)
    if kind.startswith("reg_"):
        data, size = _event_data(report, g("data_ref"))
        return EmuEvent(seq, run, kind, g("path", ""), g("value_name") or "", data, size or g("size") or 0)
    if kind == "net_dns":
        return EmuEvent(seq, run, kind, g("query", ""), g("response") or "")
    if kind == "net_traffic":
        data, size = _event_data(report, g("data_ref"))
        proto = str(getattr(g("proto"), "value", g("proto")) or "")
        op = str(getattr(g("type"), "value", g("type")) or g("method") or "")
        return EmuEvent(seq, run, kind, f"{g('server', '')}:{g('port', '')}", f"{proto} {op}".strip(), data, size)
    if kind == "net_http":
        data, size = _event_data(report, g("data_ref"))
        proto = str(getattr(g("proto"), "value", g("proto")) or "http")
        return EmuEvent(seq, run, kind, f"{proto}://{g('server', '')}:{g('port', '')}", g("headers") or "", data,
                        size)
    if kind == "process_create":
        return EmuEvent(seq, run, kind, g("path", ""), g("command_line") or "")
    if kind == "thread_inject":
        return EmuEvent(seq, run, kind, g("path", ""), f"시작 주소 0x{int(g('start_address') or 0):X}")
    if kind == "mem_write":
        pid = g("pid")
        if pid is None or pid == run_pid:
            return None  # 자기 프로세스 메모리 쓰기는 행위가 아니다
        data, size = _event_data(report, g("data_ref"))
        return EmuEvent(seq, run, kind, g("path", ""), f"0x{int(g('base') or 0):X}", data, size or g("size") or 0)
    if kind == "mem_protect":
        perms = g("permissions") or ""
        if "x" not in perms.lower() and "exec" not in perms.lower():
            return None
        return EmuEvent(seq, run, kind, g("path", ""), f"0x{int(g('base') or 0):X} {g('size') or 0}바이트 → {perms}")
    if kind == "module_load":
        return EmuEvent(seq, run, kind, g("name") or g("path", ""), g("path", ""))
    return None


def _safe_filename(filename: str, se) -> str:
    """샘플 이름이 에뮬레이터가 흉내 내는 시스템 DLL(version.dll 등)과 같으면, 샘플이 부르는 API가
    샘플 자신으로 연결되어 무한 루프에 빠진다. 사이드로딩용 악성 DLL은 이런 이름을 흔히 쓰므로 이름을 바꾼다."""
    stem, dot, ext = filename.rpartition(".")
    if not dot:
        stem, ext = filename, "dll"
    try:
        mods = se.config.modules
        taken = {m.name.lower() for m in list(mods.user) + list(mods.system)}
    except Exception:
        taken = set()
    taken |= {"kernel32", "kernelbase", "ntdll", "user32", "advapi32", "msvcrt", "version", "dbghelp"}
    if stem.lower() in taken:
        return f"sample_{stem}.{ext}"
    return filename


def _entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    n = len(buf)
    return abs(-sum((c / n) * math.log2(c / n) for c in Counter(buf).values()))


def _collect(se, module, original: bytes, executed: set[int]) -> list[RecoveredPayload]:
    found: list[RecoveredPayload] = []
    seen: set[str] = set()
    original_sha = hashlib.sha256(original).hexdigest()
    data_dumps: list[RecoveredPayload] = []

    def add(p: RecoveredPayload) -> None:
        h = hashlib.sha256(p.data).hexdigest()
        if h in seen or h == original_sha:
            return
        seen.add(h)
        (data_dumps if p.kind == "data" else found).append(p)

    image_base, image_size = module.base, None
    for tag, base, size, _free, _proc, mem in se.get_memory_dumps():
        tag = tag or ""
        if base == image_base:
            image_size = size
            _scan_image(mem, base, original, add)
            continue
        if tag.startswith("emu.") or size > MAX_REGION_READ:
            continue  # 에뮬레이터 내부 구조, 가짜 시스템 DLL, 스택
        label = tag.rsplit(".", 1)[0] if tag.count(".") >= 2 else tag
        pes = _pes_in(mem)
        for off, desc, pe in pes:
            add(RecoveredPayload("에뮬레이션", base + off, len(pe), f"{label} @0x{base:X}+0x{off:X}", desc, pe, "pe"))
        if pes:
            continue
        nonzero = len(mem) - mem.count(0)
        if any(base <= a < base + size for a in executed):
            body = mem.rstrip(b"\x00")
            add(RecoveredPayload("에뮬레이션", base, len(body), f"{label} @0x{base:X}",
                                 f"실행된 코드 (셸코드 추정), 엔트로피 {_entropy(body):.2f}", body, "code"))
        elif nonzero >= MIN_DATA_SIZE:
            body = mem.rstrip(b"\x00")
            add(RecoveredPayload("에뮬레이션", base, len(body), f"{label} @0x{base:X}",
                                 f"할당 메모리 데이터, 엔트로피 {_entropy(body):.2f}", body, "data"))
    data_dumps.sort(key=lambda p: -p.size)
    return found + data_dumps[:MAX_DATA_DUMPS]


def _pes_in(mem: bytes) -> list[tuple[int, str, bytes]]:
    """메모리 덤프 안의 PE들: (오프셋, 설명, 파일 형태로 되돌린 바이트)."""
    out = []
    pos = mem.find(b"MZ")
    while pos != -1 and len(out) < 16:
        info = describe_pe(mem[pos:pos + 0x2000])
        if info:
            pe, mapped = _to_file_layout(mem[pos:])
            desc = info[0] + (" — 메모리 매핑 형태를 파일 형태로 복원" if mapped else "")
            out.append((pos, desc, pe))
        pos = mem.find(b"MZ", pos + 2)
    return out


def _to_file_layout(buf: bytes) -> tuple[bytes, bool]:
    """PE가 메모리에 매핑된 형태면 섹션을 파일 오프셋 위치로 되돌린다. (바이트, 매핑 형태였는지)"""
    (lfanew,) = struct.unpack_from("<I", buf, 0x3C)
    _, nsect, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", buf, lfanew + 4)
    opt = lfanew + 24
    size_of_headers = struct.unpack_from("<I", buf, opt + 60)[0]
    sects = []
    for i in range(min(nsect, 96)):
        base = opt + opt_size + i * 40
        if len(buf) < base + 40:
            break
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", buf, base + 8)
        sects.append((va, vsize, raw_ptr, raw_size))
    file_end = max([size_of_headers] + [p + s for _, _, p, s in sects])

    # 매핑 형태면 헤더 끝 ~ 첫 섹션 VA 사이가 정렬용 0으로 비어 있다.
    # 파일 형태면 그 자리에 첫 섹션의 raw 데이터가 있다.
    mapped = False
    with_raw = [(va, p, s) for va, _, p, s in sects if s]
    if with_raw:
        first_va = min(va for va, _, _ in with_raw)
        first_raw = min(p for _, p, _ in with_raw)
        if first_raw < first_va <= len(buf):
            gap = buf[first_raw:first_va]
            content = buf[first_va:first_va + 4096]
            mapped = not any(gap) and any(content)
    if not mapped:
        return buf[:file_end], False
    out = bytearray(file_end)
    out[:size_of_headers] = buf[:size_of_headers]
    for va, vsize, p, s in sects:
        piece = buf[va:va + s]
        out[p:p + len(piece)] = piece
    return bytes(out), True


def _scan_image(mem: bytes, base: int, original: bytes, add) -> None:
    """샘플 이미지에서 원래 매핑과 달라진 구간(제자리 복호화)을 찾는다."""
    try:
        import pefile

        pe = pefile.PE(data=original, fast_load=True)
        if pe.OPTIONAL_HEADER.ImageBase != base:
            pe.full_load()
            pe.relocate_image(base)  # 에뮬레이터가 다른 주소에 올렸으면 재배치 차이를 없앤다
        mapped = pe.get_memory_mapped_image()
        sections = [(s.VirtualAddress, s.Misc_VirtualSize, s.Name.rstrip(b"\x00").decode(errors="replace"))
                    for s in pe.sections]
        # 로더가 채우는 구간(IAT, 지연 로드 IAT)은 비교에서 뺀다
        loader_written = []
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        for idx in (1, 12, 13):  # IMPORT, IAT, DELAY_IMPORT
            if idx < len(dirs) and dirs[idx].VirtualAddress:
                loader_written.append((dirs[idx].VirtualAddress, dirs[idx].VirtualAddress + dirs[idx].Size))
        for va, vs, name in sections:
            if name.lower() in (".idata", ".didat"):
                loader_written.append((va, va + vs))
        pe.close()
    except Exception:
        return
    n = min(len(mem), len(mapped))
    mem = bytearray(mem[:n])
    for lo, hi in loader_written:
        lo, hi = max(0, lo), min(n, hi)
        if lo < hi:
            mem[lo:hi] = mapped[lo:hi]
    mem = bytes(mem)
    runs = []
    page = 256
    start = None
    for off in range(0, n, page):
        diff = mem[off:off + page] != mapped[off:off + page]
        if diff and start is None:
            start = off
        elif not diff and start is not None:
            runs.append((start, off))
            start = None
    if start is not None:
        runs.append((start, n))
    for s, e in runs:
        if e - s < MIN_CHANGED:
            continue
        sect = next((name for va, vs, name in sections if va <= s < va + max(vs, 1)), "?")
        before, after = mapped[s:e], mem[s:e]
        pes = _pes_in(after)
        for off, desc, pe_bytes in pes:
            add(RecoveredPayload("에뮬레이션", base + s + off, len(pe_bytes),
                                 f"이미지 {sect} RVA 0x{s + off:X} (제자리 복호화)", desc, pe_bytes, "pe"))
        # 복호화라면 엔트로피가 높던 데이터가 확 낮아진다. 전역 변수 초기화 같은 변경은 보고하지 않는다.
        e_before, e_after = _entropy(before), _entropy(after)
        if not pes and e - s >= MIN_DATA_SIZE and e_before >= 6.5 and e_after <= e_before - 1.0:
            add(RecoveredPayload("에뮬레이션", base + s, e - s, f"이미지 {sect} RVA 0x{s:X} (제자리 복호화)",
                                 f"실행 중 복호화된 데이터, 엔트로피 {e_before:.2f} → {e_after:.2f}",
                                 after, "data"))

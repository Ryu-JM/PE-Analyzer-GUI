"""행위 요약: 정적 분석(자체 규칙, capa, FLOSS, 문자열)과 에뮬레이션에서 관찰한 행위를 하나로 묶는다.

- 행위는 분류(지속성, C2, 인젝션 ...) → 항목 → 근거로 정리한다.
- 근거마다 '에뮬레이션에서 실제로 일어남(확인)'인지 '정적으로만 보임(가능성)'인지 구분한다.
- 에뮬레이션 이벤트를 실행 순서대로 늘어놓은 실행 흐름과, 행위에서 뽑은 IOC 목록을 만든다.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .rules import (
    C2, COLLECTION, CREDENTIAL, DISCOVERY, EVASION, EXECUTION, IMPACT, INJECTION, PAYLOAD, PERSISTENCE, PRIVILEGE,
)

if TYPE_CHECKING:
    from .analyzer import PEReport

FILESYSTEM = "파일 시스템"
REGISTRY = "레지스트리"
CRYPTO = "암호화 / 인코딩"
LINKING = "동적 API 로딩"
OTHER = "기타"

CATEGORY_ORDER = [PAYLOAD, INJECTION, PERSISTENCE, C2, EXECUTION, FILESYSTEM, REGISTRY, PRIVILEGE, CREDENTIAL,
                  EVASION, DISCOVERY, COLLECTION, IMPACT, CRYPTO, LINKING, OTHER]

SRC_EMU = "에뮬레이션"
SRC_RULE = "규칙"
SRC_CAPA = "capa"
SRC_FLOSS = "FLOSS"
SRC_STRING = "문자열"
SRC_STATIC = "정적 복원"


@dataclass
class Evidence:
    text: str
    source: str
    confirmed: bool  # 에뮬레이션(또는 실제 복원)으로 확인된 사실


@dataclass
class Behavior:
    category: str
    title: str
    severity: int  # 1 정보, 2 주의, 3 높음
    attack: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def confirmed(self) -> bool:
        return any(e.confirmed for e in self.evidence)


@dataclass
class TimelineStep:
    seq: int
    category: str
    text: str


@dataclass
class Ioc:
    kind: str  # URL / 도메인 / IP / User-Agent / 뮤텍스 / 파일 / 레지스트리 / 명령줄
    value: str
    source: str
    confirmed: bool


@dataclass
class BehaviorReport:
    behaviors: list[Behavior] = field(default_factory=list)
    timeline: list[TimelineStep] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    emulated: bool = False

    def by_category(self) -> list[tuple[str, list[Behavior]]]:
        groups: dict[str, list[Behavior]] = {}
        for b in self.behaviors:
            groups.setdefault(b.category, []).append(b)
        order = {c: i for i, c in enumerate(CATEGORY_ORDER)}
        out = sorted(groups.items(), key=lambda kv: (order.get(kv[0], 99), kv[0]))
        for _, items in out:
            items.sort(key=lambda b: (not b.confirmed, -b.severity, b.title))
        return out

    def summary(self) -> str:
        confirmed = [c for c, items in self.by_category() if any(b.confirmed for b in items)]
        static = [c for c, items in self.by_category() if not any(b.confirmed for b in items)
                  and any(b.severity >= 2 for b in items)]
        parts = []
        if confirmed:
            parts.append("실제 확인: " + ", ".join(confirmed))
        if static:
            parts.append("정적으로만 보임: " + ", ".join(static))
        if not self.emulated:
            parts.append("에뮬레이션을 실행하면 실제 동작으로 확인합니다")
        return " · ".join(parts) or "눈에 띄는 행위가 없습니다"


class _Builder:
    def __init__(self):
        self.items: OrderedDict[tuple[str, str], Behavior] = OrderedDict()
        self.timeline: list[TimelineStep] = []
        self.iocs: OrderedDict[tuple[str, str], Ioc] = OrderedDict()

    def add(self, category: str, title: str, severity: int, text: str, source: str, confirmed: bool,
            attack: str | list[str] = (), seq: int | None = None) -> None:
        b = self.items.get((category, title))
        if b is None:
            b = self.items[(category, title)] = Behavior(category, title, severity)
        b.severity = max(b.severity, severity)
        for a in ([attack] if isinstance(attack, str) else attack):
            if a and a not in b.attack:
                b.attack.append(a)
        if text and not any(e.text == text and e.source == source for e in b.evidence) and len(b.evidence) < 40:
            b.evidence.append(Evidence(text, source, confirmed))
        if seq is not None and confirmed and severity >= 2:
            self.timeline.append(TimelineStep(seq, category, f"{title}: {text}" if text else title))

    def ioc(self, kind: str, value: str, source: str, confirmed: bool) -> None:
        value = value.strip()
        if not value or len(value) > 500:
            return
        key = (kind, value.lower())
        old = self.iocs.get(key)
        if old is None:
            self.iocs[key] = Ioc(kind, value, source, confirmed)
        elif confirmed and not old.confirmed:
            old.confirmed, old.source = True, source


def build(r: PEReport) -> BehaviorReport:
    b = _Builder()
    emu = r.emulation
    if emu is not None:
        _from_emulation(b, emu)
    _from_payload_scan(b, r)
    _from_rules(b, r)
    _from_capa(b, r)
    _iocs_from_strings(b, r)
    timeline = sorted(b.timeline, key=lambda t: t.seq)
    dedup: list[TimelineStep] = []
    for t in timeline:
        title = t.text.split(":", 1)[0]
        if dedup and dedup[-1].category == t.category and dedup[-1].text.split(":", 1)[0] == title:
            if len(t.text) > len(dedup[-1].text):  # 같은 행위가 연달아 나오면 정보가 많은 쪽만 남긴다
                dedup[-1] = t
            continue
        dedup.append(t)
    return BehaviorReport(_merge_static_into_confirmed(list(b.items.values())), dedup[:80], list(b.iocs.values()),
                          emu is not None)


def _merge_static_into_confirmed(items: list[Behavior]) -> list[Behavior]:
    """같은 분류·같은 ATT&CK 기법의 확인된 항목이 있으면, 정적으로만 보인 항목을 그 근거로 합친다."""
    confirmed = [x for x in items if x.confirmed]
    out = []
    for x in items:
        if not x.confirmed:
            target = next((c for c in confirmed if c.category == x.category and set(c.attack) & set(x.attack)), None)
            if target is not None:
                for e in x.evidence:
                    if len(target.evidence) < 40:
                        target.evidence.append(Evidence(f"[{x.title}] {e.text}", e.source, False))
                target.severity = max(target.severity, x.severity)
                continue
        out.append(x)
    return out


# --------------------------------------------------------------------------- #
# 에뮬레이션
# --------------------------------------------------------------------------- #
_PERSIST_KEYS = [
    (r"\\CurrentVersion\\Run(Once|OnceEx|Services|ServicesOnce)?(\\|$)", "레지스트리 Run 키로 자동 실행 등록", "T1547.001"),
    (r"\\Winlogon(\\|$)", "Winlogon(Shell/Userinit)으로 자동 실행", "T1547.004"),
    (r"\\CurrentControlSet\\Services\\", "서비스 등록", "T1543.003"),
    (r"Image File Execution Options", "IFEO 디버거 하이재킹", "T1546.012"),
    (r"\\Windows NT\\CurrentVersion\\Windows(\\|$)|AppInit_DLLs", "AppInit_DLLs 등록", "T1546.010"),
    (r"\\shell\\open\\command", "파일 연결(shell\\open\\command) 변경", "T1546.001"),
    (r"\\Explorer\\(User )?Shell Folders", "시작 폴더 경로 변경", "T1547.001"),
    (r"\\Active Setup\\Installed Components", "Active Setup 등록", "T1547.014"),
]
_EVASION_KEYS = [
    (r"Windows Defender|\\Policies\\Microsoft\\Windows Defender", "Windows Defender 설정 변경", "T1562.001"),
    (r"DisableTaskMgr|DisableRegistryTools|EnableLUA|ConsentPromptBehaviorAdmin", "보안 정책 변경", "T1562.001"),
]
_DISCOVERY_VALUES = re.compile(r"MachineGuid|ProductName|ProductId|ComputerName|InstallDate|SystemBiosVersion|"
                               r"ProcessorNameString|DigitalProductId", re.I)
_CREDENTIAL_PATHS = re.compile(r"Login Data|Cookies|Web Data|logins\.json|key[34]\.db|wallet|\\Ethereum\\|"
                               r"\\Exodus\\|Local State|\\FileZilla\\|\\\.ssh\\", re.I)
_STARTUP_PATH = re.compile(r"\\Start Menu\\Programs\\Startup\\|\\Startup\\", re.I)
_SCRIPT_EXT = re.compile(r"\.(bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk)$", re.I)
_LOLBINS = re.compile(r"\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|schtasks|wmic|bitsadmin|"
                      r"certutil|reg|sc|net|vssadmin|bcdedit|wevtutil)(\.exe)?\b", re.I)


def _text(data: bytes, limit: int = 200) -> str:
    if not data:
        return ""
    if len(data) >= 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00":
        try:
            s = data.decode("utf-16-le", errors="replace")
        except Exception:
            s = ""
    else:
        s = data.decode("latin-1")
    s = s.rstrip("\x00")
    if s and sum(ch.isprintable() for ch in s) >= 0.9 * len(s):
        return s[:limit]
    return data[:32].hex(" ") + (" ..." if len(data) > 32 else "")


def _host_of(url: str) -> str:
    try:
        return urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return ""


def _host_kind(host: str) -> str:
    return "IP" if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) else "도메인"


def _args(call) -> list[str]:
    return [a.strip() for a in call.args.split(", ")] if call.args else []


def _from_emulation(b: _Builder, emu) -> None:
    dropped = {p.key.removeprefix("드롭 파일 ").lower(): p.size for p in emu.payloads if p.key.startswith("드롭 파일")}
    for e in emu.events:
        if e.kind == "file_write" and e.target.lower() in dropped:
            e.size = dropped[e.target.lower()]  # 이벤트 크기는 첫 쓰기 기준일 수 있어 최종 파일 크기로 바꾼다
        _emu_event(b, e)
    _emu_calls(b, emu.calls)
    for p in emu.payloads:
        if p.key.startswith("드롭 파일"):
            continue  # 파일 쓰기 이벤트에서 다룸
        if p.kind == "pe":
            b.add(PAYLOAD, "메모리에서 숨겨진 PE 복호화", 3, f"{p.description} @0x{p.offset:X} ({p.key})", SRC_EMU, True,
                  "T1140", seq=10**9)
        elif p.kind == "code":
            b.add(PAYLOAD, "할당한 메모리에서 코드 실행 (셸코드)", 3, f"@0x{p.offset:X} {p.size:,}바이트 ({p.key})",
                  SRC_EMU, True, "T1620", seq=10**9)
        elif "복호화" in p.key:
            b.add(PAYLOAD, "실행 중 데이터 복호화", 2, f"{p.description} ({p.key})", SRC_EMU, True, "T1140")


def _emu_event(b: _Builder, e) -> None:
    k, target, detail, seq = e.kind, e.target, e.detail, e.seq
    if k in ("reg_create_key", "reg_write_value", "reg_delete_value", "reg_delete_key"):
        full = f"{target}\\{detail}" if detail else target
        shown = full + (f" = {_text(e.data)}" if e.data else "")
        hit = False
        for pattern, title, attack in _PERSIST_KEYS:
            if re.search(pattern, target, re.I):
                if k != "reg_write_value":
                    continue  # 키를 열거나 만든 것만으로는 등록이 아니다. 값을 써야 등록이다
                b.add(PERSISTENCE, title, 3, shown, SRC_EMU, True, attack, seq)
                b.ioc("레지스트리", full, SRC_EMU, True)
                hit = True
        for pattern, title, attack in _EVASION_KEYS:
            if re.search(pattern, full, re.I):
                b.add(EVASION, title, 3, shown, SRC_EMU, True, attack, seq)
                hit = True
        if not hit and k != "reg_create_key":
            verb = {"reg_write_value": "레지스트리 값 쓰기", "reg_delete_value": "레지스트리 값 삭제",
                    "reg_delete_key": "레지스트리 키 삭제"}[k]
            b.add(REGISTRY, verb, 1, shown, SRC_EMU, True, "T1112")
    elif k == "reg_read_value":
        if _DISCOVERY_VALUES.search(detail or "") or _DISCOVERY_VALUES.search(target):
            b.add(DISCOVERY, "레지스트리에서 시스템 식별 정보 조회", 2, f"{target}\\{detail}", SRC_EMU, True, "T1082", seq)
    elif k in ("file_create", "file_write"):
        if _STARTUP_PATH.search(target):
            b.add(PERSISTENCE, "시작프로그램 폴더에 파일 생성", 3, target, SRC_EMU, True, "T1547.001", seq)
        if k == "file_write":
            if e.data[:2] == b"MZ":
                b.add(FILESYSTEM, "실행 파일(PE) 드롭", 3, f"{target} ({e.size:,}바이트)", SRC_EMU, True, "T1105", seq)
                b.ioc("파일", target, SRC_EMU, True)
            elif _SCRIPT_EXT.search(target):
                b.add(FILESYSTEM, "스크립트 파일 드롭", 3, f"{target}: {_text(e.data, 120)}", SRC_EMU, True, "T1059",
                      seq)
                b.ioc("파일", target, SRC_EMU, True)
            else:
                b.add(FILESYSTEM, "파일 쓰기", 1, f"{target} ({e.size:,}바이트)", SRC_EMU, True)
    elif k in ("file_open", "file_read"):
        if _CREDENTIAL_PATHS.search(target):
            b.add(CREDENTIAL, "브라우저·지갑 등 자격 증명 파일 접근", 3, target, SRC_EMU, True, "T1555.003", seq)
    elif k == "file_delete":
        b.add(FILESYSTEM, "파일 삭제", 1, target, SRC_EMU, True, "T1070.004")
    elif k == "net_dns":
        b.add(C2, "도메인 이름 조회", 2, target, SRC_EMU, True, "T1071", seq)
        b.ioc(_host_kind(target), target, SRC_EMU, True)
    elif k == "net_http":
        first = detail.splitlines()[0] if detail else ""
        b.add(C2, "HTTP(S) 통신", 3, f"{target} {first}".strip(), SRC_EMU, True, "T1071.001", seq)
        host = _host_of(target)
        if host:
            b.ioc(_host_kind(host), host, SRC_EMU, True)
        for line in detail.splitlines():
            if line.lower().startswith("user-agent:"):
                b.ioc("User-Agent", line.split(":", 1)[1], SRC_EMU, True)
    elif k == "net_traffic":
        b.add(C2, "소켓 통신", 3, f"{target} {detail}".strip(), SRC_EMU, True, "T1095", seq)
        host = target.rsplit(":", 1)[0]
        if host:
            b.ioc(_host_kind(host), host, SRC_EMU, True)
    elif k == "process_create":
        cmd = detail or target
        if _LOLBINS.search(cmd):
            b.add(EXECUTION, "명령 해석기 / 시스템 도구 실행", 3, cmd, SRC_EMU, True, "T1059", seq)
        else:
            b.add(EXECUTION, "새 프로세스 실행", 2, cmd, SRC_EMU, True, "T1106", seq)
        if re.search(r"\bschtasks\b", cmd, re.I):
            b.add(PERSISTENCE, "예약 작업 등록", 3, cmd, SRC_EMU, True, "T1053.005", seq)
        if re.search(r"vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled", cmd, re.I):
            b.add(IMPACT, "복구 수단 삭제 (섀도 복사본 등)", 3, cmd, SRC_EMU, True, "T1490", seq)
        b.ioc("명령줄", cmd, SRC_EMU, True)
    elif k == "thread_inject":
        b.add(INJECTION, "다른 프로세스에 원격 스레드 생성", 3, f"{target} ({detail})", SRC_EMU, True, "T1055", seq)
    elif k == "mem_write":
        b.add(INJECTION, "다른 프로세스 메모리에 쓰기", 3, f"{target} {detail} ({e.size:,}바이트)", SRC_EMU, True, "T1055",
              seq)
    elif k == "mem_protect":
        b.add(PAYLOAD, "메모리를 실행 가능하게 변경", 2, f"{target} {detail}", SRC_EMU, True, "T1055", seq)
    elif k == "module_load":
        b.add(LINKING, "DLL 동적 로드", 1, target, SRC_EMU, True, "T1129")


# API 이름(접미사 A/W 제외, 소문자) → (분류, 항목, 심각도, ATT&CK)
_API_BEHAVIOR = {
    "isdebuggerpresent": (EVASION, "디버거 탐지", 2, "T1622"),
    "checkremotedebuggerpresent": (EVASION, "디버거 탐지", 2, "T1622"),
    "ntqueryinformationprocess": (EVASION, "디버거 탐지", 2, "T1622"),
    "outputdebugstring": (EVASION, "디버거 탐지", 1, "T1622"),
    "getcomputername": (DISCOVERY, "시스템 정보 수집", 2, "T1082"),
    "getusername": (DISCOVERY, "사용자 정보 수집", 2, "T1033"),
    "getadaptersinfo": (DISCOVERY, "네트워크 설정 수집", 2, "T1016"),
    "getadaptersaddresses": (DISCOVERY, "네트워크 설정 수집", 2, "T1016"),
    "getvolumeinformation": (DISCOVERY, "시스템 정보 수집", 2, "T1082"),
    "getnativesysteminfo": (DISCOVERY, "시스템 정보 수집", 1, "T1082"),
    "rtlgetversion": (DISCOVERY, "시스템 정보 수집", 1, "T1082"),
    "getkeyboardlayoutlist": (DISCOVERY, "키보드 언어 확인 (지역 제한)", 2, "T1614.001"),
    "getuserdefaultuilanguage": (DISCOVERY, "시스템 언어 확인", 1, "T1614.001"),
    "createtoolhelp32snapshot": (DISCOVERY, "프로세스 목록 조회", 2, "T1057"),
    "process32first": (DISCOVERY, "프로세스 목록 조회", 2, "T1057"),
    "enumprocesses": (DISCOVERY, "프로세스 목록 조회", 2, "T1057"),
    "adjusttokenprivileges": (PRIVILEGE, "토큰 권한 조정", 2, "T1134"),
    "urldownloadtofile": (C2, "파일 다운로드", 3, "T1105"),
    "internetopenurl": (C2, "HTTP(S) 통신", 3, "T1071.001"),
    "internetconnect": (C2, "HTTP(S) 통신", 3, "T1071.001"),
    "httpopenrequest": (C2, "HTTP(S) 통신", 3, "T1071.001"),
    "winhttpconnect": (C2, "HTTP(S) 통신", 3, "T1071.001"),
    "winhttpopenrequest": (C2, "HTTP(S) 통신", 3, "T1071.001"),
    "setwindowshookex": (COLLECTION, "키보드/마우스 후킹", 3, "T1056.001"),
    "getasynckeystate": (COLLECTION, "키 입력 상태 읽기 (키로깅)", 2, "T1056.001"),
    "bitblt": (COLLECTION, "화면 캡처", 2, "T1113"),
    "getclipboarddata": (COLLECTION, "클립보드 읽기", 2, "T1115"),
    "cryptencrypt": (CRYPTO, "Windows 암호화 API로 암·복호화", 2, "T1027"),
    "cryptdecrypt": (CRYPTO, "Windows 암호화 API로 암·복호화", 2, "T1140"),
    "bcryptencrypt": (CRYPTO, "Windows 암호화 API로 암·복호화", 2, "T1027"),
    "bcryptdecrypt": (CRYPTO, "Windows 암호화 API로 암·복호화", 2, "T1140"),
    "createservice": (PERSISTENCE, "서비스 생성", 3, "T1543.003"),
    "ntunmapviewofsection": (INJECTION, "프로세스 할로잉", 3, "T1055.012"),
    "zwunmapviewofsection": (INJECTION, "프로세스 할로잉", 3, "T1055.012"),
    "setthreadcontext": (INJECTION, "프로세스 할로잉", 3, "T1055.012"),
    "queueuserapc": (INJECTION, "APC 인젝션", 3, "T1055.004"),
    "writeprocessmemory": (INJECTION, "다른 프로세스 메모리에 쓰기", 3, "T1055"),
    "createremotethread": (INJECTION, "다른 프로세스에 원격 스레드 생성", 3, "T1055"),
    "deletefile": (FILESYSTEM, "파일 삭제", 1, "T1070.004"),
}


def _api_key(name: str) -> str:
    fn = name.rsplit(".", 1)[-1]
    low = fn.lower()
    if low.endswith(("a", "w")) and low[:-1] in _API_BEHAVIOR:
        return low[:-1]
    if low.endswith("exa") or low.endswith("exw"):
        low2 = low[:-3]
        if low2 in _API_BEHAVIOR:
            return low2
    if low.endswith("ex") and low[:-2] in _API_BEHAVIOR:
        return low[:-2]
    return low


def _emu_calls(b: _Builder, calls) -> None:
    resolved: list[str] = []
    for c in calls:
        fn = c.name.rsplit(".", 1)[-1]
        low = fn.lower()
        args = _args(c)
        shown = f"{fn}({c.args[:160]})"
        if low in ("createmutexa", "createmutexw", "createmutexexa", "createmutexexw", "openmutexa", "openmutexw"):
            name = args[2] if low.startswith("createmutex") and not low.startswith("createmutexex") and len(args) > 2 \
                else args[1] if len(args) > 1 else ""
            if name and not name.startswith("0x"):
                b.add(OTHER, "뮤텍스 생성 (중복 실행 방지 / 감염 표식)", 2, name, SRC_EMU, True, "", c.seq)
                b.ioc("뮤텍스", name, SRC_EMU, True)
            continue
        if low in ("sleep", "sleepex") and args:
            try:
                ms = int(args[0], 0)
            except ValueError:
                ms = 0
            if ms >= 30000:
                b.add(EVASION, "장시간 대기 (샌드박스 회피)", 2, f"Sleep({ms / 1000:.0f}초)", SRC_EMU, True, "T1497.003",
                      c.seq)
            continue
        if low == "virtualalloc" and "EXECUTE" in c.args.upper():
            b.add(PAYLOAD, "실행 가능한 메모리 할당", 2, shown, SRC_EMU, True, "T1055", c.seq)
            continue
        if low in ("internetopena", "internetopenw", "winhttpopen") and args and not args[0].startswith("0x"):
            b.ioc("User-Agent", args[0], SRC_EMU, True)
        if low == "getprocaddress" and len(args) > 1 and not args[1].startswith("0x"):
            resolved.append(args[1])
            continue
        key = _api_key(fn)
        info = _API_BEHAVIOR.get(key)
        if info is None:
            continue
        category, title, sev, attack = info
        if key == "setwindowshookex" and args and "KEYBOARD" not in args[0].upper() and args[0] not in ("0xd", "13"):
            category, title, sev = COLLECTION, "윈도우 메시지 후킹", 2
        b.add(category, title, sev, shown, SRC_EMU, True, attack, c.seq)
        for a in args:
            if re.match(r"https?://", a, re.I):
                b.ioc("URL", a, SRC_EMU, True)
                host = _host_of(a)
                if host:
                    b.ioc(_host_kind(host), host, SRC_EMU, True)
    if resolved:
        uniq = list(OrderedDict.fromkeys(resolved))
        sev = 2 if len(uniq) >= 10 else 1
        b.add(LINKING, f"GetProcAddress로 API 동적 해석 ({len(uniq)}개)", sev, ", ".join(uniq[:60]), SRC_EMU, True,
              "T1106")


# --------------------------------------------------------------------------- #
# 정적 분석
# --------------------------------------------------------------------------- #
def _from_payload_scan(b: _Builder, r: PEReport) -> None:
    scan = r.payload_scan
    if r.origin:
        b.add(PAYLOAD, "인코딩된 상태로 저장되어 있던 PE", 3, r.origin, SRC_STATIC, True, "T1027")
    if scan is None:
        return
    for p in scan.payloads:
        if p.method == "XOR":
            b.add(PAYLOAD, "XOR로 숨긴 PE", 3, f"{p.description} @0x{p.offset:X}, {p.key}", SRC_STATIC, True, "T1027")
    for g in scan.regions:
        if g.suspicious:
            b.add(PAYLOAD, "암호화된 것으로 보이는 데이터 블롭", 2,
                  f"{g.location} 0x{g.offset:X}, {g.size:,}바이트, 엔트로피 {g.entropy:.2f}", "엔트로피", False, "T1027")


def _from_rules(b: _Builder, r: PEReport) -> None:
    for c in r.capabilities:
        text = "; ".join(e.text for e in c.evidence[:6])
        b.add(c.category, c.name, c.severity, text, SRC_RULE, False, c.attack)


def capa_category(namespace: str) -> str:
    n = namespace.lower()
    table = [
        ("anti-analysis", EVASION),
        ("collection", COLLECTION),
        ("communication", C2),
        ("data-manipulation/encryption", CRYPTO),
        ("data-manipulation/encoding", CRYPTO),
        ("data-manipulation/hashing", CRYPTO),
        ("data-manipulation/compression", CRYPTO),
        ("data-manipulation/obfuscation", CRYPTO),
        ("host-interaction/process/inject", INJECTION),
        ("host-interaction/process/list", DISCOVERY),
        ("host-interaction/process/create", EXECUTION),
        ("host-interaction/process/terminate", EXECUTION),
        ("host-interaction/process", EXECUTION),
        ("host-interaction/thread", EXECUTION),
        ("host-interaction/file-system", FILESYSTEM),
        ("host-interaction/registry", REGISTRY),
        ("host-interaction/service", PERSISTENCE),
        ("host-interaction/os", DISCOVERY),
        ("host-interaction/hardware", DISCOVERY),
        ("host-interaction/network", DISCOVERY),
        ("host-interaction/session", DISCOVERY),
        ("host-interaction/environment-variable", DISCOVERY),
        ("host-interaction/gui", COLLECTION),
        ("host-interaction/clipboard", COLLECTION),
        ("host-interaction/mutex", OTHER),
        ("targeting", DISCOVERY),
        ("impact", IMPACT),
        ("load-code", PAYLOAD),
        ("persistence", PERSISTENCE),
        ("linking", LINKING),
    ]
    for prefix, cat in table:
        if n.startswith(prefix):
            return cat
    return OTHER


def _from_capa(b: _Builder, r: PEReport) -> None:
    if r.capa is None:
        return
    for rule in r.capa.rules:
        locs = ", ".join(m.location for m in rule.matches[:5])
        text = f"{rule.namespace} — {locs}" if locs else rule.namespace
        b.add(capa_category(rule.namespace), rule.name, rule.severity, text, SRC_CAPA, False, rule.attack)


_IOC_KINDS = {"url": "URL", "ip": "IP", "domain": "도메인", "useragent": "User-Agent", "email": "이메일"}


def _iocs_from_strings(b: _Builder, r: PEReport) -> None:
    if r.floss is not None:
        from .strings import classify

        for s in r.floss.strings:
            if s.kind == "language":
                continue
            kind = _IOC_KINDS.get(classify(s.value))
            if kind:
                b.ioc(kind, s.value, f"{SRC_FLOSS} {s.kind}", False)
    for s in r.strings:
        kind = _IOC_KINDS.get(s.category)
        if kind:
            b.ioc(kind, s.value, SRC_STRING, False)

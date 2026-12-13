"""문자열 추출 (ASCII / UTF-16LE) 및 IOC 분류."""
from __future__ import annotations

import re
from dataclasses import dataclass

MIN_LENGTH = 5
MAX_STRINGS = 100_000
MAX_LENGTH = 2_000  # 이보다 긴 문자열은 잘라서 보관

_ASCII_RE = re.compile(rb"[\x20-\x7e\t]{%d,}" % MIN_LENGTH)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % MIN_LENGTH)

# 분류 이름 → 표시용 한글 이름
CATEGORY_LABELS = {
    "url": "URL",
    "ip": "IP 주소",
    "email": "이메일",
    "registry": "레지스트리",
    "path": "파일 경로",
    "useragent": "User-Agent",
    "suspicious": "의심 키워드",
    "domain": "도메인",
    "base64": "Base64",
}

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_TLDS = (
    "com|net|org|info|biz|io|co|me|ru|su|cn|kr|jp|de|uk|fr|nl|br|in|ir|ua|pl|tk|top|xyz|online|site|club|"
    "pw|cc|ws|onion|bit|live|shop|store|tech|space|website|fun|icu|cyou|gq|ml|cf|ga"
)

# 우선순위 순서. 하나의 문자열에는 처음 맞는 분류 하나만 붙인다.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("url", re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>]{3,}")),
    ("ip", re.compile(rf"(?<![\d.]){_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET}(?![\d.])")),
    ("email", re.compile(r"(?i)\b[a-z0-9._%+-]{2,}@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,10}\b")),
    ("registry", re.compile(
        r"(?i)(?:\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\|\b(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|Classes|Policies|Wow6432Node)\\)"
    )),
    ("path", re.compile(r"(?i)(?:\b[a-z]:\\[^\s\"<>|*?]{2,}|%[a-z_]+%\\|\\\\\.\\|\\\\[a-z0-9._-]+\\[a-z0-9$._-]+)")),
    ("useragent", re.compile(r"(?i)mozilla/\d\.\d|user-agent:")),
    ("suspicious", re.compile(
        r"(?i)\b(?:cmd(?:\.exe)?\s+/[ck]|powershell|vssadmin|wbadmin|bcdedit|wevtutil|schtasks|certutil|bitsadmin|"
        r"mshta|regsvr32|rundll32|wmic|net\s+user|net\s+localgroup|reg\s+add|taskkill|attrib\s+\+h|"
        r"frombase64string|downloadstring|downloadfile|invoke-expression|iex\s*\(|-enc(?:odedcommand)?\s|"
        r"-w(?:indowstyle)?\s+hidden|mimikatz|sekurlsa|lsass|sedebugprivilege|keylog|ransom|bitcoin|monero|"
        r"\.onion\b|tor2web|your files|decrypt|shadowcopy|disableantispyware|disablerealtimemonitoring|"
        r"sbiedll|vmware|vbox|virtualbox|qemu|sandboxie|wireshark|ollydbg|x64dbg|x32dbg|idaq|procmon|processhacker)"
    )),
    ("domain", re.compile(rf"(?i)(?<![\w.@-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS})(?![\w.-])")),
    ("base64", re.compile(r"^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])[A-Za-z0-9+/]{40,}={0,2}$")),
]


@dataclass
class ExtractedString:
    offset: int
    encoding: str  # "ascii" | "utf16"
    value: str
    category: str  # CATEGORY_LABELS의 키, 일반 문자열은 ""


def _is_noise_ip(ip: str) -> bool:
    octets = [int(o) for o in ip.split(".")]
    # 버전 번호(1.0.0.0, 6.2.9200.0 등)와 예약 주소를 걸러낸다
    return octets[0] == 0 or octets[0] >= 224 or all(o <= 10 for o in octets) or octets[1:] == [0, 0, 0]


def classify(value: str) -> str:
    for name, pattern in _PATTERNS:
        m = pattern.search(value)
        if not m:
            continue
        if name == "ip" and _is_noise_ip(m.group(0)):
            continue
        return name
    return ""


def extract_strings(data: bytes) -> tuple[list[ExtractedString], int]:
    """(문자열 목록, 잘리기 전 전체 개수)를 돌려준다. 결과는 오프셋 순."""
    found: list[ExtractedString] = []
    total = 0
    for encoding, regex, codec in (("ascii", _ASCII_RE, "ascii"), ("utf16", _UTF16_RE, "utf-16-le")):
        for m in regex.finditer(data):
            total += 1
            if len(found) >= MAX_STRINGS:
                continue
            value = m.group(0).decode(codec, errors="replace").strip()
            if len(value) < MIN_LENGTH:
                continue
            if len(value) > MAX_LENGTH:
                value = value[:MAX_LENGTH] + "…"
            found.append(ExtractedString(m.start(), encoding, value, classify(value)))
    found.sort(key=lambda s: s.offset)
    return found, total

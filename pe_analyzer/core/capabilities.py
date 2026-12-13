"""규칙(rules.py)을 Import와 문자열에 대조해 기능을 탐지한다."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .rules import RULES, Rule

if TYPE_CHECKING:
    from .analyzer import ImportedDll
    from .strings import ExtractedString

MAX_EVIDENCE_PER_FEATURE = 5


@dataclass
class Evidence:
    kind: str  # "import" | "dynamic" | "string"
    text: str


@dataclass
class CapabilityMatch:
    name: str
    category: str
    attack: str
    severity: int
    evidence: list[Evidence] = field(default_factory=list)


def _api_variants(name: str) -> tuple[str, ...]:
    low = name.lower()
    return low, low + "a", low + "w"


class _Features:
    def __init__(self, imports: list[ImportedDll], strings: list[ExtractedString], own_names: set[str]):
        self.imported: dict[str, str] = {}  # 소문자 이름 → "dll!Name"
        for dll in imports:
            for fn in dll.functions:
                if fn.name:
                    self.imported.setdefault(fn.name.lower(), f"{dll.dll}!{fn.name}")
        self.strings = strings
        # API 이름처럼 생긴 문자열(동적 로딩 대상 추정)
        # 파일이 직접 export하는 함수 이름은 자기 export 테이블의 문자열이므로 제외한다.
        self.string_tokens: dict[str, str] = {}
        own = {n.lower() for n in own_names}
        for s in strings:
            v = s.value
            if 4 <= len(v) <= 64 and v.isidentifier() and v.lower() not in own:
                self.string_tokens.setdefault(v.lower(), v)
        self._regex_cache: dict[str, list[Evidence]] = {}

    def match(self, feature: str) -> list[Evidence]:
        kind, _, arg = feature.partition(":")
        if kind == "api":
            for variant in _api_variants(arg):
                if variant in self.imported:
                    return [Evidence("import", self.imported[variant])]
            for variant in _api_variants(arg):
                if variant in self.string_tokens:
                    return [Evidence("dynamic", self.string_tokens[variant])]
            return []
        if kind == "str":
            if arg not in self._regex_cache:
                pattern = re.compile(arg, re.IGNORECASE)
                hits = []
                for s in self.strings:
                    if pattern.search(s.value):
                        where = (f"FLOSS {s.encoding[6:]}" if s.encoding.startswith("floss-")
                                 else f"0x{s.offset:X}")
                        hits.append(Evidence("string", f"{where}: {s.value[:200]}"))
                        if len(hits) >= MAX_EVIDENCE_PER_FEATURE:
                            break
                self._regex_cache[arg] = hits
            return self._regex_cache[arg]
        raise ValueError(f"알 수 없는 특징 종류: {feature}")


def _evaluate(rule: Rule, features: _Features) -> CapabilityMatch | None:
    evidence: list[Evidence] = []
    for group in rule.groups:
        group_hits = [e for feature in group for e in features.match(feature)]
        if not group_hits:
            return None
        evidence.extend(group_hits)
    # 같은 근거가 여러 그룹에서 중복되면 한 번만
    unique = list({(e.kind, e.text): e for e in evidence}.values())
    return CapabilityMatch(rule.name, rule.category, rule.attack, rule.severity, unique)


def detect(imports: list[ImportedDll], strings: list[ExtractedString],
           own_names: set[str] = frozenset()) -> list[CapabilityMatch]:
    features = _Features(imports, strings, set(own_names))
    matches = [m for rule in RULES if (m := _evaluate(rule, features))]
    matches.sort(key=lambda m: (-m.severity, m.category, m.name))
    return matches


# 위험 규칙의 일부로 쓰이지만 단독으로는 너무 흔해서 강조하지 않는 API
_COMMON_APIS = {
    "createfile", "writefile", "movefile", "movefileex", "setfileattributes", "findfirstfile", "findfirstfileex",
    "createprocess", "openprocess", "findresource", "findresourceex", "loadresource", "getforegroundwindow",
    "getwindowtext", "callnexthookex", "getkeystate", "mapvirtualkey", "tounicode", "openprocesstoken",
    "lookupprivilegevalue", "openthread", "readprocessmemory",
}


def suspicious_api_index(min_severity: int = 2) -> dict[str, tuple[str, int]]:
    """Imports 탭 강조용: API 이름(소문자, A/W 변형 포함) → (분류, 심각도)."""
    index: dict[str, tuple[str, int]] = {}
    for rule in RULES:
        if rule.severity < min_severity:
            continue
        for group in rule.groups:
            for feature in group:
                if feature.startswith("api:") and feature[4:].lower() not in _COMMON_APIS:
                    for variant in _api_variants(feature[4:]):
                        if index.get(variant, ("", 0))[1] < rule.severity:
                            index[variant] = (rule.category, rule.severity)
    return index

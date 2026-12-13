"""탐지 결과를 종합한 휴리스틱 위험도 점수 (0~100).

판정이 아니라 '얼마나 먼저 들여다볼 가치가 있는가'를 나타내는 우선순위 지표다.
정상 프로그램도 점수가 높을 수 있고, 악성코드도 낮게 나올 수 있다.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .analyzer import PEReport

SEVERITY_POINTS = {3: 18, 2: 7, 1: 1}
SEVERITY_CAP = {3: 60, 2: 35, 1: 8}
LEVELS = [(70, "위험"), (45, "의심"), (20, "주의"), (0, "낮음")]


@dataclass
class RiskFactor:
    points: int
    reason: str


@dataclass
class RiskAssessment:
    score: int
    level: str
    factors: list[RiskFactor] = field(default_factory=list)


def assess(r: PEReport) -> RiskAssessment:
    factors: list[RiskFactor] = []

    for sev in (3, 2, 1):
        caps = [c for c in r.capabilities if c.severity == sev]
        if caps:
            points = min(len(caps) * SEVERITY_POINTS[sev], SEVERITY_CAP[sev])
            label = {3: "높음", 2: "주의", 1: "정보"}[sev]
            names = ", ".join(c.name for c in caps[:4]) + (" 외" if len(caps) > 4 else "")
            factors.append(RiskFactor(points, f"심각도 '{label}' 기능 {len(caps)}개: {names}"))

    kinds = {p.kind for p in r.packers}
    if "protector" in kinds:
        names = ", ".join(p.name for p in r.packers if p.kind == "protector")
        factors.append(RiskFactor(15, f"프로텍터/난독화 도구 사용: {names}"))
    if "packer" in kinds:
        names = ", ".join(p.name for p in r.packers if p.kind == "packer")
        factors.append(RiskFactor(12, f"패커 사용: {names}"))
    heur = [p for p in r.packers if p.kind == "heuristic"]
    if heur:
        factors.append(RiskFactor(min(6 * len(heur), 18), f"패킹/난독화 정황 {len(heur)}건: "
                                  + ", ".join(p.name for p in heur)))
    if "embedded" in kinds and "installer" not in kinds:
        factors.append(RiskFactor(8, "파일 안에 다른 PE가 내장됨 (드로퍼 정황)"))

    if any("W" in s.flags and "X" in s.flags for s in r.sections):
        factors.append(RiskFactor(6, "쓰기+실행(W+X) 섹션 존재"))
    if r.entry_point and r.entry_section is None:
        factors.append(RiskFactor(8, "엔트리 포인트가 섹션 밖에 있음"))

    if r.capa is not None:
        for sev, each, cap, label in ((3, 8, 24, "높음"), (2, 3, 12, "주의")):
            rules = [x for x in r.capa.rules if x.severity == sev]
            if rules:
                names = ", ".join(x.name for x in rules[:3]) + (" 외" if len(rules) > 3 else "")
                factors.append(RiskFactor(min(len(rules) * each, cap), f"capa '{label}' 규칙 {len(rules)}개: {names}"))
    if r.floss is not None:
        hidden = [s for s in r.floss.strings if s.kind in ("decoded", "stack", "tight")]
        if any(s.kind == "decoded" for s in hidden):
            n = sum(1 for s in hidden if s.kind == "decoded")
            factors.append(RiskFactor(4, f"FLOSS: 런타임에 디코딩되는 문자열 {n}개"))
        from .strings import classify  # 순환 import 방지

        hidden_iocs = [s.value for s in hidden if classify(s.value) in ("url", "ip", "domain", "suspicious", "registry")]
        if hidden_iocs:
            factors.append(RiskFactor(8, f"난독화된 문자열에서 IOC/의심 문자열 발견: {hidden_iocs[0][:60]}"))

    _payload_factors(r, factors)

    br = getattr(r, "behavior", None)
    if br is not None and br.emulated:
        # 페이로드 복호화는 위의 _payload_factors에서 이미 반영했으므로 뺀다
        seen = [b for b in br.behaviors if b.severity >= 3 and b.category != "페이로드 처리"
                and any(e.confirmed and e.source == "에뮬레이션" for e in b.evidence)]
        if seen:
            cats = list(dict.fromkeys(b.category for b in seen))
            factors.append(RiskFactor(min(10 * len(cats), 40),
                                      f"에뮬레이션에서 실제 확인된 위험 행위: {', '.join(cats)}"))

    iocs = {s.category for s in r.strings if s.category in ("url", "ip", "domain")}
    if iocs:
        factors.append(RiskFactor(4, "네트워크 IOC(URL/IP/도메인) 문자열 포함"))

    sig = r.signature
    if sig is not None and sig.is_valid:
        kind = "카탈로그" if sig.signature_type == "Catalog" else "내장"
        factors.append(RiskFactor(-40, f"유효한 {kind} 서명: {sig.signer} (발급자 {sig.issuer})"))
    elif sig is not None and sig.status in ("HashMismatch", "NotTrusted"):
        factors.append(RiskFactor(15, f"서명 검증 실패 ({sig.status}) — 변조되었거나 신뢰할 수 없는 인증서"))
    elif r.has_signature and (sig is None or sig.status == "검증 불가"):
        factors.append(RiskFactor(-5, "내장 서명 있음 (검증하지 못함)"))
    if r.version_info.get("CompanyName") and r.pdb_path and not heur and "packer" not in kinds:
        factors.append(RiskFactor(-5, "버전 정보와 PDB 경로가 있는 일반적인 빌드"))

    score = max(0, min(100, sum(f.points for f in factors)))
    level = next(name for threshold, name in LEVELS if score >= threshold)
    factors.sort(key=lambda f: -f.points)
    return RiskAssessment(score, level, factors)


def _payload_factors(r: PEReport, factors: list[RiskFactor]) -> None:
    """숨겨진 페이로드 관련 판단 (엔트로피 블롭 + 암호 알고리즘 연관, 복원 성공)."""
    if r.origin:
        factors.append(RiskFactor(25, f"인코딩된 상태로 저장되어 있던 PE ({r.origin})"))
    scan = r.payload_scan
    if scan is None:
        return
    pes = [p for p in scan.payloads if p.kind == "pe"]
    if pes:
        methods = ", ".join(sorted({p.method for p in pes}))
        factors.append(RiskFactor(40, f"숨겨진 PE 페이로드 {len(pes)}개 복원 ({methods})"))
    code = [p for p in scan.payloads if p.kind == "code"]
    if code:
        factors.append(RiskFactor(30, f"에뮬레이션 중 직접 할당한 메모리에서 코드 실행 {len(code)}곳 (셸코드 정황)"))

    blobs = [g for g in scan.regions if g.suspicious and g.location not in ("오버레이", "?")]
    if not blobs:
        return
    big = max(blobs, key=lambda g: g.size)
    where = f"섹션 '{big.location}'" if not big.note else f"{big.location} — {big.note}"
    factors.append(RiskFactor(10, f"{where} 안에 고엔트로피 블롭 {big.size:,}바이트 (엔트로피 {big.entropy:.2f})"))

    crypto = []
    if r.capa is not None:
        crypto += [x.name for x in r.capa.rules if "encryption" in x.namespace]
    crypto += [c.name for c in r.capabilities if c.name == "암호화 API 사용"]
    if crypto:
        factors.append(RiskFactor(15, f"암호 알고리즘({crypto[0]}) + 암호화된 블롭 → 암호화된 페이로드 정황"))

"""외부 분석 도구(Mandiant capa / FLOSS) 관리와 실행.

두 도구 모두 공식 GitHub 릴리스의 단독 실행 파일(규칙·시그니처 내장)을 사용한다.
실행 파일은 tools/ 폴더 또는 PATH에서 찾고, 없으면 download_tool()로 받는다.
결과는 각 도구의 JSON 출력(-j)을 파싱한다.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
else:
    APP_DIR = Path(__file__).resolve().parents[2]
TOOLS_DIR = APP_DIR / "tools"


@dataclass(frozen=True)
class ToolSpec:
    key: str
    title: str
    repo: str
    exe: str
    args: tuple[str, ...]  # 대상 파일 경로 앞에 붙는 인자


TOOLS = {
    "capa": ToolSpec("capa", "capa", "mandiant/capa", "capa.exe", ("-j",)),
    # 정적 문자열은 내장 문자열 탭과 겹치므로 제외하고, 난독화 해제 결과만 받는다
    "floss": ToolSpec("floss", "FLOSS", "mandiant/flare-floss", "floss.exe", ("-j", "--no", "static", "--")),
}


class ToolError(Exception):
    pass


class Cancelled(ToolError):
    pass


# --------------------------------------------------------------------------- #
# 찾기 / 설치
# --------------------------------------------------------------------------- #
def find_tool(key: str) -> Path | None:
    spec = TOOLS[key]
    local = TOOLS_DIR / spec.exe
    if local.is_file():
        return local
    found = shutil.which(spec.exe)
    return Path(found) if found else None


def tool_version(path: Path) -> str:
    try:
        out = subprocess.run([str(path), "--version"], capture_output=True, timeout=60,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return (out.stdout or out.stderr).decode("utf-8", errors="replace").strip().splitlines()[-1]
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return ""


def _latest_windows_asset(repo: str) -> tuple[str, str, int]:
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "pe-analyzer"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        release = json.load(resp)
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if name.endswith("-windows.zip"):
            return release.get("tag_name", ""), asset["browser_download_url"], int(asset.get("size") or 0)
    raise ToolError(f"{repo} 최신 릴리스에 Windows용 파일이 없습니다.")


def download_tool(key: str, progress: Callable[[int, int], None] | None = None,
                  cancel: threading.Event | None = None) -> Path:
    """공식 GitHub 릴리스에서 Windows용 zip을 받아 실행 파일만 tools/에 풀어 놓는다."""
    spec = TOOLS[key]
    tag, url, size = _latest_windows_asset(spec.repo)
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp_zip = tempfile.mkstemp(suffix=".zip", dir=TOOLS_DIR)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "pe-analyzer"})
        with urllib.request.urlopen(req, timeout=60) as resp, os.fdopen(fd, "wb") as out:
            total = int(resp.headers.get("Content-Length") or size)
            done = 0
            while chunk := resp.read(256 * 1024):
                if cancel is not None and cancel.is_set():
                    raise Cancelled("취소됨")
                out.write(chunk)
                done += len(chunk)
                if progress:
                    progress(done, total)
        with zipfile.ZipFile(tmp_zip) as zf:
            member = next((n for n in zf.namelist() if Path(n).name.lower() == spec.exe), None)
            if member is None:
                raise ToolError(f"{url} 안에 {spec.exe}가 없습니다.")
            target = TOOLS_DIR / spec.exe
            with zf.open(member) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
        (TOOLS_DIR / f"{spec.key}.version").write_text(tag, encoding="utf-8")
        return target
    finally:
        try:
            os.remove(tmp_zip)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# 실행
# --------------------------------------------------------------------------- #
def _kill_tree(proc: subprocess.Popen) -> None:
    """공식 빌드는 PyInstaller onefile이라 실제 작업은 자식 프로세스가 한다. 트리 전체를 종료한다."""
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    proc.kill()
    proc.wait()


def run_tool(key: str, target: str, *, on_log: Callable[[str], None] | None = None,
             cancel: threading.Event | None = None) -> dict:
    """도구를 실행해 JSON 결과를 dict로 돌려준다. 진행 로그(stderr)는 on_log로 흘려보낸다."""
    exe = find_tool(key)
    if exe is None:
        raise ToolError(f"{TOOLS[key].title} 실행 파일이 없습니다. 먼저 설치하세요.")
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1", TERM="dumb")
    proc = subprocess.Popen(
        [str(exe), *TOOLS[key].args, os.path.abspath(target)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    stdout_chunks: list[bytes] = []

    def pump_stdout():
        for chunk in iter(lambda: proc.stdout.read(65536), b""):
            stdout_chunks.append(chunk)

    def pump_stderr():
        # 진행 표시줄(tqdm 등)은 '\r'로 같은 줄을 갱신하므로 '\r'과 '\n' 모두에서 끊는다
        buffer = b""
        for chunk in iter(lambda: proc.stderr.read1(4096), b""):
            parts = re.split(rb"[\r\n]+", buffer + chunk)
            buffer = parts.pop()
            if on_log:
                for part in parts:
                    text = part.decode("utf-8", errors="replace").strip()
                    if text:
                        on_log(text)
        if on_log and buffer.strip():
            on_log(buffer.decode("utf-8", errors="replace").strip())

    threads = [threading.Thread(target=pump_stdout, daemon=True), threading.Thread(target=pump_stderr, daemon=True)]
    for t in threads:
        t.start()
    while proc.poll() is None:
        if cancel is not None and cancel.wait(0.2):
            _kill_tree(proc)
            raise Cancelled("취소됨")
    for t in threads:
        t.join(timeout=5)

    raw = b"".join(stdout_chunks).decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 or not raw:
        raise ToolError(f"{TOOLS[key].title} 실행 실패 (종료 코드 {proc.returncode}). 로그를 확인하세요.")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ToolError(f"{TOOLS[key].title} 출력(JSON)을 해석할 수 없습니다: {exc}") from exc


# --------------------------------------------------------------------------- #
# 결과 파싱
# --------------------------------------------------------------------------- #
MAX_FEATURES_PER_MATCH = 8
MAX_MATCHES_PER_RULE = 20
MAX_FLOSS_STRINGS = 20_000

# capa namespace → 심각도 (부분 문자열, 위에서부터 먼저 맞는 것)
_CAPA_SEVERITY = [
    ("malware-family", 3), ("inject", 3), ("encryption", 2), ("impact/", 3), ("credential", 3), ("ransom", 3),
    ("anti-analysis", 2), ("persistence", 2), ("keylog", 2), ("communication/c2", 2), ("shellcode", 2),
    ("privilege", 2), ("defense-evasion", 2), ("spy", 2), ("collection/screenshot", 2),
]


def capa_severity(namespace: str) -> int:
    ns = namespace.lower()
    return next((sev for key, sev in _CAPA_SEVERITY if key in ns), 1)


@dataclass
class CapaMatch:
    location: str
    features: list[str]


@dataclass
class CapaRule:
    name: str
    namespace: str
    severity: int
    attack: list[str]
    mbc: list[str]
    scope: str
    match_count: int
    matches: list[CapaMatch]


@dataclass
class CapaResult:
    version: str
    format: str
    arch: str
    rules: list[CapaRule]


@dataclass
class FlossString:
    kind: str  # decoded / stack / tight / language
    value: str
    encoding: str
    location: str  # 함수 또는 디코딩된 주소
    routine: str  # 디코딩 루틴 주소 (decoded만)


@dataclass
class FlossResult:
    version: str
    language: str
    seconds: float
    strings: list[FlossString]
    total: int


def _address(addr: object) -> str:
    if isinstance(addr, dict):
        value = addr.get("value")
        if isinstance(value, int):
            return f"0x{value:X}"
        if isinstance(value, list):  # 프로세스/스레드 등 복합 주소
            return "/".join(f"0x{v:X}" if isinstance(v, int) else str(v) for v in value)
        return str(addr.get("type", ""))
    if isinstance(addr, int):
        return f"0x{addr:X}"
    return str(addr or "")


def _feature_text(feature: dict) -> str:
    kind = feature.get("type", "?")
    value = feature.get(kind, feature.get("value", ""))
    if isinstance(value, int):
        value = f"0x{value:X}"
    text = f"{kind}: {value}" if value != "" else kind
    if feature.get("description"):
        text += f" = {feature['description']}"
    return text


def _matched_features(node: dict, out: list[str]) -> None:
    if not node.get("success"):
        return
    inner = node.get("node", {})
    if inner.get("type") == "feature":
        text = _feature_text(inner.get("feature", {}))
        captures = list(node.get("captures") or {})
        if captures:  # regex 등은 실제로 매치된 문자열을 함께 보여준다
            text += " → " + ", ".join(repr(c)[:120] for c in captures[:3])
        if text not in out:
            out.append(text)
    for child in node.get("children", []):
        _matched_features(child, out)


def parse_capa(doc: dict) -> CapaResult:
    meta = doc.get("meta", {})
    analysis = meta.get("analysis", {})
    rules: list[CapaRule] = []
    for name, rule in doc.get("rules", {}).items():
        rmeta = rule.get("meta", {})
        namespace = rmeta.get("namespace") or ""
        if rmeta.get("lib") or namespace.startswith("internal"):
            continue
        attack = [f"{a.get('tactic', '')}::{a.get('technique', '')}"
                  + (f"::{a['subtechnique']}" if a.get("subtechnique") else "") + f" [{a.get('id', '')}]"
                  for a in rmeta.get("attack", [])]
        mbc = [f"{m.get('objective', '')}::{m.get('behavior', '')}"
               + (f"::{m['method']}" if m.get("method") else "") + f" [{m.get('id', '')}]"
               for m in rmeta.get("mbc", [])]
        raw_matches = rule.get("matches", [])
        matches = []
        for addr, node in raw_matches[:MAX_MATCHES_PER_RULE]:
            feats: list[str] = []
            _matched_features(node, feats)
            matches.append(CapaMatch(_address(addr), feats[:MAX_FEATURES_PER_MATCH]))
        scopes = rmeta.get("scopes", {})
        rules.append(CapaRule(
            name=rmeta.get("name", name), namespace=namespace, severity=capa_severity(namespace),
            attack=attack, mbc=mbc, scope=scopes.get("static") or scopes.get("dynamic") or "",
            match_count=len(raw_matches), matches=matches,
        ))
    rules.sort(key=lambda r: (-r.severity, r.namespace, r.name))
    return CapaResult(meta.get("version", ""), analysis.get("format", ""), analysis.get("arch", ""), rules)


def parse_floss(doc: dict) -> FlossResult:
    meta = doc.get("metadata", {})
    groups = doc.get("strings", {})
    out: list[FlossString] = []
    total = 0
    for kind, key in (("decoded", "decoded_strings"), ("stack", "stack_strings"),
                      ("tight", "tight_strings"), ("language", "language_strings")):
        for item in groups.get(key, []) or []:
            total += 1
            if len(out) >= MAX_FLOSS_STRINGS:
                continue
            if kind == "decoded":
                location, routine = _address(item.get("address")), _address(item.get("decoding_routine"))
            elif kind == "language":
                location, routine = _address(item.get("offset")), ""
            else:
                location, routine = _address(item.get("function")), ""
            out.append(FlossString(kind, str(item.get("string", "")), str(item.get("encoding", "")),
                                   location, routine))
    runtime = meta.get("runtime", {}) or {}
    language = meta.get("language", "") or ""
    return FlossResult(meta.get("version", ""), "" if language == "unknown" else language,
                       float(runtime.get("total") or 0), out, total)

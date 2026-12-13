"""Authenticode 서명 검증 (Windows 전용).

파일에 내장된 서명뿐 아니라 Windows 카탈로그 서명까지 확인하기 위해
PowerShell의 Get-AuthenticodeSignature를 사용한다. 경로는 환경 변수로 넘겨
명령줄 인용/주입 문제를 피한다.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass

TIMEOUT_SECONDS = 20

_PS_SCRIPT = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$s=Get-AuthenticodeSignature -LiteralPath $env:PEA_TARGET;"
    "[pscustomobject]@{Status=[string]$s.Status;Type=[string]$s.SignatureType;"
    "Subject=$s.SignerCertificate.Subject;Issuer=$s.SignerCertificate.Issuer;"
    "NotAfter=if($s.SignerCertificate){$s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd')};"
    "Message=$s.StatusMessage}|ConvertTo-Json -Compress"
)


@dataclass
class SignatureInfo:
    status: str  # Valid, NotSigned, HashMismatch, NotTrusted, UnknownError, ... / "검증 불가"
    signature_type: str  # Authenticode(내장) / Catalog / ""
    signer: str
    issuer: str
    not_after: str
    message: str

    @property
    def is_valid(self) -> bool:
        return self.status == "Valid"


def _common_name(subject: str | None) -> str:
    if not subject:
        return ""
    for part in subject.split(","):
        key, _, value = part.strip().partition("=")
        if key == "CN":
            return value.strip('"')
    return subject


def verify(path: str) -> SignatureInfo:
    if sys.platform != "win32":
        return SignatureInfo("검증 불가", "", "", "", "", "Windows에서만 지원")
    env = dict(os.environ, PEA_TARGET=os.path.abspath(path))
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _PS_SCRIPT],
            capture_output=True, env=env, timeout=TIMEOUT_SECONDS,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        data = json.loads(proc.stdout.decode("utf-8-sig", errors="replace").strip() or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return SignatureInfo("검증 불가", "", "", "", "", f"{type(exc).__name__}: {exc}")
    return SignatureInfo(
        status=data.get("Status") or "검증 불가",
        signature_type=data.get("Type") or "",
        signer=_common_name(data.get("Subject")),
        issuer=_common_name(data.get("Issuer")),
        not_after=data.get("NotAfter") or "",
        message=data.get("Message") or "",
    )

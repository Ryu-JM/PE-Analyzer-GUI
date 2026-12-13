"""탐지 기능 테스트.  실행: .venv\\Scripts\\python -m unittest discover tests"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe_analyzer.core.analyzer import NotPEError, analyze_file  # noqa: E402
from pe_analyzer.core.strings import classify  # noqa: E402
from sample_builder import build_pe32  # noqa: E402


def _analyze(data: bytes):
    fd, path = tempfile.mkstemp(suffix=".exe")
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
        return analyze_file(path, check_signature=False)
    finally:
        os.remove(path)


class StringClassificationTest(unittest.TestCase):
    def test_iocs(self):
        cases = {
            "http://evil.example.com/gate.php": "url",
            "connect to 185.220.101.4 now": "ip",
            "attacker@mail.ru": "email",
            r"Software\Microsoft\Windows\CurrentVersion\Run": "registry",
            r"C:\Users\Public\payload.dll": "path",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)": "useragent",
            "vssadmin delete shadows /all /quiet": "suspicious",
            "update.badsite.xyz": "domain",
            "TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAA": "base64",
            "Hello world": "",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(classify(text), expected)

    def test_version_numbers_are_not_ips(self):
        self.assertEqual(classify("6.0.0.0"), "")
        self.assertEqual(classify("1.2.3.4.5"), "")


class DetectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.malicious = _analyze(build_pe32(
            {
                "kernel32.dll": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                 "IsDebuggerPresent", "LoadLibraryA", "GetProcAddress"],
                "advapi32.dll": ["RegSetValueExA", "AdjustTokenPrivileges", "OpenProcessToken"],
                "ws2_32.dll": ["WSAStartup", "connect", "send"],
            },
            [
                "vssadmin.exe delete shadows /all /quiet",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "http://185.220.101.4/gate.php",
                "Your files have been encrypted! Pay in bitcoin",
                "powershell -nop -w hidden -enc SQBFAFgA",
                "SeDebugPrivilege",
                "CryptEncrypt",  # 동적 로딩 대상 API 이름
            ],
            section_names=("UPX0", "UPX1"),
            wx_text=True,
        ))
        cls.benign = _analyze(build_pe32({"kernel32.dll": ["ExitProcess", "GetStdHandle", "WriteFile"]},
                                         ["Hello, world"]))

    def names(self, report):
        return {c.name for c in report.capabilities}

    def test_basic_parse(self):
        r = self.malicious
        self.assertFalse(r.is_pe_plus)
        self.assertEqual(r.machine, "I386")
        self.assertEqual(len(r.imports), 3)

    def test_injection_and_impact_rules(self):
        names = self.names(self.malicious)
        for expected in ("원격 프로세스에 메모리 할당 및 쓰기", "원격 스레드 생성", "볼륨 섀도 복사본 / 백업 삭제",
                         "Run 레지스트리 키 등록", "랜섬 노트 / 결제 관련 문자열", "인코딩 / 숨김 PowerShell 실행",
                         "토큰 권한 조정", "SeDebugPrivilege 요청", "소켓 통신", "디버거 탐지"):
            self.assertIn(expected, names)

    def test_dynamic_api_evidence(self):
        crypto = next(c for c in self.malicious.capabilities if c.name == "암호화 API 사용")
        self.assertEqual(crypto.evidence[0].kind, "dynamic")

    def test_packer_and_risk(self):
        packer_names = {p.name for p in self.malicious.packers}
        self.assertIn("UPX", packer_names)
        self.assertIn("자기 수정 코드 정황", packer_names)
        self.assertEqual(self.malicious.risk.level, "위험")

    def test_benign_is_low(self):
        self.assertEqual(self.benign.risk.level, "낮음")
        self.assertFalse([c for c in self.benign.capabilities if c.severity >= 2])

    def test_installer_signature_only_in_overlay(self):
        body = _analyze(build_pe32({"kernel32.dll": ["ExitProcess"]}, ["NullsoftInst"]))
        self.assertNotIn("NSIS", {p.name for p in body.packers})
        overlay = _analyze(build_pe32({"kernel32.dll": ["ExitProcess"]}, overlay=b"\xef\xbe\xad\xdeNullsoftInst"))
        self.assertIn("NSIS", {p.name for p in overlay.packers})

    def test_not_pe(self):
        fd, path = tempfile.mkstemp()
        os.write(fd, b"just text")
        os.close(fd)
        try:
            with self.assertRaises(NotPEError):
                analyze_file(path, check_signature=False)
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()

"""숨겨진 페이로드 탐지 테스트: 암호화/XOR로 숨긴 PE를 무해한 테스트 파일로 재현한다."""
from __future__ import annotations

import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe_analyzer.core import payloads  # noqa: E402
from pe_analyzer.core.analyzer import EncodedPEError, analyze_bytes  # noqa: E402
from pe_analyzer.core.ciphers import xor_bytes  # noqa: E402
from sample_builder import build_pe32  # noqa: E402

RNG = random.Random(1234)


def _rand(n: int) -> bytes:
    return bytes(RNG.getrandbits(8) for _ in range(n))


def _inner_pe() -> bytes:
    """페이로드로 숨길 PE. 텍스트를 넣어 크기를 키운다 (평문은 엔트로피가 낮음)."""
    filler = (b"payload configuration block " * 800)[:20000]
    return build_pe32({"kernel32.dll": ["ExitProcess"]}, ["inner payload"], data_section=filler, is_dll=True)


def _normal_data(n: int) -> bytes:
    """일반 프로그램의 .data처럼 보이는 내용: 문자열, 0, 작은 정수들."""
    chunk = b"Settings\x00\x00\x00\x00" + (12345).to_bytes(4, "little") + bytes(16) + b"user32.dll\x00\x00"
    return (chunk * (n // len(chunk) + 1))[:n]


def _analyze(blob: bytes):
    return analyze_bytes(blob, "sample.dll")


class XorTest(unittest.TestCase):
    def test_whole_file_xor_encoded(self):
        inner = _inner_pe()
        key = b"\x13\x37\xc0\xde\x42\x99\x01\xfe\x7a\x55\x0f\xf0\x11\x22\x33\x44"
        with self.assertRaises(EncodedPEError) as ctx:
            _analyze(xor_bytes(inner, key))
        payload = ctx.exception.payload
        self.assertIn(key.hex(), payload.key)
        self.assertEqual(payload.data, inner[:len(payload.data)])
        self.assertIn("DLL", payload.description)

    def test_single_byte_xor(self):
        inner = _inner_pe()
        with self.assertRaises(EncodedPEError) as ctx:
            _analyze(xor_bytes(inner, b"\xAA"))
        self.assertIn("1바이트 키 aa", ctx.exception.payload.key)

    def test_embedded_xor_pe(self):
        inner = _inner_pe()
        key = b"K3y!x0R"
        data = _normal_data(3000) + xor_bytes(inner, key) + _normal_data(500)
        report = _analyze(build_pe32({"kernel32.dll": ["ExitProcess"]}, data_section=data, is_dll=True))
        found = [p for p in report.payload_scan.payloads if p.method == "XOR"]
        self.assertEqual(len(found), 1)
        self.assertIn(key.hex(), found[0].key)
        self.assertEqual(found[0].data[:len(inner)], inner)


class EncryptedBlobTest(unittest.TestCase):
    def test_blob_detected_as_suspicious_region(self):
        # 스트림 암호로 암호화한 것과 같은 무작위 바이트 블롭
        ct = xor_bytes(_inner_pe(), _rand(len(_inner_pe())))
        data = _normal_data(4000) + ct + _normal_data(2000)
        report = _analyze(build_pe32({"kernel32.dll": ["ExitProcess"]}, data_section=data, is_dll=True))
        regions = [g for g in report.payload_scan.regions if g.suspicious]
        self.assertEqual(len(regions), 1)
        self.assertEqual(regions[0].location, ".data")
        self.assertLess(abs(regions[0].size - len(ct)), 1024)
        reasons = " ".join(f.reason for f in report.risk.factors)
        self.assertIn("고엔트로피 블롭", reasons)


if __name__ == "__main__":
    unittest.main()

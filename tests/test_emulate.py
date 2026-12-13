"""에뮬레이션 언패킹 테스트.

손으로 조립한 x86 코드로 '스택 문자열 키 + 변형된 복호화 루프'를 쓰는 무해한 DLL을 만들고,
에뮬레이터가 샘플 자신의 코드로 복호화한 PE를 메모리에서 찾아내는지 확인한다.
암호문을 푸는 코드만 있고 풀린 PE는 실행하지 않는다.
"""
from __future__ import annotations

import os
import random
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pe_analyzer.core import emulate  # noqa: E402
from pe_analyzer.core.analyzer import analyze_bytes  # noqa: E402
from sample_builder import build_pe32  # noqa: E402

RNG = random.Random(99)
KEY = bytes(RNG.getrandbits(8) for _ in range(16))
PREFIX = b"normal data " * 100


def _inner_pe() -> bytes:
    filler = (b"payload configuration block " * 800)[:20000]
    return build_pe32({"kernel32.dll": ["ExitProcess"]}, ["inner payload"], data_section=filler, is_dll=True)


INNER = _inner_pe()


def _encrypt(plain: bytes) -> bytes:
    """표준이 아닌 변형 암호: c = ((p + i) & 0xFF) ^ key[i % 16]"""
    return bytes(((p + i) & 0xFF) ^ KEY[i % 16] for i, p in enumerate(plain))


CT = _encrypt(INNER)


def _decrypt_routine(layout: dict, *, in_place: bool, stdcall_args: int) -> bytes:
    """키를 스택에 push로 조립(스택 문자열)하고, .data의 암호문을 복호화한다.
    in_place=False면 VirtualAlloc으로 받은 버퍼에, True면 .data 제자리에 쓴다."""
    size = len(CT)
    src = layout["data"] + len(PREFIX)
    c = b""
    for i in reversed(range(0, 16, 4)):
        c += b"\x68" + KEY[i:i + 4]  # push imm32
    c += b"\x89\xE3"  # mov ebx, esp
    if in_place:
        c += b"\xBF" + struct.pack("<I", src)  # mov edi, src
    else:
        c += b"\x6A\x40\x68" + struct.pack("<I", 0x3000) + b"\x68" + struct.pack("<I", size) + b"\x6A\x00"
        c += b"\xFF\x15" + struct.pack("<I", layout["iat"]["VirtualAlloc"])  # call [VirtualAlloc]
        c += b"\x89\xC7"  # mov edi, eax
    c += b"\xBE" + struct.pack("<I", src)  # mov esi, src
    c += b"\x31\xC9"  # xor ecx, ecx
    loop = len(c)
    c += b"\x8A\x04\x0E"  # mov al, [esi+ecx]
    c += b"\x89\xCA\x83\xE2\x0F"  # mov edx, ecx / and edx, 15
    c += b"\x32\x04\x13"  # xor al, [ebx+edx]
    c += b"\x28\xC8"  # sub al, cl
    c += b"\x88\x04\x0F"  # mov [edi+ecx], al
    c += b"\x41"  # inc ecx
    c += b"\x81\xF9" + struct.pack("<I", size)  # cmp ecx, size
    c += b"\x72" + bytes([(loop - (len(c) + 2)) & 0xFF])  # jb loop
    c += b"\x83\xC4\x10"  # add esp, 16
    c += b"\xB8\x01\x00\x00\x00"  # mov eax, 1
    c += b"\xC2" + struct.pack("<H", 4 * stdcall_args)  # ret n
    return c


def _sample(*, in_place: bool = False, in_export: bool = False) -> bytes:
    data = PREFIX + CT + PREFIX
    if not in_export:
        code = lambda lay: _decrypt_routine(lay, in_place=in_place, stdcall_args=3)  # noqa: E731
        return build_pe32({"kernel32.dll": ["VirtualAlloc"]}, data_section=data, is_dll=True, code=code)
    # DllMain은 아무것도 안 하고(ret 0xC), export 'Start'가 복호화한다
    dllmain = b"\xB8\x01\x00\x00\x00\xC2\x0C\x00"
    code = lambda lay: dllmain + _decrypt_routine(lay, in_place=in_place, stdcall_args=0)  # noqa: E731
    return build_pe32({"kernel32.dll": ["VirtualAlloc"]}, data_section=data, is_dll=True, code=code,
                      exports={"Start": len(dllmain)})


def _pes(result):
    return [p for p in result.payloads if p.kind == "pe"]


class EmulationTest(unittest.TestCase):
    def test_ciphertext_hides_pe_statically(self):
        report = analyze_bytes(_sample(), "sample.dll")
        self.assertFalse(report.payload_scan.payloads)
        self.assertNotIn(b"payload configuration block", _sample())

    def test_stack_key_custom_cipher_into_virtualalloc(self):
        r = emulate.run_emulation(_sample(), timeout=30)
        pes = _pes(r)
        self.assertEqual(len(pes), 1, r.payloads)
        self.assertEqual(pes[0].data, INNER)
        self.assertIn("VirtualAlloc", pes[0].key)
        self.assertTrue(any(c.name.endswith("VirtualAlloc") for c in r.calls))

    def test_in_place_decrypt_in_data_section(self):
        r = emulate.run_emulation(_sample(in_place=True), timeout=30)
        pes = _pes(r)
        self.assertEqual(len(pes), 1, r.payloads)
        self.assertEqual(pes[0].data, INNER)
        self.assertIn(".data", pes[0].key)

    def test_decrypt_only_in_export(self):
        pe = _sample(in_export=True)
        self.assertFalse(_pes(emulate.run_emulation(pe, entry=emulate.ENTRY_MAIN, timeout=30)))
        self.assertEqual(_pes(emulate.run_emulation(pe, entry=emulate.ENTRY_ALL, timeout=30))[0].data, INNER)
        self.assertEqual(_pes(emulate.run_emulation(pe, entry="Start", timeout=30))[0].data, INNER)

    def test_sideloading_name_collision(self):
        # 사이드로딩 악성 DLL처럼 시스템 DLL 이름(version.dll)이어도 에뮬레이션이 자기 자신에 갇히지 않아야 한다
        r = emulate.run_emulation(_sample(), filename="version.dll", timeout=30)
        self.assertEqual(_pes(r)[0].data, INNER)

    def test_subprocess_runner(self):
        r = emulate.emulate(_sample(), timeout=30)
        self.assertEqual(_pes(r)[0].data, INNER)
        self.assertIn("PE 1개", r.summary())

    def test_mapped_layout_restored(self):
        import pefile

        mapped = pefile.PE(data=INNER).get_memory_mapped_image()
        out, was_mapped = emulate._to_file_layout(mapped + bytes(0x1000))
        self.assertTrue(was_mapped)
        self.assertEqual(out, INNER)
        out, was_mapped = emulate._to_file_layout(INNER + bytes(0x1000))
        self.assertFalse(was_mapped)
        self.assertEqual(out, INNER)

    def test_benign_dll_has_no_payload(self):
        pe = build_pe32({"kernel32.dll": ["ExitProcess"]}, data_section=PREFIX * 4, is_dll=True)
        r = emulate.run_emulation(pe, timeout=30)
        self.assertFalse([p for p in r.payloads if p.kind in ("pe", "code")])


if __name__ == "__main__":
    unittest.main()

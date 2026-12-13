"""테스트용 PE32 파일 생성기.

기본 코드는 'ret' 한 바이트뿐인 무해한 파일이다. 원하는 Import, 문자열,
섹션 이름을 넣어 탐지 규칙이 반응하는지 확인하는 용도로 쓴다.
code를 주면 그 함수가 만든 x86 기계어를 .text에 넣는다 (에뮬레이션 테스트용).
"""
from __future__ import annotations

import struct
from typing import Callable

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
IMAGE_BASE = 0x400000


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def build_pe32(imports: dict[str, list[str]], strings: list[str] = (), *,
               section_names: tuple[str, str] = (".text", ".rdata"), wx_text: bool = False,
               overlay: bytes = b"", data_section: bytes = b"", is_dll: bool = False,
               code: Callable[[dict], bytes] | None = None, exports: dict[str, int] | None = None) -> bytes:
    """code(layout) -> 기계어. layout = {"iat": {함수명: VA}, "data": .data 섹션 VA}
    exports = {이름: .text 안의 오프셋}"""
    text_rva, rdata_rva = 0x1000, 0x2000

    # ---- .rdata: Import 디렉터리 + 문자열 ----
    dlls = list(imports.items())
    idt_size = 20 * (len(dlls) + 1)
    blob = bytearray(idt_size)
    descriptors = []
    iat_va: dict[str, int] = {}
    for dll, funcs in dlls:
        names_rva = []
        for fn in funcs:
            if len(blob) % 2:
                blob += b"\x00"
            names_rva.append(rdata_rva + len(blob))
            blob += struct.pack("<H", 0) + fn.encode() + b"\x00"
        if len(blob) % 4:
            blob += b"\x00" * (4 - len(blob) % 4)
        ilt = rdata_rva + len(blob)
        blob += b"".join(struct.pack("<I", r) for r in names_rva) + b"\x00" * 4
        iat = rdata_rva + len(blob)
        iat_va.update({fn: IMAGE_BASE + iat + 4 * i for i, fn in enumerate(funcs)})
        blob += b"".join(struct.pack("<I", r) for r in names_rva) + b"\x00" * 4
        dll_name = rdata_rva + len(blob)
        blob += dll.encode() + b"\x00"
        descriptors.append((ilt, dll_name, iat))
    for i, (ilt, name, iat) in enumerate(descriptors):
        struct.pack_into("<IIIII", blob, i * 20, ilt, 0, 0, name, iat)
    for s in strings:
        blob += b"\x00" + s.encode("utf-8") + b"\x00"
    export_dir = None
    if exports:
        while len(blob) % 4:
            blob += b"\x00"
        names = sorted(exports)
        edir = rdata_rva + len(blob)
        funcs_rva = edir + 40
        names_rva = funcs_rva + 4 * len(names)
        ords_rva = names_rva + 4 * len(names)
        strs_rva = ords_rva + 2 * len(names)
        dll_name_rva = strs_rva
        strs = b"sample.dll\x00"
        name_ptrs = []
        for n in names:
            name_ptrs.append(strs_rva + len(strs))
            strs += n.encode() + b"\x00"
        blob += struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_name_rva, 1, len(names), len(names),
                            funcs_rva, names_rva, ords_rva)
        blob += b"".join(struct.pack("<I", text_rva + exports[n]) for n in names)
        blob += b"".join(struct.pack("<I", r) for r in name_ptrs)
        blob += b"".join(struct.pack("<H", i) for i in range(len(names)))
        blob += strs
        export_dir = (edir, rdata_rva + len(blob) - edir)
    rdata_vsize = len(blob)
    rdata_raw = bytes(blob) + b"\x00" * (_align(len(blob), FILE_ALIGN) - len(blob))

    data_rva = rdata_rva + _align(rdata_vsize, SECT_ALIGN)
    text = code({"iat": iat_va, "data": IMAGE_BASE + data_rva}) if code else b"\xC3"  # 기본: ret
    assert len(text) <= SECT_ALIGN
    text_raw = text + b"\x00" * (_align(len(text), FILE_ALIGN) - len(text))

    # ---- 헤더 ----
    dos = bytearray(bytes.fromhex("4d5a90000300000004000000ffff0000b800000000000000400000000000000000")
                    + bytes(0x3C - 0x21) + b"\x80\x00\x00\x00")
    dos += (bytes.fromhex("0e1fba0e00b409cd21b8014ccd21") + b"This program cannot be run in DOS mode.\r\r\n$"
            + bytes(7))
    data_raw = data_section + b"\x00" * (_align(len(data_section), FILE_ALIGN) - len(data_section))
    nsections = 3 if data_section else 2
    chars = 0x0102 | (0x2000 if is_dll else 0)
    file_header = struct.pack("<HHIIIHH", 0x14C, nsections, 0x5F000000, 0, 0, 0xE0, chars)
    size_of_image = data_rva + (_align(len(data_section), SECT_ALIGN) if data_section else 0)
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0, len(text_raw), len(rdata_raw), 0, text_rva, text_rva, rdata_rva, IMAGE_BASE,
        SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0, size_of_image, FILE_ALIGN, 0, 2, 0x8140,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    data_dirs = bytearray(16 * 8)
    struct.pack_into("<II", data_dirs, 8, rdata_rva, idt_size)  # IMPORT
    if export_dir:
        struct.pack_into("<II", data_dirs, 0, *export_dir)  # EXPORT
    text_chars = 0x60000020 | (0x80000000 if wx_text else 0)
    sections = b""
    table = [
        (section_names[0], text_rva, len(text), FILE_ALIGN, len(text_raw), text_chars),
        (section_names[1], rdata_rva, rdata_vsize, FILE_ALIGN + len(text_raw), len(rdata_raw), 0x40000040),
    ]
    if data_section:
        table.append((".data", data_rva, len(data_section), FILE_ALIGN + len(text_raw) + len(rdata_raw),
                      len(data_raw), 0xC0000040))
    for name, rva, vsize, raw_off, raw_size, sec_chars in table:
        sections += struct.pack("<8sIIIIIIHHI", name.encode()[:8], vsize, rva, raw_size, raw_off, 0, 0, 0, 0,
                                sec_chars)

    headers = bytes(dos) + b"PE\x00\x00" + file_header + opt + bytes(data_dirs) + sections
    headers += b"\x00" * (FILE_ALIGN - len(headers))
    return headers + text_raw + rdata_raw + data_raw + overlay

"""Build tiny, inert PE32+ files for tests.

The produced executables contain a single ``ret`` instruction as code. Their
import table and data section are filled with whatever names and strings a test
needs, so the static analyzers can be exercised without any real malware.
"""

from __future__ import annotations

import os
import struct

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
IMAGE_BASE = 0x140000000


def _align(x: int, a: int) -> int:
    return (x + a - 1) // a * a


def _build_imports(imports: dict[str, list[str]], rva: int) -> tuple[bytes, int, int, int, int]:
    """Return (blob, import_dir_rva, import_dir_size, iat_rva, iat_size)."""
    dlls = list(imports)
    n = len(dlls)
    desc_size = (n + 1) * 20
    # layout: descriptors | ILTs | IATs | hint/name table | dll names
    ilt_sizes = [(len(imports[d]) + 1) * 8 for d in dlls]
    ilt_off = desc_size
    iat_off = ilt_off + sum(ilt_sizes)
    hn_off = iat_off + sum(ilt_sizes)
    hint_names: list[bytes] = []
    hn_rvas: dict[tuple[str, str], int] = {}
    cur = hn_off
    for d in dlls:
        for fn in imports[d]:
            entry = struct.pack("<H", 0) + fn.encode() + b"\x00"
            if len(entry) % 2:
                entry += b"\x00"
            hn_rvas[(d, fn)] = rva + cur
            hint_names.append(entry)
            cur += len(entry)
    name_rvas: dict[str, int] = {}
    names: list[bytes] = []
    for d in dlls:
        name_rvas[d] = rva + cur
        b = d.encode() + b"\x00"
        names.append(b)
        cur += len(b)
    blob = bytearray(cur)
    ilt_cur, iat_cur = ilt_off, iat_off
    for i, d in enumerate(dlls):
        struct.pack_into("<IIIII", blob, i * 20, rva + ilt_cur, 0, 0, name_rvas[d], rva + iat_cur)
        for fn in imports[d]:
            struct.pack_into("<Q", blob, ilt_cur, hn_rvas[(d, fn)])
            struct.pack_into("<Q", blob, iat_cur, hn_rvas[(d, fn)])
            ilt_cur += 8
            iat_cur += 8
        ilt_cur += 8
        iat_cur += 8
    pos = hn_off
    for entry in hint_names:
        blob[pos : pos + len(entry)] = entry
        pos += len(entry)
    for b in names:
        blob[pos : pos + len(b)] = b
        pos += len(b)
    return bytes(blob), rva, desc_size, rva + iat_off, sum(ilt_sizes)


def build_pe(
    imports: dict[str, list[str]] | None = None,
    strings: list[str] | None = None,
    *,
    wide_strings: list[str] | None = None,
    extra_section: tuple[str, bytes] | None = None,
    random_section_kb: int = 0,
    overlay: bytes = b"",
    gui: bool = True,
    signed: bool = False,
) -> bytes:
    """Build an inert PE32+. ``signed`` appends a placeholder WIN_CERTIFICATE (not a valid signature)."""
    imports = imports or {"kernel32.dll": ["ExitProcess"]}
    data = b"".join(s.encode() + b"\x00" for s in (strings or []))
    data += b"".join(s.encode("utf-16le") + b"\x00\x00" for s in (wide_strings or []))
    sections: list[tuple[str, bytes, int]] = []  # name, raw, characteristics
    text = b"\xc3" + b"\xcc" * 15
    sections.append((".text", text, 0x60000020))
    rdata_rva = SECT_ALIGN * 2
    imp_blob, imp_rva, imp_size, iat_rva, iat_size = _build_imports(imports, rdata_rva)
    sections.append((".rdata", imp_blob, 0x40000040))
    if data:
        sections.append((".data", data, 0xC0000040))
    if random_section_kb:
        sections.append((".qdata", os.urandom(random_section_kb * 1024), 0xE0000060))
    if extra_section:
        sections.append((extra_section[0], extra_section[1], 0xE0000060))

    headers_size = _align(0x80 + 4 + 20 + 240 + 40 * len(sections), FILE_ALIGN)
    raw_ptr = headers_size
    va = SECT_ALIGN
    table = bytearray()
    body = bytearray()
    layout = []
    for name, raw, ch in sections:
        if name == ".rdata":
            va = rdata_rva
        raw_size = _align(len(raw), FILE_ALIGN)
        vsize = max(len(raw), 1)
        table += struct.pack("<8sIIIIIIHHI", name.encode()[:8], vsize, va, raw_size, raw_ptr, 0, 0, 0, 0, ch)
        body += raw + b"\x00" * (raw_size - len(raw))
        layout.append((name, va, vsize))
        raw_ptr += raw_size
        va = _align(va + vsize, SECT_ALIGN)
    size_of_image = va

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    dos[0x40 : 0x40 + len(stub)] = stub
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0x60000000, 0, 0, 240, 0x22)
    opt = struct.pack(
        "<HBBIIIII",
        0x20B,
        14,
        0,
        FILE_ALIGN,
        FILE_ALIGN,
        0,
        SECT_ALIGN,
        SECT_ALIGN,
    )
    opt += struct.pack(
        "<QIIHHHHHHIIIIHHQQQQII",
        IMAGE_BASE,
        SECT_ALIGN,
        FILE_ALIGN,
        6,
        0,
        0,
        0,
        6,
        0,
        0,
        size_of_image,
        headers_size,
        0,
        2 if gui else 3,
        0x8160,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    dirs = [(0, 0)] * 16
    dirs[1] = (imp_rva, imp_size)
    dirs[12] = (iat_rva, iat_size)
    cert = b""
    if signed:
        payload = b"QORGAN-TEST-CERTIFICATE-PLACEHOLDER".ljust(64, b"\x00")
        cert = struct.pack("<IHH", 8 + len(payload), 0x0200, 0x0002) + payload
    opt += b"".join(struct.pack("<II", a, s) for a, s in dirs)
    assert len(opt) == 240
    body_bytes = bytes(body) + overlay
    if cert:
        cert_off = headers_size + len(body_bytes)
        opt = opt[: 112 + 4 * 8] + struct.pack("<II", cert_off, len(cert)) + opt[112 + 5 * 8 :]
    header = bytes(dos) + b"PE\x00\x00" + coff + opt + bytes(table)
    header += b"\x00" * (headers_size - len(header))
    return header + body_bytes + cert

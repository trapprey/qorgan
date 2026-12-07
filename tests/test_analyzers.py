from __future__ import annotations

import io
import zipfile

from qorgan.analyzers.filetype import identify
from qorgan.analyzers.script import decode_b64
from qorgan.testing.pebuild import build_pe
from qorgan.testing.samples import _encrypt_flag, _zip


def tags(report) -> set[str]:
    return {t for e in report.evidence for t in e.tags}


# --- file type -------------------------------------------------------------
def test_identify_by_content_not_extension():
    assert identify(build_pe(), "photo.jpg") == "pe"
    assert identify(b"%PDF-1.7\n...", "x.exe") == "pdf"
    assert identify(_zip({"a.txt": b"x"}), "a.zip") == "zip"
    assert identify(b"\x89PNG\r\n\x1a\n" + b"\0" * 20, "x") == "image"
    assert identify(b"@echo off\r\necho hi", "run.cmd") == "script_bat"


def test_double_extension_and_rlo(scan):
    r = scan(build_pe(), "invoice.pdf.exe")
    assert "deception:double_extension" in tags(r)
    r = scan(build_pe(), "photo‮gpj.exe")
    assert "deception:rlo_filename" in tags(r)


def test_exe_disguised_as_document(scan):
    assert "deception:type_mismatch" in tags(scan(build_pe(), "report.pdf"))


# --- PE --------------------------------------------------------------------
def test_pe_imports_are_tagged(scan):
    r = scan(build_pe({"crypt32.dll": ["CryptUnprotectData"], "kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory"]}), "x.exe")
    t = tags(r)
    assert {"api:dpapi_decrypt", "api:remote_alloc", "api:remote_write"} <= t
    imp = [e for e in r.evidence if e.kind == "import"]
    assert any(e.value == "crypt32.dll!CryptUnprotectData" for e in imp)


def test_pe_packer_and_entropy(scan):
    r = scan(
        build_pe({"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]}, extra_section=("UPX0", b"\0" * 16), random_section_kb=64), "p.exe"
    )
    t = tags(r)
    assert {"packer:known", "packing:high_entropy", "packing:minimal_imports"} <= t


def test_pe_signature_presence(scan):
    assert "trust:signed" in tags(scan(build_pe(signed=True), "s.exe"))
    assert "trust:signed" not in tags(scan(build_pe(), "s.exe"))


def test_malformed_pe_does_not_crash(scan):
    data = b"MZ" + b"\0" * 58 + (0x40).to_bytes(4, "little") + b"PE\0\0" + b"\xff" * 40
    r = scan(data, "broken.exe")
    assert r.status == "done"


# --- strings / indicators ---------------------------------------------------
def test_utf16_strings_found(scan):
    r = scan(build_pe(wide_strings=["Telegram Desktop\\tdata\\key_datas"]), "x.exe")
    assert "target:messenger_session" in tags(r)


def test_private_ips_and_versions_ignored(scan):
    r = scan(b"connect 192.168.1.10 and 10.0.0.5 version 1.2.3.4 ok", "x.txt")
    assert not any(e.kind == "ip" for e in r.evidence)
    r = scan(b"connect 185.215.113.66 now", "x.txt")
    assert any(e.kind == "ip" for e in r.evidence)


def test_benign_urls_ignored(scan):
    r = scan(b"see http://schemas.openxmlformats.org/x and https://www.microsoft.com/a", "x.txt")
    assert not any(e.kind == "url" for e in r.evidence)


def test_evidence_cap_per_pattern(scan):
    many = b"\n".join(f"https://evil{i}.example.ru/p".encode() for i in range(50))
    r = scan(many, "x.txt")
    urls = [e for e in r.evidence if e.kind == "url"]
    assert len(urls) == 4
    assert r.facts.get("suppressed_evidence")


# --- scripts ----------------------------------------------------------------
def test_powershell_encoded_command_is_decoded(threats, scan):
    r = scan(threats["scan_doc.ps1"].data, "scan_doc.ps1")
    decoded = [e for e in r.evidence if e.kind == "decoded"]
    assert decoded and "DownloadString" in decoded[0].value
    assert "download:cradle" in tags(r)


def test_charcode_payload_is_decoded(threats, scan):
    r = scan(threats["invoice.js"].data, "invoice.js")
    assert any("powershell" in e.value for e in r.evidence if e.kind == "decoded")


def test_decode_b64_rejects_garbage():
    assert decode_b64("////////////////////////////////") is None


# --- office / pdf ------------------------------------------------------------
def test_remote_template_detected(threats, scan):
    r = scan(threats["akt_sverki.docx"].data, "akt.docx")
    assert "doc:remote_template" in tags(r)


def test_pdf_active_content_in_compressed_stream(scan):
    import zlib

    js = zlib.compress(b"/JS (app.alert(1)) /OpenAction")
    pdf = b"%PDF-1.5\n1 0 obj<</Length 10/Filter/FlateDecode>>stream\n" + js + b"\nendstream\nendobj\n%%EOF"
    t = tags(scan(pdf, "a.pdf"))
    assert {"pdf:javascript", "pdf:auto_action"} <= t


# --- archives ------------------------------------------------------------------
def test_archive_member_is_analysed_with_prefix(scan):
    inner = build_pe({"crypt32.dll": ["CryptUnprotectData"]}, ["\\Google\\Chrome\\User Data\\Default\\Login Data"])
    r = scan(_zip({"docs/scan.exe": inner}), "docs.zip")
    ev = [e for e in r.evidence if "api:dpapi_decrypt" in e.tags]
    assert ev and ev[0].location.startswith("docs/scan.exe")


def test_encrypted_archive_with_executable(scan):
    r = scan(_encrypt_flag(_zip({"a.exe": build_pe()})), "a.zip")
    assert {"evasion:encrypted_archive", "evasion:encrypted_executable"} <= tags(r)


def test_zip_bomb_ratio_is_not_extracted(scan):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"\0" * (20 * 1024 * 1024))
    r = scan(buf.getvalue(), "bomb.zip")
    assert "archive:bomb" in tags(r)


def test_nesting_depth_is_bounded(scan):
    data = _zip({"x.txt": b"x"})
    for i in range(8):
        data = _zip({f"l{i}.zip": data})
    r = scan(data, "deep.zip")
    assert r.status == "done"
    assert len(r.facts.get("members", {})) <= 4


# --- android / yara ------------------------------------------------------------
def test_android_permissions(threats, scan):
    r = scan(threats["kaspi_cashback.apk"].data, "k.apk")
    assert {"android:sms_read", "android:accessibility", "android:overlay"} <= tags(r)
    assert "RECEIVE_SMS" in r.facts["android"]["permissions"]


def test_eicar_yara(threats, scan):
    r = scan(threats["eicar.com"].data, "eicar.com")
    assert "test:eicar" in tags(r)

"""File type identification by content (magic bytes), not by extension.

Attackers rename files (``invoice.pdf.exe``), hide extensions with the
right-to-left override character, or ship executables with document icons.
The real type comes from the bytes; a mismatch with the name is evidence.
"""

from __future__ import annotations

import io
import zipfile

from qorgan.analyzers.base import Analyzer
from qorgan.core.context import Context

LABELS = {
    "pe": "Программа Windows (PE)",
    "dotnet": "Программа Windows (.NET)",
    "elf": "Программа Linux (ELF)",
    "macho": "Программа macOS (Mach-O)",
    "zip": "ZIP-архив",
    "rar": "RAR-архив",
    "7z": "7-Zip-архив",
    "ooxml": "Документ Office",
    "ooxml_macro": "Документ Office с макросами",
    "ole": "Документ Office (старый формат)",
    "pdf": "PDF-документ",
    "apk": "Приложение Android (APK)",
    "jar": "Java-архив (JAR)",
    "lnk": "Ярлык Windows (LNK)",
    "iso": "Образ диска (ISO)",
    "script_ps": "Скрипт PowerShell",
    "script_js": "Скрипт JavaScript",
    "script_vbs": "Скрипт VBScript",
    "script_bat": "Командный файл (BAT/CMD)",
    "html": "HTML / HTA",
    "text": "Текстовый файл",
    "image": "Изображение",
    "unknown": "Неизвестный двоичный файл",
}

EXECUTABLE_TYPES = {"pe", "dotnet", "elf", "macho", "lnk", "script_ps", "script_js", "script_vbs", "script_bat", "html", "jar", "apk"}

DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "rtf", "odt"}
EXE_EXTS = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "ps1", "hta", "lnk", "msi", "dll", "cpl", "jar", "wsf"}

SCRIPT_EXT = {
    "ps1": "script_ps",
    "psm1": "script_ps",
    "js": "script_js",
    "jse": "script_js",
    "mjs": "script_js",
    "vbs": "script_vbs",
    "vbe": "script_vbs",
    "wsf": "script_vbs",
    "bat": "script_bat",
    "cmd": "script_bat",
    "hta": "html",
    "html": "html",
    "htm": "html",
    "svg": "html",
}


def _is_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in sample)
        return printable / len(sample) > 0.9


def _zip_kind(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return "zip"
    if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
        return "apk"
    if "[Content_Types].xml" in names:
        if any(n.endswith("vbaProject.bin") for n in names):
            return "ooxml_macro"
        return "ooxml"
    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
        return "jar"
    return "zip"


def _pe_kind(data: bytes) -> str:
    if len(data) < 0x40:
        return "unknown"
    off = int.from_bytes(data[0x3C:0x40], "little")
    if off <= 0 or off + 4 > len(data) or data[off : off + 4] != b"PE\x00\x00":
        return "unknown"
    # CLR runtime header is data directory 14; cheap check without full parsing
    try:
        magic = int.from_bytes(data[off + 24 : off + 26], "little")
        dd = off + 24 + (112 if magic == 0x20B else 96)
        clr = dd + 14 * 8
        if int.from_bytes(data[clr : clr + 4], "little"):
            return "dotnet"
    except (IndexError, ValueError):
        pass
    return "pe"


def identify(data: bytes, name: str = "") -> str:
    head = data[:16]
    if head.startswith(b"MZ"):
        return _pe_kind(data)
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "macho"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _zip_kind(data)
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    if head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM")):
        return "image"
    ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
    if _is_text(data):
        if ext in SCRIPT_EXT:
            return SCRIPT_EXT[ext]
        low = data[:8192].lower()
        if b"<html" in low or b"<script" in low or b"<hta:application" in low:
            return "html"
        if b"param(" in low or b"invoke-" in low or b"$env:" in low or b"write-host" in low:
            return "script_ps"
        if b"@echo off" in low:
            return "script_bat"
        if b"wscript." in low or b"createobject(" in low:
            return "script_vbs"
        return "text"
    return "unknown"


class FileTypeAnalyzer(Analyzer):
    name = "filetype"
    title = "Определение типа и проверка имени"

    def applies(self, ctx: Context) -> bool:
        return True

    def run(self, ctx: Context) -> None:
        ftype = ctx.filetype
        ctx.log("info", self.name, f"тип по содержимому: {LABELS.get(ftype, ftype)}")
        name = ctx.name
        if "‮" in name:
            ctx.evidence(
                self.name,
                "filename",
                name.replace("‮", "[RLO]"),
                location="имя файла",
                detail="В имени спрятан символ RLO, который разворачивает расширение задом наперёд",
                tags=["deception:rlo_filename"],
            )
        parts = name.lower().split(".")
        if len(parts) >= 3 and parts[-1] in EXE_EXTS and parts[-2] in DOC_EXTS:
            ctx.evidence(
                self.name,
                "filename",
                name,
                location="имя файла",
                detail=f"Двойное расширение: выглядит как .{parts[-2]}, а на деле .{parts[-1]} — при открытии запустится программа",
                tags=["deception:double_extension"],
            )
        ext = parts[-1] if len(parts) > 1 else ""
        if ftype in {"pe", "dotnet"} and ext in DOC_EXTS:
            ctx.evidence(
                self.name,
                "filename",
                name,
                location="имя файла",
                detail=f"Внутри программа Windows, а расширение .{ext} изображает документ",
                tags=["deception:type_mismatch"],
            )
        if ftype in {"pe", "dotnet"} and " " * 6 in name:
            ctx.evidence(
                self.name,
                "filename",
                name,
                location="имя файла",
                detail="Много пробелов в имени — расширение прячут за краем окна",
                tags=["deception:padded_filename"],
            )
        if ftype in EXECUTABLE_TYPES:
            ctx.evidence(
                self.name,
                "filetype",
                LABELS.get(ftype, ftype),
                location="содержимое",
                detail="Файл может выполнять код при открытии",
                tags=["type:executable", f"type:{ftype}"],
            )
        elif ftype in {"ooxml_macro"}:
            ctx.evidence(
                self.name,
                "filetype",
                LABELS[ftype],
                location="содержимое",
                detail="Документ содержит проект макросов VBA",
                tags=["type:macro_document"],
            )
        elif ftype == "iso":
            ctx.evidence(
                self.name,
                "filetype",
                LABELS[ftype],
                location="содержимое",
                detail="Образы дисков используют, чтобы обойти пометку «скачано из интернета»",
                tags=["delivery:disk_image"],
            )

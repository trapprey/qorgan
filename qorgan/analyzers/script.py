"""Scripts and shortcuts: obfuscation metrics and decoding of embedded payloads.

The analyzer decodes what attackers encode — PowerShell ``-EncodedCommand``
blobs, long Base64 literals, ``String.fromCharCode``/``Chr()`` arrays — and runs
the indicator patterns over the decoded text too. Nothing is evaluated: decoding
is pure string manipulation.
"""

from __future__ import annotations

import base64
import binascii
import re

from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.strings import extract_strings, scan_text
from qorgan.core.context import Context

ENC_CMD_RX = re.compile(r"-(?:e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)
B64_RX = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
CHARCODE_RX = re.compile(r"(?:fromCharCode\s*\(|Chr[WB]?\s*\(\s*\d+\s*\)\s*&)", re.IGNORECASE)
CHARLIST_RX = re.compile(r"fromCharCode\s*\(\s*((?:\d{2,3}\s*,\s*){8,}\d{2,3})\s*\)", re.IGNORECASE)
LNK_EXEC_RX = re.compile(
    r"(cmd(?:\.exe)?|powershell(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|"
    r"rundll32(?:\.exe)?|regsvr32(?:\.exe)?)",
    re.IGNORECASE,
)
ACTIVEX_RX = re.compile(
    r"ActiveXObject|CreateObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application|"
    r"Scripting\.FileSystemObject|MSXML2\.XMLHTTP|ADODB\.Stream)",
    re.IGNORECASE,
)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / len(text)


def decode_b64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-16le", "utf-8", "latin-1"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if _printable_ratio(text) > 0.9:
            return text
    return None


class ScriptAnalyzer(Analyzer):
    name = "script"
    title = "Скрипты, ярлыки и закодированные команды"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype.startswith("script_") or ctx.filetype in {"html", "lnk", "text"}

    def run(self, ctx: Context) -> None:
        if ctx.filetype == "lnk":
            text = "\n".join(s for _, s in extract_strings(ctx.data, 2000))
        else:
            text = ctx.data[: 8 * 1024 * 1024].decode("utf-8", "replace")
        self._obfuscation(ctx, text)
        if ctx.filetype == "lnk":
            m = LNK_EXEC_RX.search(text)
            if m:
                ctx.evidence(
                    self.name,
                    "lnk",
                    m.group(1),
                    location="ярлык: путь запуска",
                    detail="Ярлык запускает системный интерпретатор команд, а не документ",
                    tags=["exec:lnk_interpreter"],
                )
        for m in ACTIVEX_RX.finditer(text):
            ctx.evidence(
                self.name,
                "script",
                m.group(0),
                location="код скрипта",
                detail="Скрипт создаёт объект Windows для запуска команд, работы с файлами или сетью",
                tags=["script:activex"],
                cap_key="script:activex",
            )
        decoded_blocks: list[tuple[str, str]] = []
        for m in ENC_CMD_RX.finditer(text):
            dec = decode_b64(m.group(1))
            if dec:
                decoded_blocks.append(("-EncodedCommand", dec))
        for m in B64_RX.finditer(text):
            dec = decode_b64(m.group(0))
            if dec and len(dec) > 20:
                decoded_blocks.append(("Base64-строка", dec))
            if len(decoded_blocks) > 8:
                break
        for m in CHARLIST_RX.finditer(text):
            try:
                dec = "".join(chr(int(x)) for x in re.findall(r"\d+", m.group(1)))
            except ValueError:
                continue
            decoded_blocks.append(("fromCharCode", dec))
        for origin, dec in decoded_blocks[:8]:
            ctx.evidence(
                self.name,
                "decoded",
                dec[:240].replace("\x00", ""),
                location=f"раскодировано: {origin}",
                detail="Скрытая команда, которую мы раскодировали без запуска",
                tags=["script:decoded_payload"],
            )
            ctx.log("warn", self.name, f"раскодирован скрытый фрагмент ({origin}, {len(dec)} символов)")
            scan_text(ctx, self.name, [(None, line) for line in dec.splitlines() if line.strip()][:400], f"раскодировано: {origin}")

    def _obfuscation(self, ctx: Context, text: str) -> None:
        lines = text.splitlines() or [""]
        longest = max(len(line) for line in lines)
        charcodes = len(CHARCODE_RX.findall(text))
        carets = text.count("^") if ctx.filetype == "script_bat" else 0
        ctx.facts["script"] = {"lines": len(lines), "longest_line": longest, "charcode_calls": charcodes}
        if longest > 2000 and ctx.filetype != "text":
            ctx.evidence(
                self.name,
                "metric",
                f"строка длиной {longest} символов",
                location="код скрипта",
                detail="Очень длинная строка кода — типично для закодированной полезной нагрузки",
                tags=["script:obfuscation"],
            )
        if charcodes > 20:
            ctx.evidence(
                self.name,
                "metric",
                f"вызовов fromCharCode/Chr: {charcodes}",
                location="код скрипта",
                detail="Текст собирается по одному символу, чтобы его не прочитали антивирусы",
                tags=["script:obfuscation"],
            )
        if carets > 30:
            ctx.evidence(
                self.name,
                "metric",
                f"символов ^: {carets}",
                location="код скрипта",
                detail="Команды разбиты символом ^ — маскировка от антивирусов",
                tags=["script:obfuscation"],
            )

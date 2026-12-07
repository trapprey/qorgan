"""Printable strings (ASCII and UTF-16LE) and the indicators found in them."""

from __future__ import annotations

import re
from collections.abc import Sequence

from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.indicators import IPV4_RX, PATTERNS, URL_RX, is_benign_url, is_public_ip
from qorgan.core.context import Context

ASCII_RX = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RX = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


def extract_strings(data: bytes, limit: int) -> list[tuple[int, str]]:
    """Return ``(offset, text)`` pairs, ASCII first, then UTF-16LE."""
    out: list[tuple[int, str]] = []
    for m in ASCII_RX.finditer(data):
        out.append((m.start(), m.group().decode("ascii")))
        if len(out) >= limit:
            return out
    for m in UTF16_RX.finditer(data):
        out.append((m.start(), m.group().decode("utf-16le")))
        if len(out) >= limit:
            break
    return out


def scan_text(ctx: Context, source: str, items: Sequence[tuple[int | None, str]], where: str) -> int:
    """Run indicator patterns over strings; returns the number of evidence items added."""
    added = 0
    for offset, text in items:
        for pat in PATTERNS:
            m = pat.regex.search(text)
            if not m:
                continue
            snippet = text if len(text) <= 160 else text[max(0, m.start() - 60) : m.end() + 60]
            loc = f"{where} @0x{offset:x}" if offset is not None else where
            if ctx.evidence(
                source,
                "string",
                snippet.strip(),
                location=loc,
                detail=pat.detail,
                tags=list(pat.tags),
                offset=offset,
                cap_key=f"{source}:{pat.key}",
            ):
                added += 1
        for m in URL_RX.finditer(text):
            url = m.group().rstrip(".,;)'\"")
            if is_benign_url(url):
                continue
            loc = f"{where} @0x{offset:x}" if offset is not None else where
            tags = ["net:url"]
            if IPV4_RX.match(url.split("//", 1)[1]):
                tags.append("net:raw_ip_url")
            if url.lower().startswith("http://"):
                tags.append("net:plain_http")
            if ctx.evidence(
                source, "url", url, location=loc, detail="Адрес в интернете внутри файла", tags=tags, offset=offset, cap_key=f"{source}:url"
            ):
                added += 1
        if "://" not in text:
            for m in IPV4_RX.finditer(text):
                if is_public_ip(m.group()):
                    loc = f"{where} @0x{offset:x}" if offset is not None else where
                    if ctx.evidence(
                        source,
                        "ip",
                        m.group(),
                        location=loc,
                        detail="Публичный IP-адрес",
                        tags=["net:ip"],
                        offset=offset,
                        cap_key=f"{source}:ip",
                    ):
                        added += 1
    return added


class StringsAnalyzer(Analyzer):
    name = "strings"
    title = "Строки внутри файла"

    def applies(self, ctx: Context) -> bool:
        # Archives are opened member by member instead; their compressed bytes are noise.
        return ctx.filetype not in {"zip", "ooxml", "ooxml_macro", "apk", "jar", "image"}

    def run(self, ctx: Context) -> None:
        strings = extract_strings(ctx.data, ctx.settings.max_strings)
        ctx.facts["strings_count"] = len(strings)
        ctx.log("info", self.name, f"извлечено строк: {len(strings)}")
        added = scan_text(ctx, self.name, [(o, s) for o, s in strings], "строки")
        if added:
            ctx.log("warn", self.name, f"найдено индикаторов в строках: {added}")

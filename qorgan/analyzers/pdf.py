"""PDF documents: active content keywords (in the clear and inside Flate streams)."""

from __future__ import annotations

import re
import zlib

from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.strings import scan_text
from qorgan.core.context import Context

KEYWORDS = {
    b"/JavaScript": ("pdf:javascript", "В PDF встроен JavaScript"),
    b"/JS": ("pdf:javascript", "В PDF встроен JavaScript"),
    b"/OpenAction": ("pdf:auto_action", "Действие, которое выполняется сразу при открытии"),
    b"/AA": ("pdf:auto_action", "Автоматические действия (при открытии, закрытии, наведении)"),
    b"/Launch": ("pdf:launch", "Команда запустить внешнюю программу"),
    b"/EmbeddedFile": ("pdf:embedded_file", "Внутри PDF вложен файл"),
    b"/RichMedia": ("pdf:rich_media", "Встроенный Flash/медиа-объект"),
    b"/XFA": ("pdf:xfa", "Динамическая XFA-форма"),
    b"/SubmitForm": ("pdf:submit_form", "Форма отправляет данные на сервер"),
}

STREAM_RX = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
URI_RX = re.compile(rb"/URI\s*\(([^)]{4,400})\)")


class PdfAnalyzer(Analyzer):
    name = "pdf"
    title = "Активное содержимое PDF"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype == "pdf"

    def run(self, ctx: Context) -> None:
        data = ctx.data
        decoded: list[bytes] = []
        budget = 40 * 1024 * 1024
        for m in STREAM_RX.finditer(data):
            raw = m.group(1)
            try:
                d = zlib.decompressobj().decompress(raw, max_length=4 * 1024 * 1024)
            except zlib.error:
                continue
            budget -= len(d)
            decoded.append(d)
            if budget <= 0 or len(decoded) > 400:
                break
        blob = data + b"\n".join(decoded)
        counts: dict[str, int] = {}
        for kw, (tag, detail) in KEYWORDS.items():
            n = len(re.findall(re.escape(kw) + rb"(?![A-Za-z])", blob))
            if n:
                counts[kw.decode()] = n
                ctx.evidence(
                    self.name, "keyword", f"{kw.decode()} ×{n}", location="объекты PDF", detail=detail, tags=[tag], cap_key=f"pdf:{tag}"
                )
        ctx.facts["pdf"] = {"streams_decoded": len(decoded), "keywords": counts}
        ctx.log("info", self.name, f"потоков распаковано: {len(decoded)}; активных ключей: {sum(counts.values())}")
        uris = [(None, m.group(1).decode("latin-1", "replace")) for m in URI_RX.finditer(blob)]
        if uris:
            scan_text(ctx, self.name, uris[:200], "ссылки PDF")
        js_chunks = [
            d.decode("latin-1", "replace")
            for d in decoded
            if b"eval" in d or b"unescape" in d or b"app.launchURL" in d or b"this.exportDataObject" in d
        ]
        for chunk in js_chunks[:3]:
            ctx.evidence(
                self.name,
                "javascript",
                chunk[:200],
                location="поток PDF",
                detail="Фрагмент JavaScript с вызовами eval/unescape/launchURL/exportDataObject",
                tags=["pdf:javascript", "exec:dynamic_code"],
                cap_key="pdf:jsfrag",
            )

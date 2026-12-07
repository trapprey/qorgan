"""Office documents: VBA/XLM macros (via oletools), remote templates, external links."""

from __future__ import annotations

import io
import re
import zipfile

from qorgan.analyzers.base import Analyzer
from qorgan.core.context import Context

try:  # oletools is a hard dependency, but keep the import failure readable
    from oletools.olevba import VBA_Parser
except ImportError:  # pragma: no cover
    VBA_Parser = None

KEYWORD_TAGS = {
    "shell": "macro:shell_exec",
    "wscript.shell": "macro:shell_exec",
    "run": "macro:shell_exec",
    "powershell": "macro:powershell",
    "createobject": "macro:create_object",
    "urldownloadtofile": "download:cradle",
    "xmlhttp": "download:cradle",
    "msxml2.xmlhttp": "download:cradle",
    "adodb.stream": "macro:write_file",
    "savetofile": "macro:write_file",
    "callbyname": "macro:obfuscation",
    "chr": "macro:obfuscation",
    "strreverse": "macro:obfuscation",
    "environ": "macro:environment",
    "kill": "macro:delete_file",
    "lib": "macro:native_call",
    "virtualalloc": "macro:native_call",
    "rtlmovememory": "macro:native_call",
}

EXTERNAL_RX = re.compile(rb'Target="(https?://[^"]+)"[^>]*TargetMode="External"|TargetMode="External"[^>]*Target="(https?://[^"]+)"')


class OfficeAnalyzer(Analyzer):
    name = "office"
    title = "Макросы и связи документа Office"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype in {"ole", "ooxml", "ooxml_macro"}

    def run(self, ctx: Context) -> None:
        if ctx.filetype in {"ooxml", "ooxml_macro"}:
            self._ooxml_relations(ctx)
        self._macros(ctx)

    def _ooxml_relations(self, ctx: Context) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(ctx.data))
        except zipfile.BadZipFile:
            return
        with zf:
            for info in zf.infolist():
                if not info.filename.endswith(".rels") or info.file_size > 2_000_000:
                    continue
                body = zf.read(info)
                for m in EXTERNAL_RX.finditer(body):
                    url = (m.group(1) or m.group(2)).decode("utf-8", "replace")
                    is_template = b"attachedTemplate" in body
                    is_ole = b"oleObject" in body
                    detail = (
                        "При открытии документ скачает шаблон из интернета — так подгружают макросы в «чистый» документ"
                        if is_template
                        else "Документ при открытии обращается к внешнему объекту"
                        if is_ole
                        else "Внешняя ссылка внутри документа"
                    )
                    tags = ["net:url", "doc:external_relation"]
                    if is_template:
                        tags.append("doc:remote_template")
                    if is_ole:
                        tags.append("doc:external_ole")
                    ctx.evidence(
                        self.name, "relation", url, location=f"связи: {info.filename}", detail=detail, tags=tags, cap_key="office:rel"
                    )

    def _macros(self, ctx: Context) -> None:
        if VBA_Parser is None:
            ctx.log("warn", self.name, "oletools не установлен — макросы не проверены")
            return
        try:
            vp = VBA_Parser(ctx.name or "document", data=ctx.data)
        except Exception as exc:  # oletools raises many types on malformed input
            ctx.log("warn", self.name, f"не удалось разобрать документ: {exc.__class__.__name__}")
            return
        try:
            if not vp.detect_vba_macros():
                ctx.log("info", self.name, "макросов VBA/XLM нет")
                return
            modules = 0
            code_lines = 0
            for _subf, stream, _vba_name, code in vp.extract_macros():
                modules += 1
                text = code if isinstance(code, str) else code.decode("latin-1", "replace")
                code_lines += text.count("\n")
                self._interesting_lines(ctx, stream or "VBA", text)
            ctx.facts["macros"] = {"modules": modules, "lines": code_lines}
            ctx.evidence(
                self.name,
                "macro",
                f"макросы: модулей {modules}, строк {code_lines}",
                location="проект VBA",
                detail="Документ содержит программный код",
                tags=["macro:present"],
            )
            ctx.log("warn", self.name, f"найдены макросы: модулей {modules}")
            for kw_type, keyword, description in vp.analyze_macros():
                low = str(keyword).lower()
                if kw_type == "AutoExec":
                    ctx.evidence(
                        self.name,
                        "macro",
                        str(keyword),
                        location="проект VBA",
                        detail="Макрос запускается сам при открытии или закрытии документа",
                        tags=["macro:autoexec"],
                        cap_key="office:autoexec",
                    )
                elif kw_type == "Suspicious":
                    tag = KEYWORD_TAGS.get(low, "macro:suspicious")
                    ctx.evidence(
                        self.name,
                        "macro",
                        str(keyword),
                        location="проект VBA",
                        detail=str(description),
                        tags=[tag],
                        cap_key=f"office:{tag}",
                    )
                elif kw_type == "IOC":
                    ctx.evidence(
                        self.name,
                        "macro",
                        str(keyword),
                        location="проект VBA",
                        detail=f"Индикатор в коде макроса: {description}",
                        tags=["net:url"] if "url" in str(description).lower() else ["macro:ioc"],
                        cap_key="office:ioc",
                    )
                elif kw_type in ("Base64 String", "Hex String", "Dridex string"):
                    ctx.evidence(
                        self.name,
                        "macro",
                        str(keyword)[:120],
                        location="проект VBA",
                        detail="Закодированная строка внутри макроса",
                        tags=["macro:obfuscation"],
                        cap_key="office:encoded",
                    )
        finally:
            vp.close()

    def _interesting_lines(self, ctx: Context, stream: str, code: str) -> None:
        for n, line in enumerate(code.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("'"):
                continue
            low = s.lower()
            if any(
                k in low
                for k in ("shell", "powershell", "urldownloadtofile", "xmlhttp", "wscript", "cmd /c", "createobject", "adodb.stream")
            ):
                ctx.evidence(
                    self.name,
                    "macro_line",
                    s[:200],
                    location=f"{stream}: строка {n}",
                    detail="Строка кода макроса, которая запускает программы или обращается к сети",
                    tags=["macro:code_line"],
                    cap_key="office:lines",
                )

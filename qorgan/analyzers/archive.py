"""Archives: list members, flag delivery tricks and analyse risky members recursively.

Zip bombs and deep nesting are bounded by :class:`qorgan.config.Settings`.
RAR and 7z are recognised but not unpacked (no extra native dependencies);
the report says so instead of pretending the content was checked.
"""

from __future__ import annotations

import io
import zipfile

from qorgan.analyzers.base import Analyzer
from qorgan.analyzers.filetype import DOC_EXTS, EXE_EXTS
from qorgan.core.context import Context

RISKY_EXTS = EXE_EXTS | {"zip", "docm", "xlsm", "doc", "xls", "docx", "xlsx", "pdf", "apk", "iso", "img", "html", "htm"}


class ArchiveAnalyzer(Analyzer):
    name = "archive"
    title = "Содержимое архива"

    def applies(self, ctx: Context) -> bool:
        return ctx.filetype in {"zip", "rar", "7z", "jar"}

    def run(self, ctx: Context) -> None:
        if ctx.filetype in {"rar", "7z"}:
            ctx.evidence(
                self.name,
                "archive",
                f"{ctx.filetype.upper()}-архив не распакован",
                location="архив",
                detail="Содержимое этого формата пока не проверяется — распакуйте и загрузите файлы отдельно",
                tags=["coverage:unpacked_archive"],
            )
            ctx.log("warn", self.name, f"{ctx.filetype.upper()}: распаковка не поддерживается")
            return
        try:
            zf = zipfile.ZipFile(io.BytesIO(ctx.data))
        except zipfile.BadZipFile:
            ctx.log("warn", self.name, "архив повреждён")
            return
        from qorgan.core.pipeline import analyze_object  # local import: pipeline imports analyzers

        with zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            ctx.facts["archive"] = {"members": len(infos), "names": [i.filename for i in infos[:50]]}
            ctx.log("info", self.name, f"файлов в архиве: {len(infos)}")
            encrypted = [i for i in infos if i.flag_bits & 0x1]
            total = 0
            for info in infos:
                name = info.filename
                low = name.lower()
                parts = low.rsplit("/", 1)[-1].split(".")
                ext = parts[-1] if len(parts) > 1 else ""
                if len(parts) >= 3 and ext in EXE_EXTS and parts[-2] in DOC_EXTS:
                    ctx.evidence(
                        self.name,
                        "member",
                        name,
                        location="список файлов архива",
                        detail="Файл с двойным расширением внутри архива",
                        tags=["deception:double_extension"],
                    )
                if ext in EXE_EXTS:
                    ctx.evidence(
                        self.name,
                        "member",
                        name,
                        location="список файлов архива",
                        detail="В архиве лежит исполняемый файл или скрипт",
                        tags=["archive:executable_member"],
                        cap_key="archive:exe",
                    )
                if info.compress_size and info.file_size / max(info.compress_size, 1) > ctx.settings.max_archive_ratio:
                    ctx.evidence(
                        self.name,
                        "member",
                        f"{name}: сжатие ×{info.file_size // max(info.compress_size, 1)}",
                        location="список файлов архива",
                        detail="Аномальная степень сжатия (zip-бомба)",
                        tags=["archive:bomb"],
                    )
                    continue
            if encrypted:
                has_exe = any(i.filename.lower().rsplit(".", 1)[-1] in EXE_EXTS for i in encrypted)
                ctx.evidence(
                    self.name,
                    "archive",
                    f"зашифровано файлов: {len(encrypted)}",
                    location="архив",
                    detail="Архив под паролем — антивирусы не видят содержимое. Пароль обычно пишут в сообщении рядом",
                    tags=["evasion:encrypted_archive"] + (["evasion:encrypted_executable"] if has_exe else []),
                )
            if ctx.depth >= ctx.settings.max_depth:
                ctx.log("warn", self.name, "достигнута максимальная глубина вложенности")
                return
            checked = 0
            for info in infos:
                if checked >= ctx.settings.max_archive_members:
                    ctx.evidence(
                        self.name,
                        "archive",
                        f"проверено {checked} из {len(infos)} файлов",
                        location="архив",
                        detail="Остальные файлы не проверены из-за лимита",
                        tags=["coverage:partial"],
                    )
                    break
                if info.flag_bits & 0x1 or info.file_size > ctx.settings.max_archive_member_bytes:
                    continue
                low = info.filename.lower()
                ext = low.rsplit(".", 1)[-1] if "." in low else ""
                if ext not in RISKY_EXTS and info.file_size > 2 * 1024 * 1024:
                    continue
                total += info.file_size
                if total > ctx.settings.max_archive_total_bytes:
                    break
                try:
                    data = zf.read(info)
                except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, ValueError):
                    continue
                checked += 1
                child_prefix = f"{ctx.prefix} › {info.filename}" if ctx.prefix else info.filename
                analyze_object(data, info.filename.rsplit("/", 1)[-1], ctx.collector, prefix=child_prefix, depth=ctx.depth + 1)

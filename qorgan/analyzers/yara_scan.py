"""YARA signatures from ``qorgan/rules/yara`` (plus ``QORGAN_YARA_DIR`` if set)."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import yara

from qorgan.analyzers.base import Analyzer
from qorgan.core.context import Context

RULES_DIR = Path(__file__).resolve().parent.parent / "rules" / "yara"


@lru_cache(maxsize=1)
def compiled_rules() -> yara.Rules:
    files: dict[str, str] = {}
    dirs = [RULES_DIR]
    extra = os.environ.get("QORGAN_YARA_DIR")
    if extra:
        dirs.append(Path(extra))
    for d in dirs:
        for p in sorted(d.glob("*.yar")):
            files[f"{d.name}_{p.stem}"] = str(p)
    return yara.compile(filepaths=files)


class YaraAnalyzer(Analyzer):
    name = "yara"
    title = "Сигнатуры YARA"

    def applies(self, ctx: Context) -> bool:
        return True

    def run(self, ctx: Context) -> None:
        rules = compiled_rules()
        try:
            matches = rules.match(data=ctx.data, timeout=ctx.settings.yara_timeout_s)
        except yara.TimeoutError:
            ctx.log("warn", self.name, "YARA: превышено время проверки")
            return
        ctx.log("info", self.name, f"YARA: совпадений {len(matches)}")
        for m in matches:
            meta = m.meta
            first = m.strings[0].instances[0] if m.strings and m.strings[0].instances else None
            offset = first.offset if first else None
            tags = [f"yara:{m.rule}"] + [t for t in str(meta.get("tags", "")).split(",") if t]
            ctx.evidence(
                self.name,
                "yara",
                m.rule,
                location="сигнатуры YARA",
                detail=str(meta.get("description_ru") or meta.get("description") or ""),
                tags=tags,
                offset=offset,
            )

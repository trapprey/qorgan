"""The analysis pipeline: bytes in, :class:`~qorgan.core.models.Report` out."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Callable

from qorgan import __version__
from qorgan.analyzers import default_analyzers
from qorgan.analyzers.filetype import LABELS, identify
from qorgan.analyzers.pe import entropy
from qorgan.config import Settings, load_settings
from qorgan.core.context import Collector, Context
from qorgan.core.models import FileInfo, LogLine, Report


def analyze_object(data: bytes, name: str, collector: Collector, *, prefix: str = "", depth: int = 0) -> Context:
    """Run every applicable analyzer over one object (the upload or an archive member)."""
    ftype = identify(data, name)
    ctx = Context(data=data, name=name, filetype=ftype, collector=collector, prefix=prefix, depth=depth)
    if prefix:
        ctx.log("info", "archive", f"проверяю вложенный файл: {LABELS.get(ftype, ftype)}, {len(data)} байт")
    for analyzer in default_analyzers():
        if not analyzer.applies(ctx):
            continue
        try:
            analyzer.run(ctx)
        except Exception as exc:  # one broken analyzer must not kill the scan
            msg = f"{analyzer.name}: {exc.__class__.__name__}: {exc}"
            collector.report.errors.append(msg)
            ctx.log("error", analyzer.name, f"ошибка анализатора: {exc.__class__.__name__}")
    if not prefix:
        collector.report.facts.update(ctx.facts)
    else:
        collector.report.facts.setdefault("members", {})[prefix] = {"type": ftype, **ctx.facts}
    return ctx


def analyze_bytes(
    data: bytes,
    name: str,
    *,
    settings: Settings | None = None,
    scan_id: str | None = None,
    on_log: Callable[[LogLine], None] | None = None,
    with_verdict: bool = True,
) -> Report:
    """Analyse ``data`` statically and return a full report with a verdict.

    The bytes are never written to disk by this function and never executed.
    """
    settings = settings or load_settings()
    if len(data) > settings.max_file_bytes:
        raise ValueError(f"file is larger than {settings.max_file_bytes} bytes")
    ftype = identify(data, name)
    report = Report(
        scan_id=scan_id or uuid.uuid4().hex[:12],
        file=FileInfo(
            name=name,
            size=len(data),
            type=ftype,
            type_label=LABELS.get(ftype, ftype),
            md5=hashlib.md5(data).hexdigest(),  # noqa: S324 - identifier, not security
            sha1=hashlib.sha1(data).hexdigest(),  # noqa: S324 - identifier, not security
            sha256=hashlib.sha256(data).hexdigest(),
            entropy=round(entropy(data[: 8 * 1024 * 1024]), 3),
        ),
        engine_version=__version__,
    )
    collector = Collector(report=report, settings=settings, on_log=on_log)
    collector.log("info", "core", f"файл получен: {name}, {len(data)} байт; запуск не выполняется — только разбор")
    collector.log("info", "core", f"SHA-256 {report.file.sha256}")
    analyze_object(data, name, collector)
    if settings.cape_url:
        from qorgan.sandbox.cape import CapeError, run_dynamic

        try:
            run_dynamic(data, name, collector, settings)
        except (CapeError, OSError, ValueError) as exc:
            report.errors.append(f"sandbox: {exc}")
            collector.log("error", "sandbox", "песочница недоступна — используем только статический разбор")
    suppressed = collector.suppressed()
    if suppressed:
        report.facts["suppressed_evidence"] = suppressed
    if with_verdict:
        from qorgan.verdict.engine import evaluate

        evaluate(report)
        v = report.verdict
        if v:
            collector.log("verdict", "verdict", f"{v.label.upper()} · риск {v.score}/100 · {v.headline}")
    report.status = "done"
    report.finished_at = time.time()
    return report

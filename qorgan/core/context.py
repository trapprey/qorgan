"""Per-file analysis context passed to every analyzer."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from qorgan.config import Settings
from qorgan.core.models import Evidence, LogLine, Report


@dataclass
class Collector:
    """Shared, report-wide sink for evidence and log lines.

    One collector serves the top-level file and every archive member, so that
    evidence ids stay unique across the whole report.
    """

    report: Report
    settings: Settings
    on_log: Any = None
    _seen: set[tuple[str, str, str]] = field(default_factory=set)
    _pattern_counts: dict[str, int] = field(default_factory=dict)

    def add(
        self,
        source: str,
        kind: str,
        value: str,
        *,
        location: str = "",
        detail: str = "",
        tags: list[str] | None = None,
        offset: int | None = None,
        cap_key: str | None = None,
    ) -> Evidence | None:
        """Record one piece of evidence; returns ``None`` if it was a duplicate
        or the per-pattern cap was reached."""
        value = value if len(value) <= 300 else value[:297] + "…"
        key = (kind, value, location)
        if key in self._seen:
            return None
        if cap_key is not None:
            n = self._pattern_counts.get(cap_key, 0)
            if n >= self.settings.max_evidence_per_pattern:
                self._pattern_counts[cap_key] = n + 1
                return None
            self._pattern_counts[cap_key] = n + 1
        self._seen.add(key)
        ev = Evidence(
            id=f"E{len(self.report.evidence) + 1}",
            source=source,
            kind=kind,
            value=value,
            location=location,
            detail=detail,
            tags=sorted(set(tags or [])),
            offset=offset,
        )
        self.report.evidence.append(ev)
        return ev

    def log(self, level: str, source: str, message: str) -> None:
        line = LogLine(t=time.time() - self.report.started_at, level=level, source=source, message=message)
        self.report.log.append(line)
        if self.on_log:
            self.on_log(line)

    def suppressed(self) -> dict[str, int]:
        cap = self.settings.max_evidence_per_pattern
        return {k: v - cap for k, v in self._pattern_counts.items() if v > cap}


@dataclass
class Context:
    """What an analyzer sees: the bytes of one object and where it came from."""

    data: bytes
    name: str
    filetype: str
    collector: Collector
    prefix: str = ""
    depth: int = 0
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def settings(self) -> Settings:
        return self.collector.settings

    def where(self, location: str) -> str:
        return f"{self.prefix} › {location}" if self.prefix else location

    def evidence(self, source: str, kind: str, value: str, *, location: str = "", **kw: Any) -> Evidence | None:
        return self.collector.add(source, kind, value, location=self.where(location), **kw)

    def log(self, level: str, source: str, message: str) -> None:
        msg = f"[{self.prefix}] {message}" if self.prefix else message
        self.collector.log(level, source, msg)

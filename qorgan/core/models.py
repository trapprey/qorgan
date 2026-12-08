"""Data model shared by analyzers, the rule engine, the AI layer and the API.

Everything a user sees in a report traces back to an :class:`Evidence` item:
findings reference evidence by id, and the AI layer may only cite those ids.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerdictLevel(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    INCOMPLETE = "incomplete"


@dataclass
class Evidence:
    """One observable fact extracted from the file.

    ``tags`` are machine-readable labels (``api:CryptUnprotectData``,
    ``target:browser_credentials``…) that rules match on. ``location`` tells a
    human where the fact was found (``imports: crypt32.dll``, ``strings @0x41a0``).
    """

    id: str
    source: str
    kind: str
    value: str
    location: str = ""
    detail: str = ""
    tags: list[str] = field(default_factory=list)
    offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Technique:
    id: str
    name: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name}


@dataclass
class Finding:
    """A rule that fired, with the evidence that made it fire."""

    rule_id: str
    title: str
    explanation: str
    category: str
    severity: Severity
    score: float
    techniques: list[Technique]
    evidence_ids: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "explanation": self.explanation,
            "category": self.category,
            "severity": self.severity.value,
            "score": round(self.score, 3),
            "techniques": [t.to_dict() for t in self.techniques],
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass
class Verdict:
    level: VerdictLevel
    score: int
    label: str
    headline: str
    family: str | None
    advice: list[str]
    caveats: list[str]
    unchecked: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "score": self.score,
            "label": self.label,
            "headline": self.headline,
            "family": self.family,
            "advice": list(self.advice),
            "caveats": list(self.caveats),
            "coverage": "partial" if self.unchecked else "full",
            "unchecked": list(self.unchecked),
        }


@dataclass
class LogLine:
    t: float
    level: str
    source: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"t": round(self.t, 3), "level": self.level, "source": self.source, "message": self.message}


@dataclass
class FileInfo:
    name: str
    size: int
    type: str
    type_label: str
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    entropy: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    """The full result of analysing one file."""

    scan_id: str
    file: FileInfo
    engine_version: str
    status: str = "running"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    verdict: Verdict | None = None
    log: list[LogLine] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    ai: dict[str, Any] | None = None

    def evidence_by_id(self) -> dict[str, Evidence]:
        return {e.id: e for e in self.evidence}

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "engine_version": self.engine_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": (int((self.finished_at - self.started_at) * 1000) if self.finished_at else None),
            "file": self.file.to_dict(),
            "verdict": self.verdict.to_dict() if self.verdict else None,
            "findings": [f.to_dict() for f in self.findings],
            "evidence": [e.to_dict() for e in self.evidence],
            "facts": self.facts,
            "log": [line.to_dict() for line in self.log],
            "errors": list(self.errors),
            "ai": self.ai,
        }

"""Runtime settings, read from environment variables (``QORGAN_*``)."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Limits that keep analysis safe and bounded.

    All limits exist to protect the analysis host itself: a malicious upload can
    be a zip bomb, a huge file or a deeply nested archive.
    """

    max_file_bytes: int = 64 * 1024 * 1024
    max_archive_members: int = 40
    max_archive_member_bytes: int = 32 * 1024 * 1024
    max_archive_total_bytes: int = 128 * 1024 * 1024
    max_archive_ratio: float = 120.0
    max_depth: int = 3
    max_strings: int = 40_000
    max_evidence_per_pattern: int = 4
    yara_timeout_s: int = 20
    report_ttl_s: int = 24 * 3600
    ai_model: str = "claude-sonnet-5-5"
    ai_max_tokens: int = 1200
    cape_url: str = ""
    cape_token: str = ""

    @property
    def ai_enabled(self) -> bool:
        return bool(os.environ.get("ANTHROPIC_API_KEY")) and os.environ.get("QORGAN_AI", "on") != "off"


def load_settings() -> Settings:
    return Settings(
        max_file_bytes=_int("QORGAN_MAX_FILE_MB", 64) * 1024 * 1024,
        max_archive_members=_int("QORGAN_MAX_ARCHIVE_MEMBERS", 40),
        max_depth=_int("QORGAN_MAX_DEPTH", 3),
        max_archive_ratio=_float("QORGAN_MAX_ARCHIVE_RATIO", 120.0),
        report_ttl_s=_int("QORGAN_REPORT_TTL_HOURS", 24) * 3600,
        ai_model=os.environ.get("QORGAN_AI_MODEL", "claude-sonnet-5-5"),
        cape_url=os.environ.get("QORGAN_CAPE_URL", ""),
        cape_token=os.environ.get("QORGAN_CAPE_TOKEN", ""),
    )

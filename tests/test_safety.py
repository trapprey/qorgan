"""Guarantees that matter more than detection quality."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from qorgan.core.pipeline import analyze_bytes
from qorgan.sandbox.cape import merge_behaviour

WEB = Path(__file__).resolve().parent.parent / "qorgan" / "web"


def test_analysis_never_spawns_processes_or_writes_files(all_samples, monkeypatch, tmp_path):
    """Qorgan must never execute a sample — not even indirectly."""

    def forbid(*a, **k):
        raise AssertionError("process execution attempted during analysis")

    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, forbid)
    monkeypatch.setattr(os, "system", forbid)
    monkeypatch.setattr(os, "startfile", forbid, raising=False)
    before = set(os.listdir(tmp_path))
    monkeypatch.chdir(tmp_path)
    for s in all_samples:
        analyze_bytes(s.data, s.name)
    assert set(os.listdir(tmp_path)) == before


def test_frontend_never_uses_innerhtml():
    """File-derived strings can contain HTML; the UI must insert them as text."""
    for js in (WEB / "assets" / "js").glob("*.js"):
        src = js.read_text(encoding="utf-8")
        assert not re.search(r"\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write", src), js.name


def test_html_in_strings_stays_data():
    payload = b"<img src=x onerror=alert(1)> https://evil.example.ru/<script>"
    r = analyze_bytes(payload, "x.txt")
    assert all(isinstance(e.value, str) for e in r.evidence)


def test_huge_file_rejected():
    from qorgan.config import Settings

    with pytest.raises(ValueError):
        analyze_bytes(b"\0" * 2048, "x", settings=Settings(max_file_bytes=1024))


def test_cape_report_normalisation():
    from qorgan.config import Settings
    from qorgan.core.context import Collector
    from qorgan.core.models import FileInfo, Report

    rep = Report(scan_id="c", file=FileInfo(name="x", size=1, type="pe", type_label="PE"), engine_version="t")
    col = Collector(report=rep, settings=Settings())
    cape = {
        "signatures": [{"name": "infostealer_browser", "description": "Steals browser data", "severity": 3}],
        "behavior": {"summary": {"read_files": ["C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"]}},
        "network": {"hosts": [{"ip": "185.215.113.66"}], "http": [{"uri": "http://185.215.113.66/gate.php", "method": "POST"}]},
    }
    n = merge_behaviour(cape, col, "x.exe")
    tags = {t for e in rep.evidence for t in e.tags}
    assert n >= 4
    assert {"dyn:high_severity", "target:browser_credentials", "dyn:network"} <= tags

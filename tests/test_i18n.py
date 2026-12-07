"""Kazakh localisation: completeness on the corpus and through the API."""

from __future__ import annotations

import re
import time

import pytest
from fastapi.testclient import TestClient

from qorgan.ai import answer, explain
from qorgan.analyzers.android import PERMISSIONS
from qorgan.analyzers.filetype import LABELS
from qorgan.analyzers.indicators import PATTERNS
from qorgan.analyzers.pdf import KEYWORDS
from qorgan.analyzers.pe import API_TAGS
from qorgan.api import create_app
from qorgan.config import Settings
from qorgan.core.pipeline import analyze_bytes
from qorgan.i18n import KK, localize_report, tr
from qorgan.verdict.rules import RULES
from qorgan.verdict.rules_kk import KK_RULES

CYR = re.compile("[а-яё]", re.I)


def test_every_rule_has_kazakh():
    missing = [r.id for r in RULES if r.id not in KK_RULES]
    assert not missing


@pytest.mark.parametrize(
    "texts",
    [
        [m for _, m in API_TAGS.values()],
        [m for _, m in PERMISSIONS.values()],
        [d for _, d in KEYWORDS.values()],
        [p.detail for p in PATTERNS],
        [v for k, v in LABELS.items() if k != "html"],
    ],
)
def test_static_catalogues_translated(texts):
    assert [t for t in texts if t not in KK] == []


def test_corpus_reports_fully_translated(all_samples):
    leftovers = set()
    for s in all_samples:
        d = analyze_bytes(s.data, s.name).to_dict()
        k = localize_report(d, "kk")
        for e0, e in zip(d["evidence"], k["evidence"], strict=True):
            for f in ("detail", "location"):
                if e0[f] and CYR.search(e0[f]) and e0[f] == e[f] and not e0[f].startswith("секция "):
                    leftovers.add(e0[f])
        for l0, line in zip(d["log"], k["log"], strict=True):
            if CYR.search(l0["message"]) and l0["message"] == line["message"]:
                leftovers.add(l0["message"])
        for a0, a in zip(d["verdict"]["advice"] + d["verdict"]["caveats"], k["verdict"]["advice"] + k["verdict"]["caveats"], strict=True):
            if a0 == a:
                leftovers.add(a0)
        assert k["verdict"]["label"] != d["verdict"]["label"]
        assert k["verdict"]["headline"] != d["verdict"]["headline"]
    assert not leftovers, sorted(leftovers)


def test_russian_report_is_unchanged(threats):
    s = threats["накладная_14.pdf.exe"]
    d = analyze_bytes(s.data, s.name).to_dict()
    assert localize_report(d, "ru") is d


def test_file_values_are_not_translated(threats):
    s = threats["накладная_14.pdf.exe"]
    k = localize_report(analyze_bytes(s.data, s.name).to_dict(), "kk")
    assert any("Login Data" in e["value"] for e in k["evidence"])


def test_tr_keeps_archive_prefix():
    assert tr("docs.zip › строки @0x10", "kk") == "docs.zip › жолдар @0x10"


def test_offline_ai_in_kazakh(threats):
    s = threats["накладная_14.pdf.exe"]
    r = analyze_bytes(s.data, s.name)
    out = explain(r, lang="kk")
    assert "Қауіпті" in out["text"] and out["citations"]
    net = answer(r, "Деректерді қайда жібереді?", lang="kk")
    assert "api.telegram.org" in net["text"] and "мекенжай" in net["text"]
    opened = answer(r, "Мен ашып қойдым, не істеу керек?", lang="kk")
    assert opened["text"].startswith("Егер")


def test_api_language_parameter(threats):
    client = TestClient(create_app(Settings()))
    s = threats["kaspi_bonus.html"]
    sid = client.post("/api/scans?lang=kk", files={"file": (s.name, s.data)}).json()["scan_id"]
    for _ in range(200):
        rep = client.get(f"/api/scans/{sid}?lang=kk").json()
        if rep["status"] != "running":
            break
        time.sleep(0.05)
    assert rep["verdict"]["label"] == "Қауіпті"
    assert "Қауіпті" in rep["ai"]["text"]
    ru = client.get(f"/api/scans/{sid}?lang=ru").json()
    assert ru["verdict"]["label"] == "Опасно"
    chat = client.post(f"/api/scans/{sid}/chat", json={"question": "Ашуға бола ма?", "lang": "kk"}).json()
    assert "Қауіпті" in chat["text"]
    assert client.get(f"/api/scans/{sid}?lang=en").status_code == 422
    with client.stream("GET", f"/api/scans/{sid}/events?lang=kk") as r:
        body = "".join(r.iter_text())
    assert "файл алынды" in body and "Қауіпті" in body

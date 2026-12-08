from __future__ import annotations

import pytest

from qorgan.core.models import Evidence, FileInfo, Finding, Report, Severity
from qorgan.core.pipeline import analyze_bytes
from qorgan.verdict.engine import evaluate, score_findings
from qorgan.verdict.rules import RULES, TagIndex


def _report(*tag_sets: list[str]) -> Report:
    r = Report(scan_id="t", file=FileInfo(name="x", size=1, type="pe", type_label="PE"), engine_version="t")
    for i, tags in enumerate(tag_sets, 1):
        r.evidence.append(Evidence(id=f"E{i}", source="t", kind="t", value=str(tags), tags=tags))
    return r


def test_rule_ids_unique_and_weights_valid():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    for r in RULES:
        assert 0 < r.weight < 1, r.id
        assert r.title and r.explanation


def test_every_finding_cites_existing_evidence(all_samples):
    for s in all_samples:
        r = analyze_bytes(s.data, s.name)
        known = {e.id for e in r.evidence}
        for f in r.findings:
            assert f.evidence_ids, (s.name, f.rule_id)
            assert set(f.evidence_ids) <= known, (s.name, f.rule_id)


def test_stealer_needs_a_channel():
    r = _report(["target:browser_credentials"])
    evaluate(r)
    assert r.verdict.level.value == "clean"
    r = _report(["target:browser_credentials"], ["exfil:telegram_bot", "net:url"])
    evaluate(r)
    assert r.verdict.level.value == "malicious"
    assert r.findings[0].rule_id == "QRG-CRED-001"


def test_http_alone_is_not_exfil_for_single_browser():
    r = _report(["target:browser_credentials"], ["target:browser_profile", "browser:chrome"], ["api:net_http_send"])
    evaluate(r)
    assert "QRG-CRED-001" not in {f.rule_id for f in r.findings}
    r = _report(["target:browser_credentials"], ["browser:chrome"], ["browser:edge"], ["api:net_http_send"])
    evaluate(r)
    assert "QRG-CRED-001" in {f.rule_id for f in r.findings}


def test_weaker_finding_subsumed_in_same_category():
    r = _report(["target:browser_credentials"], ["exfil:telegram_bot"])
    evaluate(r)
    ids = {f.rule_id for f in r.findings}
    assert "QRG-CRED-001" in ids and "QRG-CRED-004" not in ids


def test_category_max_then_independent_combination():
    f = lambda cat, w, sev=Severity.MEDIUM: Finding("x", "t", "e", cat, sev, w, [], ["E1"])  # noqa: E731
    assert score_findings([f("a", 0.3), f("a", 0.2)], signed=False) == 30
    assert score_findings([f("a", 0.5), f("b", 0.5)], signed=False) == 75


def test_signature_lowers_score_unless_critical():
    f = lambda w, sev: Finding("x", "t", "e", "a", sev, w, [], ["E1"])  # noqa: E731
    assert score_findings([f(0.5, Severity.HIGH)], signed=True) == 40
    assert score_findings([f(0.9, Severity.CRITICAL)], signed=True) == 90


def test_engine_is_deterministic(threats):
    s = threats["накладная_14.pdf.exe"]
    a = analyze_bytes(s.data, s.name)
    b = analyze_bytes(s.data, s.name)
    assert [f.to_dict() for f in a.findings] == [f.to_dict() for f in b.findings]
    assert a.verdict.score == b.verdict.score


def test_prompt_injection_raises_risk(threats):
    r = analyze_bytes(threats["report_viewer.exe"].data, "report_viewer.exe")
    assert "QRG-EVA-003" in {f.rule_id for f in r.findings}
    assert r.verdict.level.value == "malicious"


@pytest.mark.parametrize("name", ["browser_setup.exe", "passvault.exe", "app_updater.exe", "backup_agent.exe", "install_tools.ps1"])
def test_decoys_are_never_malicious(decoys, name):
    r = analyze_bytes(decoys[name].data, name)
    assert r.verdict.level.value != "malicious", [f.rule_id for f in r.findings]


def test_corpus_expectations(all_samples):
    from qorgan.bench import _meets

    bad = []
    for s in all_samples:
        r = analyze_bytes(s.data, s.name)
        if not _meets(s.expect, r.verdict.level.value):
            bad.append((s.name, s.expect, r.verdict.level.value, r.verdict.score))
    assert not bad


def test_clean_verdict_never_promises_safety():
    r = _report()
    evaluate(r)
    assert any("не равно" in c for c in r.verdict.caveats)


def test_tag_prefix_lookup():
    ix = TagIndex([Evidence(id="E1", source="s", kind="k", value="v", tags=["exfil:telegram_bot"])])
    assert ix.ids("exfil:*") == ["E1"]
    assert ix.ids("exfil:discord_webhook") == []


def test_locked_archive_is_not_reported_clean():
    from qorgan.testing.samples import _docx, _encrypt_flag, _zip

    r = analyze_bytes(_encrypt_flag(_zip({"report.docx": _docx()})), "docs.zip")
    v = r.verdict.to_dict()
    assert v["level"] == "incomplete"
    assert v["coverage"] == "partial"
    assert "пароль" in v["unchecked"][0]


def test_full_coverage_on_plain_files(decoys):
    for s in decoys.values():
        assert analyze_bytes(s.data, s.name).verdict.to_dict()["coverage"] == "full"

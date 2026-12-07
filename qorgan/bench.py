"""``qorgan check``: test-suite + detection benchmark against a naive baseline."""

from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from qorgan.core.pipeline import analyze_bytes
from qorgan.testing.samples import Sample, corpus

# A keyword scanner: any scary-looking fact means "malicious". This is the trap.
NAIVE_TAGS = (
    "target:",
    "api:dpapi",
    "api:url_download",
    "api:net_http_send",
    "persistence:",
    "download:",
    "exfil:",
    "packing:",
    "packer:",
    "macro:",
    "pdf:",
    "android:",
    "net:raw_ip_url",
    "evasion:",
    "exec:",
    "impact:",
    "deception:",
    "test:",
    "yara:",
    "phishing:",
    "script:",
    "doc:",
    "dropper:",
    "api:remote",
)


@dataclass
class Row:
    sample: Sample
    level: str
    score: int
    naive: str
    ms: int

    @property
    def ok(self) -> bool:
        return _meets(self.sample.expect, self.level)

    @property
    def naive_ok(self) -> bool:
        return _meets(self.sample.expect, self.naive)


def _meets(expect: str, level: str) -> bool:
    return {
        "malicious": level == "malicious",
        "suspicious+": level in ("suspicious", "malicious"),
        "clean": level == "clean",
        "not_malicious": level != "malicious",
    }[expect]


def run_benchmark(include_system: bool = True) -> list[Row]:
    rows: list[Row] = []
    for s in corpus(include_system):
        t0 = time.perf_counter()
        r = analyze_bytes(s.data, s.name)
        ms = int((time.perf_counter() - t0) * 1000)
        tags = {t for e in r.evidence for t in e.tags if t not in ("type:executable",) and not t.startswith("type:")}
        naive = "malicious" if any(t.startswith(NAIVE_TAGS) for t in tags) else "clean"
        assert r.verdict is not None
        rows.append(Row(s, r.verdict.level.value, r.verdict.score, naive, ms))
    return rows


def summarize(rows: list[Row]) -> dict[str, float]:
    def rate(group: str, attr: str) -> float:
        g = [r for r in rows if r.sample.group == group]
        return sum(getattr(r, attr) for r in g) / len(g) if g else 1.0

    threats = [r for r in rows if r.sample.group == "threat"]
    safe = [r for r in rows if r.sample.group != "threat"]
    return {
        "samples": len(rows),
        "threat_detection": sum(r.level != "clean" for r in threats) / max(1, len(threats)),
        "threat_expectation": rate("threat", "ok"),
        "false_alarm_malicious": sum(r.level == "malicious" for r in safe) / max(1, len(safe)),
        "decoy_expectation": rate("decoy", "ok"),
        "benign_expectation": rate("benign", "ok"),
        "naive_threat_detection": sum(r.naive != "clean" for r in threats) / max(1, len(threats)),
        "naive_false_alarm": sum(r.naive == "malicious" for r in safe) / max(1, len(safe)),
        "median_ms": sorted(r.ms for r in rows)[len(rows) // 2] if rows else 0,
    }


def print_table(rows: list[Row]) -> None:
    print(f"{'группа':8} {'файл':26} {'ожидание':14} {'qorgan':12} {'риск':>4}  {'наивный':9}  ")
    for r in rows:
        mark = "✓" if r.ok else "✗"
        nmark = "✓" if r.naive_ok else "✗"
        print(
            f"{r.sample.group:8} {r.sample.name[:26]:26} {r.sample.expect:14} {r.level:11}{mark} {r.score:>4}  "
            f"{r.naive:8}{nmark}  {r.sample.note[:60]}"
        )


def run_check(verbose: bool = False) -> int:
    root = Path(__file__).resolve().parent.parent
    stages: list[tuple[str, bool]] = []
    tests = root / "tests"
    if tests.exists():
        print("== 1/2  тесты (pytest)")
        res = subprocess.run([sys.executable, "-m", "pytest", "-q", str(tests)], cwd=root)  # noqa: S603 - fixed argv
        stages.append(("tests", res.returncode == 0))
    else:
        print("== 1/2  тесты: каталог tests/ не найден (установка из пакета) — пропущено")
    print("\n== 2/2  бенчмарк обнаружения")
    rows = run_benchmark()
    if verbose:
        print_table(rows)
    m = summarize(rows)
    print(f"образцов: {m['samples']}, медиана разбора: {m['median_ms']} мс")
    print(f"угрозы замечены:        qorgan {m['threat_detection']:.0%}   наивный {m['naive_threat_detection']:.0%}")
    print(f"ложное «Опасно»:        qorgan {m['false_alarm_malicious']:.0%}   наивный {m['naive_false_alarm']:.0%}")
    print(f"ожидания: угрозы {m['threat_expectation']:.0%}, ловушки {m['decoy_expectation']:.0%}, обычные {m['benign_expectation']:.0%}")
    bench_ok = (
        m["threat_detection"] == 1.0
        and m["false_alarm_malicious"] == 0.0
        and m["threat_expectation"] >= 0.9
        and m["decoy_expectation"] == 1.0
        and m["benign_expectation"] == 1.0
    )
    stages.append(("benchmark", bench_ok))
    failed = [n for n, ok in stages if not ok]
    print("\nИТОГ: " + ("всё пройдено" if not failed else "провалено: " + ", ".join(failed)))
    return 0 if not failed else 1

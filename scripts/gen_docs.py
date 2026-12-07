"""Regenerate docs/rules.md and docs/benchmark.md from the code (run: python scripts/gen_docs.py)."""

from __future__ import annotations

from pathlib import Path

from qorgan import __version__
from qorgan.bench import run_benchmark, summarize
from qorgan.verdict.engine import MALICIOUS_AT, SUSPICIOUS_AT
from qorgan.verdict.rules import RULES

DOCS = Path(__file__).resolve().parent.parent / "docs"


def rules_md() -> str:
    lines = [
        "# Правила обнаружения",
        "",
        f"Сгенерировано из `qorgan/verdict/rules.py` (версия {__version__}). Всего правил: **{len(RULES)}**.",
        "",
        f"Пороги вердикта: риск ≥ {MALICIOUS_AT} — «Опасно», ≥ {SUSPICIOUS_AT} — «Подозрительно», иначе — "
        "«Угроз не найдено». Внутри одной категории учитывается только самое сильное правило; категории "
        "складываются как независимые сигналы `1 − Π(1 − w)`.",
        "",
        "| ID | Вес | Серьёзность | Категория | Что означает | MITRE ATT&CK |",
        "|---|---|---|---|---|---|",
    ]
    for r in RULES:
        att = ", ".join(f"{t.id} {t.name}" for t in r.techniques) or "—"
        lines.append(f"| `{r.id}` | {r.weight:.2f} | {r.severity.value} | {r.category} | **{r.title}.** {r.explanation} | {att} |")
    return "\n".join(lines) + "\n"


def bench_md() -> str:
    rows = run_benchmark(include_system=True)
    m = summarize(rows)
    lines = [
        "# Бенчмарк",
        "",
        "Команда: `qorgan check -v`. Набор собирается кодом (`qorgan/testing/samples.py`) и реальными безвредными файлами,",
        "найденными в системе (лаунчеры Windows из pip/setuptools, PDF-документация).",
        "",
        "> **Важно.** Правила настраивались на этом же наборе. Это регрессионный тест (правила не сломались),",
        "> а не независимая оценка точности на реальном потоке файлов. Независимая оценка — в планах (см. README).",
        "",
        "| Метрика | Qorgan | Наивный сканер ключевых слов |",
        "|---|---|---|",
        f"| Угрозы замечены (не «чисто») | {m['threat_detection']:.0%} | {m['naive_threat_detection']:.0%} |",
        f"| Ложное «Опасно» на ловушках и обычных файлах | {m['false_alarm_malicious']:.0%} | {m['naive_false_alarm']:.0%} |",
        f"| Выполнены ожидания по угрозам | {m['threat_expectation']:.0%} | — |",
        f"| Выполнены ожидания по ловушкам | {m['decoy_expectation']:.0%} | — |",
        f"| Медиана времени разбора | {m['median_ms']} мс | — |",
        "",
        f"Образцов: {m['samples']}.",
        "",
        "| Группа | Файл | Ожидание | Qorgan | Риск | Наивный | Что это |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r.sample.group} | `{r.sample.name}` | {r.sample.expect} | {r.level} {'✓' if r.ok else '✗'} | {r.score} | "
            f"{r.naive} {'✓' if r.naive_ok else '✗'} | {r.sample.note} |"
        )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    DOCS.mkdir(exist_ok=True)
    (DOCS / "rules.md").write_text(rules_md(), encoding="utf-8")
    (DOCS / "benchmark.md").write_text(bench_md(), encoding="utf-8")
    print("docs/rules.md, docs/benchmark.md updated")

"""Deterministic explanations without a language model.

Used when no API key is configured or the API is unreachable, so the product
keeps working offline (and on stage, when the venue Wi-Fi fails).
"""

from __future__ import annotations

import re

from qorgan.core.models import Finding, Report

INTENTS: list[tuple[str, re.Pattern[str]]] = [
    ("opened", re.compile(r"уже (открыл|запустил|установил)|что делать|что теперь|если (я )?запуст", re.I)),
    ("network", re.compile(r"куда|сервер|сеть|отправ|адрес|\bip\b|url|интернет|телеграм|telegram|discord", re.I)),
    ("steal", re.compile(r"укра|вору|крад|парол|cookie|куки|сесси|кошел|данн|ұрла", re.I)),
    ("persist", re.compile(r"автозагр|останет|перезагр|закреп|автозапуск", re.I)),
    ("pack", re.compile(r"упаков|скрыт|обфуск|шифр|закодир|энтроп", re.I)),
    ("run", re.compile(r"запуск|открыва|можно|безопас|опасн|вирус|qauipsiz|қауіпсіз", re.I)),
    ("what", re.compile(r"что (он |это |файл )?дела|кратко|объясни|что это|итог|summary", re.I)),
]

CATS = {
    "steal": {"credential_theft", "collection", "exfiltration", "phishing"},
    "network": {"exfiltration", "command_and_control", "credential_theft"},
    "persist": {"persistence"},
    "pack": {"obfuscation", "dropper", "defense_evasion"},
}


def _cite(f: Finding, n: int = 3) -> str:
    return " ".join(f"[{i}]" for i in f.evidence_ids[:n])


def _bullets(findings: list[Finding], limit: int = 5) -> str:
    return "\n".join(f"• {f.title}. {f.explanation} {_cite(f)}" for f in findings[:limit])


def explain(report: Report) -> str:
    v = report.verdict
    if not v:
        return "Отчёт ещё не готов."
    parts = [f"{v.label} (риск {v.score}/100). {v.headline}"]
    if report.findings:
        parts.append("Что мы нашли:\n" + _bullets(report.findings))
    else:
        parts.append("Ни одно из правил не сработало: в файле нет известных признаков кражи данных, скрытого запуска или маскировки.")
    if v.advice:
        parts.append("Что делать:\n" + "\n".join(f"• {a}" for a in v.advice[:4]))
    return "\n\n".join(parts)


def answer(report: Report, question: str) -> str:
    v = report.verdict
    if not v:
        return "Отчёт ещё не готов — подождите окончания разбора."
    intent = next((name for name, rx in INTENTS if rx.search(question)), "what")
    if intent == "opened":
        steps = [a for a in v.advice if a.lower().startswith(("если", "с другого", "telegram", "крипто", "сообщ", "удалите", "смените"))]
        if not steps:
            steps = ["Отключите компьютер от интернета и проверьте его антивирусом.", "Смените важные пароли с другого устройства."]
        return "Если файл уже запускали:\n" + "\n".join(f"• {s}" for s in steps)
    if intent == "run":
        return f"{v.label}. {v.headline}\n" + "\n".join(f"• {a}" for a in v.advice[:3])
    if intent in CATS:
        rel = [f for f in report.findings if f.category in CATS[intent]]
        if intent == "network":
            ev = [e for e in report.evidence if any(t.startswith(("net:", "exfil:")) for t in e.tags)]
            if ev:
                lines = "\n".join(f"• {e.value} — {e.detail} [{e.id}]" for e in ev[:6])
                return (
                    "Сетевые адреса и каналы, которые есть в файле:\n"
                    + lines
                    + ("\n\nКуда именно он обратится при запуске, точно покажет только динамическая проверка.")
                )
        if rel:
            return _bullets(rel)
        return {
            "steal": "Признаков кражи паролей, сессий или кошельков в файле не найдено.",
            "network": "Сетевых адресов и каналов отправки в файле не найдено. Проверка без запуска не видит адреса, "
            "которые программа может собрать во время работы.",
            "persist": "Признаков закрепления в автозагрузке не найдено.",
            "pack": "Признаков упаковки или скрытия кода не найдено.",
        }[intent]
    return explain(report)

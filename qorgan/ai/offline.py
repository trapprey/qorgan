"""Deterministic explanations without a language model (Russian and Kazakh).

Used when no API key is configured or the API is unreachable, so the product
keeps working offline (and on stage, when the venue Wi-Fi fails).
"""

from __future__ import annotations

import re
from typing import Any

from qorgan.core.models import Report
from qorgan.i18n import localize_report

INTENTS: list[tuple[str, re.Pattern[str]]] = [
    (
        "opened",
        re.compile(
            r"уже (открыл|запустил|установил)|что делать|что теперь|если (я )?запуст|"
            r"ашып қойдым|іске қосып қойдым|не істеу|енді не",
            re.I,
        ),
    ),
    (
        "network",
        re.compile(
            r"куда|сервер|сеть|отправ|адрес|\bip\b|url|интернет|телеграм|telegram|discord|"
            r"қайда|жібер|желі|мекенжай",
            re.I,
        ),
    ),
    ("steal", re.compile(r"укра|вору|крад|парол|cookie|куки|сесси|кошел|данн|ұрла|құпиясөз|әмиян|дерек", re.I)),
    ("persist", re.compile(r"автозагр|останет|перезагр|закреп|автозапуск|автожүкте|қалады|жүйеде", re.I)),
    ("pack", re.compile(r"упаков|скрыт|обфуск|шифр|закодир|энтроп|орал|жасыр|кодтал", re.I)),
    ("run", re.compile(r"запуск|открыва|можно|безопас|опасн|вирус|қауіпсіз|қауіпті|ашуға|болады ма|іске қос", re.I)),
    (
        "what",
        re.compile(
            r"что (он |это |файл )?дела|кратко|объясни|что это|итог|summary|не істейді|түсіндір|"
            r"қорытынды|қысқаша",
            re.I,
        ),
    ),
]

CATS = {
    "steal": {"credential_theft", "collection", "exfiltration", "phishing"},
    "network": {"exfiltration", "command_and_control", "credential_theft"},
    "persist": {"persistence"},
    "pack": {"obfuscation", "dropper", "defense_evasion"},
}

TXT: dict[str, dict[str, str]] = {
    "ru": {
        "not_ready": "Отчёт ещё не готов — подождите окончания разбора.",
        "risk": "риск",
        "found": "Что мы нашли:",
        "none": "Ни одно из правил не сработало: в файле нет известных признаков кражи данных, скрытого запуска или маскировки.",
        "todo": "Что делать:",
        "if_opened": "Если файл уже запускали:",
        "if_opened_default": "Отключите компьютер от интернета и проверьте его антивирусом.\nСмените важные пароли с другого устройства.",
        "net_head": "Сетевые адреса и каналы, которые есть в файле:",
        "net_tail": "Куда именно он обратится при запуске, точно покажет только динамическая проверка.",
        "no_steal": "Признаков кражи паролей, сессий или кошельков в файле не найдено.",
        "no_network": "Сетевых адресов и каналов отправки в файле не найдено. Проверка без запуска не видит адреса, "
        "которые программа может собрать во время работы.",
        "no_persist": "Признаков закрепления в автозагрузке не найдено.",
        "no_pack": "Признаков упаковки или скрытия кода не найдено.",
    },
    "kk": {
        "not_ready": "Есеп әлі дайын емес — талдаудың аяқталуын күтіңіз.",
        "risk": "тәуекел",
        "found": "Біз не таптық:",
        "none": "Бірде-бір ереже іске қосылмады: файлда деректерді ұрлаудың, жасырын іске қосудың немесе бүркемеленудің "
        "белгілі белгілері жоқ.",
        "todo": "Не істеу керек:",
        "if_opened": "Егер файлды іске қосып қойсаңыз:",
        "if_opened_default": "Компьютерді интернеттен ажыратып, антивируспен тексеріңіз.\nМаңызды құпиясөздерді басқа "
        "құрылғыдан ауыстырыңыз.",
        "net_head": "Файлдағы желілік мекенжайлар мен арналар:",
        "net_tail": "Іске қосқанда нақты қайда жүгінетінін тек динамикалық тексеру көрсетеді.",
        "no_steal": "Файлда құпиясөздерді, сессияларды немесе әмияндарды ұрлау белгілері табылмады.",
        "no_network": "Файлда желілік мекенжайлар мен жіберу арналары табылмады. Іске қоспай тексеру бағдарлама жұмыс "
        "кезінде жинайтын мекенжайларды көрмейді.",
        "no_persist": "Автожүктеуге бекіну белгілері табылмады.",
        "no_pack": "Орау немесе кодты жасыру белгілері табылмады.",
    },
}

OPENED_PREFIXES = (
    "если",
    "с другого",
    "telegram",
    "крипто",
    "сообщ",
    "удалите",
    "смените",
    "егер",
    "басқа",
    "криптовалют",
    "банкке",
    "қолданбаны",
    "банк ",
)


def _cite(f: dict[str, Any], n: int = 3) -> str:
    return " ".join(f"[{i}]" for i in f["evidence_ids"][:n])


def _bullets(findings: list[dict[str, Any]], limit: int = 5) -> str:
    return "\n".join(f"• {f['title']}. {f['explanation']} {_cite(f)}" for f in findings[:limit])


def _view(report: Report, lang: str) -> dict[str, Any]:
    return localize_report(report.to_dict(), lang)


def explain(report: Report, lang: str = "ru") -> str:
    t = TXT.get(lang, TXT["ru"])
    d = _view(report, lang)
    v = d.get("verdict")
    if not v:
        return t["not_ready"]
    risk = "" if v["level"] == "incomplete" else f" ({t['risk']} {v['score']}/100)"
    parts = [f"{v['label']}{risk}. {v['headline']}"]
    parts.append(f"{t['found']}\n{_bullets(d['findings'])}" if d["findings"] else t["none"])
    if v["advice"]:
        parts.append(t["todo"] + "\n" + "\n".join(f"• {a}" for a in v["advice"][:4]))
    return "\n\n".join(parts)


def answer(report: Report, question: str, lang: str = "ru") -> str:
    t = TXT.get(lang, TXT["ru"])
    d = _view(report, lang)
    v = d.get("verdict")
    if not v:
        return t["not_ready"]
    intent = next((name for name, rx in INTENTS if rx.search(question)), "what")
    if intent == "opened":
        steps = [a for a in v["advice"] if a.lower().startswith(OPENED_PREFIXES)] or t["if_opened_default"].split("\n")
        return t["if_opened"] + "\n" + "\n".join(f"• {s}" for s in steps)
    if intent == "run":
        return f"{v['label']}. {v['headline']}\n" + "\n".join(f"• {a}" for a in v["advice"][:3])
    if intent in CATS:
        if intent == "network":
            ev = [e for e in d["evidence"] if any(tag.startswith(("net:", "exfil:")) for tag in e["tags"])]
            if ev:
                lines = "\n".join(f"• {e['value']} — {e['detail']} [{e['id']}]" for e in ev[:6])
                return f"{t['net_head']}\n{lines}\n\n{t['net_tail']}"
        rel = [f for f in d["findings"] if f["category"] in CATS[intent]]
        if rel:
            return _bullets(rel)
        return t["no_" + intent]
    return explain(report, lang)

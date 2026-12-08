"""Turns evidence into findings, a 0–100 risk score and a verdict.

Scoring: within one category only the strongest finding counts (ten
persistence hints are not ten times worse than one); categories then combine as
independent signals, ``1 − Π(1 − wᵢ)``. A valid-looking signature lowers the
score by 20 % unless a critical finding fired — signed malware exists.
"""

from __future__ import annotations

from qorgan.core.models import Finding, Report, Severity, Verdict, VerdictLevel
from qorgan.verdict.rules import RULES, Rule, TagIndex

MALICIOUS_AT = 70
SUSPICIOUS_AT = 35

FAMILY_ORDER: list[tuple[str, set[str]]] = [
    ("Тестовый файл EICAR (безвреден)", {"QRG-TST-001"}),
    ("Шифровальщик", {"QRG-IMP-001", "QRG-IMP-002"}),
    ("Банковский троян Android", {"QRG-AND-001"}),
    ("Фишинг под банки Казахстана", {"QRG-PHI-001"}),
    ("Стиллер (кража паролей и сессий)", {"QRG-CRED-001", "QRG-CRED-002", "QRG-CRED-003", "QRG-CRED-005"}),
    ("Вредоносный документ-загрузчик", {"QRG-DOC-001", "QRG-DOC-003", "QRG-PDF-001", "QRG-PDF-002"}),
    ("Загрузчик (скачивает и запускает другой код)", {"QRG-EXE-001", "QRG-EXE-002", "QRG-EXE-003", "QRG-EXE-004"}),
    ("Троян с внедрением в процессы", {"QRG-INJ-001"}),
    ("Шпион (кейлоггер/клиппер)", {"QRG-SPY-001", "QRG-SPY-002"}),
]

ADVICE_COMMON_DANGER = [
    "Не открывайте и не запускайте файл. Удалите его и очистите корзину.",
    "Если файл пришёл от знакомого — свяжитесь с ним другим способом: его аккаунт могли взломать.",
]
ADVICE_IF_OPENED: dict[str, list[str]] = {
    "Стиллер (кража паролей и сессий)": [
        "Если уже запускали: отключите компьютер от интернета.",
        "С другого, чистого устройства смените пароли: почта, банки, Kaspi, eGov, соцсети.",
        "Telegram → Настройки → Устройства → «Завершить все другие сеансы». То же в Google и других сервисах.",
        "Криптовалюту переведите на новый кошелёк с новой seed-фразой.",
        "Сообщите в банк и в KZ-CERT (cert.gov.kz), затем переустановите систему.",
    ],
    "Банковский троян Android": [
        "Если уже установили: включите режим полёта и позвоните в банк по номеру с карты, чтобы заблокировать операции.",
        "Удалите приложение (если не удаляется — снимите права администратора в настройках безопасности).",
        "Смените пароли банковских приложений с другого устройства.",
    ],
    "Шифровальщик": [
        "Если уже запускали: немедленно отключите компьютер от сети и не перезагружайте его.",
        "Отключите внешние диски и сетевые папки, обратитесь к специалисту и в KZ-CERT.",
    ],
    "Фишинг под банки Казахстана": [
        "Если вводили данные: позвоните в банк и заблокируйте карту, смените пароль от интернет-банка.",
    ],
}


def _evaluate_rules(ix: TagIndex) -> list[tuple[Rule, list[str]]]:
    hits: list[tuple[Rule, list[str]]] = []
    known = set(ix.known)
    for rule in RULES:
        ids = rule.when(ix)
        if ids:
            hits.append((rule, [i for i in ids if i in known]))
    return hits


def _drop_subsumed(hits: list[tuple[Rule, list[str]]]) -> list[tuple[Rule, list[str]]]:
    """Hide a weaker finding when a stronger one in the same category already covers its evidence."""
    keep: list[tuple[Rule, list[str]]] = []
    for rule, ids in hits:
        covered = any(other.category == rule.category and other.weight > rule.weight and set(ids) <= set(oids) for other, oids in hits)
        if not covered:
            keep.append((rule, ids))
    return keep


def score_findings(findings: list[Finding], signed: bool) -> int:
    best: dict[str, float] = {}
    for f in findings:
        best[f.category] = max(best.get(f.category, 0.0), f.score)
    remain = 1.0
    for w in best.values():
        remain *= 1.0 - w
    score = 1.0 - remain
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    if signed and not has_critical:
        score *= 0.8
    return int(round(score * 100))


def _family(rule_ids: set[str]) -> str | None:
    for family, ids in FAMILY_ORDER:
        if rule_ids & ids:
            return family
    return None


UNCHECKED = (
    ("evasion:encrypted_archive", "Для архива нужен пароль. Мы не смогли проверить файлы внутри."),
    ("coverage:unpacked_archive", "Архивы этого формата мы пока не распаковываем. Файлы внутри не проверены."),
    ("coverage:partial", "В архиве слишком много файлов. Проверены не все."),
)

ADVICE_INCOMPLETE = [
    "Не открывайте файлы из архива, пока их не проверите.",
    "Спросите отправителя другим способом, например звонком, действительно ли он присылал этот архив.",
    "Распакуйте архив, ничего не запуская, и загрузите файлы в Qorgan по отдельности.",
]


def _unchecked(report: Report) -> list[str]:
    tags = {t for e in report.evidence for t in e.tags}
    return [text for tag, text in UNCHECKED if tag in tags]


def _caveats(report: Report, level: VerdictLevel) -> list[str]:
    tags = {t for e in report.evidence for t in e.tags}
    out = ["Проверка выполнена без запуска файла: мы видим его устройство, но не каждое действие во время работы."]
    if tags & {"packer:known", "packing:high_entropy", "packing:virtual_only", "packer:upx", "packer:autoit"}:
        out.append(
            "Код упакован: часть поведения скрыта и проявится только при запуске. Для полной уверенности "
            "нужна динамическая проверка в песочнице."
        )
    if level == VerdictLevel.CLEAN:
        out.append("«Угроз не найдено» не равно «гарантированно безопасно»: запускайте только файлы из источников, которым доверяете.")
    return out


def evaluate(report: Report) -> None:
    """Fill ``report.findings`` and ``report.verdict`` in place."""
    ix = TagIndex(report.evidence)
    hits = _drop_subsumed(_evaluate_rules(ix))
    findings = [
        Finding(
            rule_id=r.id,
            title=r.title,
            explanation=r.explanation,
            category=r.category,
            severity=r.severity,
            score=r.weight,
            techniques=list(r.techniques),
            evidence_ids=ids,
        )
        for r, ids in hits
    ]
    findings.sort(key=lambda f: -f.score)
    report.findings = findings
    signed = ix.has("trust:signed")
    score = score_findings(findings, signed)
    rule_ids = {f.rule_id for f in findings}
    family = _family(rule_ids)
    unchecked = _unchecked(report)
    if "QRG-TST-001" in rule_ids:
        level, label = VerdictLevel.MALICIOUS, "Опасно"
        headline = "Это тестовый файл EICAR: он безвреден, но антивирусы обязаны на него срабатывать."
    elif score >= MALICIOUS_AT:
        level, label = VerdictLevel.MALICIOUS, "Опасно"
        top = findings[0].title.lower() if findings else ""
        headline = f"Не открывайте: {family.lower() if family else 'вредоносный файл'}. Главное: {top}."
    elif score >= SUSPICIOUS_AT:
        level, label = VerdictLevel.SUSPICIOUS, "Подозрительно"
        tops = "; ".join(f.title.lower() for f in findings[:2])
        headline = f"Не запускайте без проверки специалистом: {tops}."
    elif unchecked:
        level, label = VerdictLevel.INCOMPLETE, "Не удалось проверить"
        headline = f"{unchecked[0]} Открывать пока рано."
    else:
        level, label = VerdictLevel.CLEAN, "Угроз не найдено"
        headline = (
            "Явных признаков вредоносного поведения не найдено."
            if not findings
            else "Найдены только слабые признаки, которые встречаются и у обычных программ."
        )
    advice: list[str] = []
    if level == VerdictLevel.MALICIOUS and "QRG-TST-001" not in rule_ids:
        advice = ADVICE_COMMON_DANGER + ADVICE_IF_OPENED.get(family or "", [])
    elif level == VerdictLevel.SUSPICIOUS:
        advice = [
            "Не запускайте файл, пока не убедитесь в источнике.",
            "Спросите отправителя другим способом, действительно ли он присылал этот файл.",
            "Если файл нужен для работы — передайте его в ИТ-отдел или проверьте в песочнице с запуском.",
        ]
    elif level == VerdictLevel.INCOMPLETE:
        advice = list(ADVICE_INCOMPLETE)
    else:
        advice = ["Открывайте, только если доверяете источнику и ожидали этот файл."]
    report.verdict = Verdict(
        level=level,
        score=score,
        label=label,
        headline=headline,
        family=family,
        advice=advice,
        caveats=_caveats(report, level),
        unchecked=unchecked,
    )

"""Public AI entry points with automatic offline fallback."""

from __future__ import annotations

import logging
from typing import Any

from qorgan.ai import offline
from qorgan.ai.grounding import SYSTEM_PROMPT, check_citations, wrap_report
from qorgan.config import Settings, load_settings
from qorgan.core.models import Report

log = logging.getLogger("qorgan.ai")

MAX_HISTORY = 8
NOTE = {"ru": "ИИ недоступен, ответ без нейросети", "kk": "ЖИ қолжетімсіз, жауап нейрожелісіз берілді"}
MAX_QUESTION = 1000


def _client() -> Any:
    import anthropic  # imported lazily: the offline mode must work without network access

    return anthropic.Anthropic()


def _call(settings: Settings, messages: list[dict[str, str]]) -> str:
    resp = _client().messages.create(
        model=settings.ai_model,
        max_tokens=settings.ai_max_tokens,
        system=SYSTEM_PROMPT,
        messages=messages,
    )
    return "".join(getattr(b, "text", "") for b in resp.content).strip()


def _result(text: str, report: Report, provider: str, model: str | None, note: str | None = None) -> dict[str, Any]:
    clean, cited, invalid = check_citations(text, report)
    out: dict[str, Any] = {"text": clean, "citations": cited, "provider": provider, "model": model}
    if invalid:
        out["removed_citations"] = invalid
    if note:
        out["note"] = note
    return out


LANG_HINT = {
    "ru": "Отвечай на русском языке.",
    "kk": "Жауапты тек қазақ тілінде жаз (Отвечай только на казахском языке). Термин-тегтерді аудармай қалдыр.",
}


def explain(report: Report, settings: Settings | None = None, lang: str = "ru") -> dict[str, Any]:
    """Plain-language explanation of a finished report."""
    settings = settings or load_settings()
    hint = LANG_HINT.get(lang, LANG_HINT["ru"])
    if settings.ai_enabled:
        try:
            text = _call(
                settings,
                [
                    {
                        "role": "user",
                        "content": wrap_report(report) + "\n\nОбъясни результат проверки: 2–3 предложения итога, затем что делает файл "
                        "(со ссылками на улики) и что делать пользователю. " + hint,
                    }
                ],
            )
            if text:
                return _result(text, report, "claude", settings.ai_model)
        except Exception as exc:  # network, auth, rate limits — fall back, never fail the scan
            log.warning("AI explain failed, using offline mode: %s", exc.__class__.__name__)
            return _result(offline.explain(report, lang), report, "offline", None, note=NOTE[lang])
    return _result(offline.explain(report, lang), report, "offline", None)


def answer(
    report: Report, question: str, history: list[dict[str, str]] | None = None, settings: Settings | None = None, lang: str = "ru"
) -> dict[str, Any]:
    """Answer a user's question about one report, citing evidence."""
    settings = settings or load_settings()
    question = (question or "").strip()[:MAX_QUESTION]
    if not question:
        empty = "Файл туралы сұрақ қойыңыз." if lang == "kk" else "Задайте вопрос о файле."
        return {"text": empty, "citations": [], "provider": "none", "model": None}
    if settings.ai_enabled:
        msgs: list[dict[str, str]] = [
            {"role": "user", "content": wrap_report(report)},
            {"role": "assistant", "content": "Отчёт получен. Готов отвечать по уликам."},
        ]
        for turn in (history or [])[-MAX_HISTORY:]:
            role = "assistant" if turn.get("role") == "assistant" else "user"
            content = str(turn.get("content", ""))[: MAX_QUESTION * 4]
            if content:
                msgs.append({"role": role, "content": content})
        msgs.append({"role": "user", "content": question + "\n\n" + LANG_HINT.get(lang, LANG_HINT["ru"])})
        merged: list[dict[str, str]] = []
        for m in msgs:  # the API requires alternating roles
            if merged and merged[-1]["role"] == m["role"]:
                merged[-1] = {"role": m["role"], "content": merged[-1]["content"] + "\n\n" + m["content"]}
            else:
                merged.append(m)
        msgs = merged
        try:
            text = _call(settings, msgs)
            if text:
                return _result(text, report, "claude", settings.ai_model)
        except Exception as exc:
            log.warning("AI answer failed, using offline mode: %s", exc.__class__.__name__)
            return _result(offline.answer(report, question, lang), report, "offline", None, note=NOTE[lang])
    return _result(offline.answer(report, question, lang), report, "offline", None)

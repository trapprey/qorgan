"""FastAPI application: upload → live log (SSE) → report → AI chat."""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from qorgan import __version__
from qorgan.ai import answer, explain
from qorgan.api.store import RateLimiter, ScanEntry, ScanStore
from qorgan.config import Settings, load_settings
from qorgan.core.pipeline import analyze_bytes
from qorgan.examples import EXAMPLES
from qorgan.i18n import localize_report, tr
from qorgan.verdict.rules import RULES

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


class ChatTurn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=4000)


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=16)
    lang: str = Field(default="ru", pattern="^(ru|kk)$")


Lang = Query(default="ru", pattern="^(ru|kk)$")

# Explanations cost API tokens: identical files (same SHA-256) reuse the result.
_AI_CACHE: dict[tuple[str, str, str], dict[str, Any]] = {}
_AI_CACHE_LOCK = threading.Lock()
_AI_CACHE_MAX = 512


def _explain_cached(entry: ScanEntry, settings: Settings, lang: str) -> dict[str, Any]:
    if lang in entry.ai:
        return entry.ai[lang]
    assert entry.report is not None
    key = (entry.report.file.sha256, lang, settings.ai_model if settings.ai_enabled else "offline")
    with _AI_CACHE_LOCK:
        hit = _AI_CACHE.get(key)
    if hit is None:
        hit = explain(entry.report, settings, lang)
        if hit.get("provider") == "claude":
            with _AI_CACHE_LOCK:
                if len(_AI_CACHE) >= _AI_CACHE_MAX:
                    _AI_CACHE.pop(next(iter(_AI_CACHE)))
                _AI_CACHE[key] = hit
    entry.ai[lang] = hit
    return hit


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "anon"


def _run_scan(entry: ScanEntry, data: bytes, settings: Settings, lang: str = "ru") -> None:
    try:
        report = analyze_bytes(data, entry.name, settings=settings, scan_id=entry.scan_id, on_log=entry.lines.append)
        entry.report = report
        report.ai = _explain_cached(entry, settings, lang)
    except Exception as exc:  # surfaced to the client as a failed scan
        entry.error = f"{exc.__class__.__name__}: {exc}"
    finally:
        entry.done.set()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    app = FastAPI(title="Qorgan", version=__version__, docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    store = ScanStore(settings.report_ttl_s)
    scan_limit = RateLimiter(limit=20, window_s=60)
    chat_limit = RateLimiter(limit=40, window_s=60)
    app.state.store = store
    app.state.settings = settings

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        return resp

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "ai": "claude" if settings.ai_enabled else "offline",
            "sandbox": bool(settings.cape_url),
            "scans_in_memory": len(store),
        }

    @app.get("/api/rules")
    def rules() -> list[dict[str, Any]]:
        return [
            {
                "id": r.id,
                "title": r.title,
                "explanation": r.explanation,
                "category": r.category,
                "severity": r.severity.value,
                "weight": r.weight,
                "attack": [t.to_dict() for t in r.techniques],
            }
            for r in RULES
        ]

    @app.post("/api/scans", status_code=202)
    async def create_scan(request: Request, file: UploadFile = File(...), lang: str = Lang) -> dict[str, Any]:
        if not scan_limit.allow(_client_key(request)):
            raise HTTPException(429, "Слишком много проверок, подождите минуту")
        limit = settings.max_file_bytes
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, f"Файл больше {limit // (1024 * 1024)} МБ")
            chunks.append(chunk)
        if size == 0:
            raise HTTPException(400, "Пустой файл")
        data = b"".join(chunks)
        name = (file.filename or "file").replace("\\", "/").rsplit("/", 1)[-1][:255] or "file"
        entry = ScanEntry(scan_id=uuid.uuid4().hex[:12], name=name, size=size)
        store.put(entry)
        threading.Thread(target=_run_scan, args=(entry, data, settings, lang), daemon=True).start()
        return {"scan_id": entry.scan_id, "status": entry.status}

    @app.get("/api/examples")
    def examples() -> list[dict[str, str]]:
        return [{"id": e.id, "name": e.name} for e in EXAMPLES.values()]

    @app.post("/api/examples/{example_id}", status_code=202)
    def run_example(example_id: str, request: Request, lang: str = Lang) -> dict[str, Any]:
        ex = EXAMPLES.get(example_id)
        if not ex:
            raise HTTPException(404, "Пример не найден")
        if not scan_limit.allow(_client_key(request)):
            raise HTTPException(429, "Слишком много проверок, подождите минуту")
        data = ex.build()
        entry = ScanEntry(scan_id=uuid.uuid4().hex[:12], name=ex.name, size=len(data))
        store.put(entry)
        threading.Thread(target=_run_scan, args=(entry, data, settings, lang), daemon=True).start()
        return {"scan_id": entry.scan_id, "status": entry.status, "name": ex.name, "size": entry.size}

    def _entry(scan_id: str) -> ScanEntry:
        entry = store.get(scan_id)
        if not entry:
            raise HTTPException(404, "Проверка не найдена или уже удалена")
        return entry

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str, lang: str = Lang) -> JSONResponse:
        entry = _entry(scan_id)
        if entry.report and entry.done.is_set():
            body = localize_report(entry.report.to_dict(), lang)
            body["ai"] = _explain_cached(entry, settings, lang)
        else:
            body = {
                "scan_id": scan_id,
                "status": entry.status,
                "file": {"name": entry.name, "size": entry.size},
                "log": [{**line.to_dict(), "message": tr(line.message, lang)} for line in entry.lines],
                "error": entry.error,
            }
        body["status"] = entry.status
        return JSONResponse(body)

    @app.delete("/api/scans/{scan_id}", status_code=204)
    def delete_scan(scan_id: str) -> None:
        if not store.delete(scan_id):
            raise HTTPException(404, "Проверка не найдена")

    @app.get("/api/scans/{scan_id}/events")
    async def events(scan_id: str, lang: str = Lang) -> StreamingResponse:
        entry = _entry(scan_id)

        async def gen() -> Any:
            sent = 0
            while True:
                lines = entry.lines
                while sent < len(lines):
                    line = {**lines[sent].to_dict(), "message": tr(lines[sent].message, lang)}
                    yield f"event: log\ndata: {json.dumps(line, ensure_ascii=False)}\n\n"
                    sent += 1
                if entry.done.is_set() and sent >= len(entry.lines):
                    payload = {
                        "status": entry.status,
                        "error": entry.error,
                        "verdict": localize_report(entry.report.to_dict(), lang)["verdict"] if entry.report else None,
                    }
                    yield f"event: done\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
                    return
                await asyncio.sleep(0.12)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.post("/api/scans/{scan_id}/chat")
    def chat(scan_id: str, req: ChatRequest, request: Request) -> dict[str, Any]:
        if not chat_limit.allow(_client_key(request)):
            raise HTTPException(429, "Слишком много вопросов, подождите минуту")
        entry = _entry(scan_id)
        if not entry.report or not entry.done.is_set():
            raise HTTPException(409, "Разбор ещё не завершён")
        return answer(entry.report, req.question, [t.model_dump() for t in req.history], settings, req.lang)

    @app.get("/app")
    def app_page() -> FileResponse:
        return FileResponse(WEB_DIR / "app.html")

    if WEB_DIR.exists():
        app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
    return app

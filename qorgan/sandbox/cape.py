"""Client for the CAPE Sandbox REST API (v2) and normalisation of its behaviour report."""

from __future__ import annotations

import json
import time
import urllib.request
import uuid
from typing import Any

from qorgan.analyzers.strings import scan_text
from qorgan.config import Settings
from qorgan.core.context import Collector, Context


class CapeError(RuntimeError):
    pass


class CapeClient:
    def __init__(self, base_url: str, token: str = "", timeout: float = 30.0) -> None:
        self.base = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _req(self, method: str, path: str, body: bytes | None = None, ctype: str | None = None) -> Any:
        req = urllib.request.Request(self.base + path, data=body, method=method)  # noqa: S310 - configured URL
        if self.token:
            req.add_header("Authorization", f"Token {self.token}")
        if ctype:
            req.add_header("Content-Type", ctype)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))

    def submit(self, data: bytes, name: str) -> int:
        boundary = uuid.uuid4().hex
        safe = name.replace('"', "_").replace("\r", "_").replace("\n", "_")
        body = (
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode()
            + data
            + f"\r\n--{boundary}--\r\n".encode()
        )
        res = self._req("POST", "/apiv2/tasks/create/file/", body, f"multipart/form-data; boundary={boundary}")
        ids = (res.get("data") or {}).get("task_ids") or []
        if res.get("error") or not ids:
            raise CapeError(str(res.get("error_value") or res))
        return int(ids[0])

    def status(self, task_id: int) -> str:
        return str(self._req("GET", f"/apiv2/tasks/status/{task_id}/").get("data", ""))

    def report(self, task_id: int) -> dict[str, Any]:
        return self._req("GET", f"/apiv2/tasks/get/report/{task_id}/")


def merge_behaviour(report: dict[str, Any], collector: Collector, name: str) -> int:
    """Turn a CAPE JSON report into Qorgan evidence. Returns the number of items added."""
    ctx = Context(data=b"", name=name, filetype="dynamic", collector=collector, prefix="песочница")
    before = len(collector.report.evidence)
    for sig in report.get("signatures", []) or []:
        sev = int(sig.get("severity", 1) or 1)
        tags = [f"dyn:sig:{sig.get('name', '?')}"]
        if sev >= 3:
            tags.append("dyn:high_severity")
        ctx.evidence(
            "sandbox",
            "behaviour",
            str(sig.get("description") or sig.get("name")),
            location="сигнатуры поведения",
            detail=f"Серьёзность {sev}/5",
            tags=tags,
        )
    summary = (report.get("behavior") or {}).get("summary") or {}
    items: list[tuple[int | None, str]] = []
    for key in ("read_files", "write_files", "files", "read_keys", "write_keys", "keys", "executed_commands"):
        items.extend((None, str(v)) for v in (summary.get(key) or [])[:500])
    scan_text(ctx, "sandbox", items, "поведение при запуске")
    net = report.get("network") or {}
    for host in (net.get("hosts") or [])[:50]:
        ip = host.get("ip") if isinstance(host, dict) else str(host)
        if ip:
            ctx.evidence(
                "sandbox",
                "connection",
                ip,
                location="сеть при запуске",
                detail="Файл соединился с этим адресом во время работы",
                tags=["net:ip", "dyn:network"],
                cap_key="sandbox:host",
            )
    for req in (net.get("http") or [])[:50]:
        uri = req.get("uri") or req.get("host")
        if uri:
            ctx.evidence(
                "sandbox",
                "http",
                str(uri),
                location="сеть при запуске",
                detail=f"HTTP {req.get('method', '')} во время работы",
                tags=["net:url", "dyn:network"],
                cap_key="sandbox:http",
            )
    return len(collector.report.evidence) - before


def run_dynamic(data: bytes, name: str, collector: Collector, settings: Settings, max_wait_s: int = 600) -> bool:
    if not settings.cape_url:
        return False
    client = CapeClient(settings.cape_url, settings.cape_token)
    collector.log("info", "sandbox", "отправляю файл в изолированную песочницу CAPE")
    task = client.submit(data, name)
    deadline = time.time() + max_wait_s
    while time.time() < deadline:
        st = client.status(task)
        if st == "reported":
            n = merge_behaviour(client.report(task), collector, name)
            collector.log("warn" if n else "info", "sandbox", f"песочница: добавлено улик о поведении: {n}")
            return True
        if st in ("failed_analysis", "failed_processing", "failed_reporting"):
            raise CapeError(st)
        time.sleep(5)
    collector.log("warn", "sandbox", "песочница не успела закончить — используем только статический разбор")
    return False

"""In-memory scan store with TTL. Uploaded bytes are never persisted."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from qorgan.core.models import LogLine, Report


@dataclass
class ScanEntry:
    scan_id: str
    name: str
    size: int
    created: float = field(default_factory=time.time)
    lines: list[LogLine] = field(default_factory=list)
    report: Report | None = None
    error: str | None = None
    ai: dict[str, dict] = field(default_factory=dict)
    done: threading.Event = field(default_factory=threading.Event)

    @property
    def status(self) -> str:
        if self.error:
            return "error"
        if self.done.is_set():
            return "done"
        return "running"


class ScanStore:
    def __init__(self, ttl_s: int) -> None:
        self.ttl = ttl_s
        self._items: dict[str, ScanEntry] = {}
        self._lock = threading.Lock()

    def put(self, entry: ScanEntry) -> None:
        with self._lock:
            self._gc()
            self._items[entry.scan_id] = entry

    def get(self, scan_id: str) -> ScanEntry | None:
        with self._lock:
            self._gc()
            return self._items.get(scan_id)

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            return self._items.pop(scan_id, None) is not None

    def __len__(self) -> int:
        return len(self._items)

    def _gc(self) -> None:
        now = time.time()
        for k in [k for k, v in self._items.items() if now - v.created > self.ttl]:
            del self._items[k]


class RateLimiter:
    """Sliding-window limiter per client key."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit = limit
        self.window = window_s
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

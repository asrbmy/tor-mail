"""In-process request counters for the operator dashboard. They hold numbers only: no paths, no user ids, no addresses."""
from __future__ import annotations

import time
from collections import deque

from starlette.types import ASGIApp, Message, Receive, Scope, Send


class Metrics:
    def __init__(self) -> None:
        self.requests = 0
        self.by_class = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
        self.rate_limited = 0
        self.in_flight = 0
        self.latency_ms: deque[float] = deque(maxlen=2000)

    def snapshot(self) -> dict:
        lat = sorted(self.latency_ms)
        pick = lambda q: round(lat[min(len(lat) - 1, int(len(lat) * q))], 1) if lat else None  # noqa: E731
        return {"requests_since_start": self.requests, "responses": dict(self.by_class), "rate_limited_429": self.rate_limited,
                "in_flight": self.in_flight, "latency_ms_p50": pick(0.5), "latency_ms_p95": pick(0.95), "latency_ms_p99": pick(0.99)}


class MetricsMiddleware:
    def __init__(self, app: ASGIApp, metrics: Metrics, on_rate_limited=None) -> None:
        self.app, self.metrics, self.on_rate_limited = app, metrics, on_rate_limited

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].startswith("/static/"):
            await self.app(scope, receive, send)
            return
        m = self.metrics
        start, status = time.perf_counter(), 500
        m.in_flight += 1

        async def wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, wrapper)
        finally:
            m.in_flight -= 1
            m.requests += 1
            m.by_class[f"{status // 100}xx"] = m.by_class.get(f"{status // 100}xx", 0) + 1
            if status == 429:
                m.rate_limited += 1
                if self.on_rate_limited:
                    await self.on_rate_limited()                   # a counter row only: no path, no user, no address
            if not scope["path"].startswith("/api/chats") or scope.get("query_string", b"").find(b"wait=") == -1:   # long polls would skew latency
                m.latency_ms.append((time.perf_counter() - start) * 1000)

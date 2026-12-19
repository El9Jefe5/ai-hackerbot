"""
In-process sliding-window rate limiter (ADR-009).
Trade-off: state is per process and resets on restart, which is fine for one API replica.
Scaling out means moving the counters to Redis, which we already run.
"""
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from app.core.config import settings


class SlidingWindowLimiter:
    def __init__(self, clock=time.monotonic):
        self._hits: dict[str, deque] = defaultdict(deque)
        self._clock = clock

    def check(self, key: str, limit: int, window: int) -> int | None:
        """Record a hit. Returns None if allowed, else seconds until a slot frees."""
        now = self._clock()
        q = self._hits[key]
        while q and q[0] <= now - window:
            q.popleft()
        if len(q) >= limit:
            return max(1, int(q[0] + window - now) + 1)
        q.append(now)
        if len(self._hits) > 10_000:  # bound memory: drop idle keys
            for k in [k for k, v in self._hits.items() if not v]:
                del self._hits[k]
        return None

    def reset(self) -> None:
        self._hits.clear()


limiter = SlidingWindowLimiter()


def client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(name: str, limit: int, window: int):
    def dep(request: Request) -> None:
        if not settings.rate_limit_enabled:
            return
        retry = limiter.check(f"{name}:{client_ip(request)}", limit, window)
        if retry is not None:
            raise HTTPException(429, "Too many requests", headers={"Retry-After": str(retry)})
    return dep

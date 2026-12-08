"""Sliding-window rate limiter for API abuse protection."""

import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import HTTPException, Request, status

from app.core.config import get_settings


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    @staticmethod
    def _parse_limit(rate_spec: str) -> tuple[int, int]:
        count_str, unit = rate_spec.strip().split("/", 1)
        count = int(count_str)
        unit_seconds = {
            "second": 1,
            "minute": 60,
            "hour": 3600,
            "day": 86400,
        }.get(unit.lower().rstrip("s"), 60)
        return count, unit_seconds

    def check(self, key: str, rate_spec: str) -> None:
        limit, window = self._parse_limit(rate_spec)
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
            )
        bucket.append(now)

    def reset(self) -> None:
        self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(scope: str, rate_spec: str | None = None):
    """FastAPI dependency enforcing per-IP sliding-window rate limits."""
    settings = get_settings()
    spec = rate_spec or settings.RATE_LIMIT_DEFAULT

    def _dependency(request: Request) -> None:
        if settings.ENVIRONMENT == "test":
            return
        client_host = request.client.host if request.client else "unknown"
        rate_limiter.check(f"{scope}:{client_host}", spec)

    return _dependency

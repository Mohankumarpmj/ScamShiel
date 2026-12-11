
"""Thread-safe sliding-window rate limiter for API abuse protection."""

import math
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict

from fastapi import HTTPException, Request, status

from app.core.config import get_settings


@dataclass
class RateLimitBucket:
    """Stores request timestamps for one rate-limit key."""

    timestamps: Deque[float]
    window_seconds: int


class SlidingWindowRateLimiter:
    """Thread-safe, bounded in-memory sliding-window rate limiter."""

    MAX_BUCKETS = 10_000
    MAX_REQUESTS_PER_BUCKET = 10_000
    CLEANUP_INTERVAL = 60
    CAPACITY_RETRY_SECONDS = 60

    def __init__(self) -> None:
        self._buckets: Dict[str, RateLimitBucket] = {}
        self._last_cleanup = 0.0
        self._lock = threading.Lock()

    @staticmethod
    def _parse_limit(rate_spec: str) -> tuple[int, int]:
        """Parse and validate rate specifications such as 30/minute."""

        if not isinstance(rate_spec, str):
            raise ValueError("Rate specification must be a string.")

        match = re.fullmatch(
            r"\s*(\d+)\s*/\s*(seconds?|minutes?|hours?|days?)\s*",
            rate_spec,
            flags=re.IGNORECASE,
        )

        if not match:
            raise ValueError(
                "Invalid rate specification. "
                "Use formats such as 30/minute or 5/hour."
            )

        count = int(match.group(1))
        unit = match.group(2).lower().rstrip("s")

        if not 1 <= count <= SlidingWindowRateLimiter.MAX_REQUESTS_PER_BUCKET:
            raise ValueError(
                "Rate limit must be between 1 and "
                f"{SlidingWindowRateLimiter.MAX_REQUESTS_PER_BUCKET}."
            )

        unit_seconds = {
            "second": 1,
            "minute": 60,
            "hour": 3600,
            "day": 86400,
        }

        return count, unit_seconds[unit]

    @staticmethod
    def _prune_bucket(
        bucket: RateLimitBucket,
        now: float,
    ) -> None:
        """Remove timestamps that have expired from a bucket."""

        cutoff = now - bucket.window_seconds

        while bucket.timestamps and bucket.timestamps[0] <= cutoff:
            bucket.timestamps.popleft()

    def _cleanup_stale_buckets(self, now: float) -> None:
        """Remove expired buckets to keep memory usage bounded."""

        for key, bucket in list(self._buckets.items()):
            self._prune_bucket(bucket, now)

            if not bucket.timestamps:
                del self._buckets[key]

        self._last_cleanup = now

    def check(self, key: str, rate_spec: str) -> None:
        """Check whether a request is permitted."""

        limit, window = self._parse_limit(rate_spec)
        now = time.monotonic()

        with self._lock:

            # Periodic cleanup, with an additional cleanup at capacity.
            if (
                now - self._last_cleanup >= self.CLEANUP_INTERVAL
                or len(self._buckets) >= self.MAX_BUCKETS
            ):
                self._cleanup_stale_buckets(now)

            bucket = self._buckets.get(key)

            if bucket is not None:
                bucket.window_seconds = window
                self._prune_bucket(bucket, now)

                if not bucket.timestamps:
                    del self._buckets[key]
                    bucket = None

            # Create a bucket only when a request is permitted.
            if bucket is None:

                if len(self._buckets) >= self.MAX_BUCKETS:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limiter capacity reached. Please retry later.",
                        headers={
                            "Retry-After": str(self.CAPACITY_RETRY_SECONDS)
                        },
                    )

                bucket = RateLimitBucket(
                    timestamps=deque(),
                    window_seconds=window,
                )
                self._buckets[key] = bucket

            if len(bucket.timestamps) >= limit:
                retry_after = max(
                    1,
                    math.ceil(
                        bucket.timestamps[0] + window - now
                    ),
                )

                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before retrying.",
                    headers={"Retry-After": str(retry_after)},
                )

            bucket.timestamps.append(now)

    def reset(self) -> None:
        """Clear all rate-limit buckets."""

        with self._lock:
            self._buckets.clear()
            self._last_cleanup = 0.0


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(scope: str, rate_spec: str | None = None):
    """FastAPI dependency enforcing per-IP sliding-window rate limits."""

    settings = get_settings()
    spec = rate_spec or settings.RATE_LIMIT_DEFAULT

    # Validate configuration when the dependency is created.
    SlidingWindowRateLimiter._parse_limit(spec)

    def _dependency(request: Request) -> None:
        if settings.ENVIRONMENT == "test":
            return

        client_host = request.client.host if request.client else "unknown"

        rate_limiter.check(
            f"{scope}:{client_host}",
            spec,
        )

    return _dependency

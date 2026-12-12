
"""In-memory and Redis-backed sliding-window rate limiting."""

import hashlib
import math
import re
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict

from fastapi import HTTPException, Request, status
from redis import Redis
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.redis_client import get_redis_client


@dataclass
class RateLimitBucket:
    """Stores request timestamps for one in-memory rate-limit key."""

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
        """Parse and validate specifications such as 30/minute."""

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
        """Remove expired timestamps from an in-memory bucket."""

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
        """Check whether a request is permitted using local memory."""

        limit, window = self._parse_limit(rate_spec)
        now = time.monotonic()

        with self._lock:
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
        """Clear all in-memory rate-limit buckets."""

        with self._lock:
            self._buckets.clear()
            self._last_cleanup = 0.0


REDIS_SLIDING_WINDOW_SCRIPT = """
local key = KEYS[1]

local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local member = ARGV[3]

-- Obtain the authoritative time from Redis.
local redis_time = redis.call("TIME")
local now_us = tonumber(redis_time[1]) * 1000000
             + tonumber(redis_time[2])

local window_us = window_ms * 1000
local cutoff = now_us - window_us

-- Remove requests outside the sliding window.
redis.call(
    "ZREMRANGEBYSCORE",
    key,
    "-inf",
    cutoff
)

local current_count = redis.call("ZCARD", key)

-- Reject requests after reaching the configured limit.
if current_count >= limit then
    local oldest = redis.call(
        "ZRANGE",
        key,
        0,
        0,
        "WITHSCORES"
    )

    local retry_us =
        tonumber(oldest[2]) + window_us - now_us

    local retry_after = math.ceil(retry_us / 1000000)

    if retry_after < 1 then
        retry_after = 1
    end

    return {0, retry_after, current_count}
end

-- Record the permitted request with a unique member.
redis.call(
    "ZADD",
    key,
    now_us,
    member
)

-- Remove the key after the complete window becomes inactive.
redis.call("PEXPIRE", key, window_ms)

return {1, 0, current_count + 1}
"""


class RedisSlidingWindowRateLimiter:
    """Distributed sliding-window limiter backed by Redis Sorted Sets."""

    DEFAULT_KEY_PREFIX = "scamshield:rate-limit"

    def __init__(
        self,
        client: Redis,
        key_prefix: str = DEFAULT_KEY_PREFIX,
    ) -> None:
        if not isinstance(key_prefix, str) or not key_prefix.strip():
            raise ValueError("Redis key prefix must be a non-empty string.")

        self._client = client
        self._key_prefix = key_prefix.rstrip(":")
        self._script = client.register_script(
            REDIS_SLIDING_WINDOW_SCRIPT
        )

    def _build_redis_key(self, key: str) -> str:
        """Hash the logical key to avoid storing raw client identifiers."""

        if not isinstance(key, str) or not key:
            raise ValueError("Rate-limit key must be a non-empty string.")

        digest = hashlib.sha256(
            key.encode("utf-8")
        ).hexdigest()

        return f"{self._key_prefix}:{digest}"

    def check(self, key: str, rate_spec: str) -> None:
        """Atomically check and update a shared Redis rate-limit bucket."""

        limit, window_seconds = SlidingWindowRateLimiter._parse_limit(
            rate_spec
        )

        redis_key = self._build_redis_key(key)

        # Unique member prevents concurrent requests from overwriting
        # one another when they have the same timestamp.
        member = uuid.uuid4().hex

        try:
            result = self._script(
                keys=[redis_key],
                args=[
                    limit,
                    window_seconds * 1000,
                    member,
                ],
            )

        except RedisError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiting service is temporarily unavailable.",
                headers={"Retry-After": "1"},
            ) from exc

        # Validate the structure returned by the Lua script.
        if not isinstance(result, (list, tuple)) or len(result) != 3:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiting service returned an invalid response.",
            )

        allowed, retry_after, current_count = result

        # Redis Lua integer responses must be actual integers.
        values = (allowed, retry_after, current_count)

        if any(
            not isinstance(value, int) or isinstance(value, bool)
            for value in values
        ):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiting service returned an invalid response.",
            )

        # Validate all returned values before making an access decision.
        if (
            allowed not in (0, 1)
            or retry_after < 0
            or current_count < 0
            or (
                allowed == 1
                and (
                    retry_after != 0
                    or not 1 <= current_count <= limit
                )
            )
            or (
                allowed == 0
                and (
                    retry_after < 1
                    or current_count < limit
                )
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiting service returned an invalid response.",
            )

        if allowed != 1:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before retrying.",
                headers={
                    "Retry-After": str(retry_after)
                },
            )


# Existing in-memory limiter retained for direct unit tests.
rate_limiter = SlidingWindowRateLimiter()


# Shared Redis limiter manager.
_redis_rate_limiter: RedisSlidingWindowRateLimiter | None = None
_redis_rate_limiter_client: Redis | None = None
_redis_rate_limiter_lock = threading.Lock()


def _get_redis_rate_limiter() -> RedisSlidingWindowRateLimiter:
    """Return a cached Redis limiter for the active Redis connection."""

    global _redis_rate_limiter
    global _redis_rate_limiter_client

    try:
        client = get_redis_client()

    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate limiting service is temporarily unavailable.",
            headers={"Retry-After": "1"},
        ) from exc

    with _redis_rate_limiter_lock:
        # Recreate the limiter if the Redis connection changes.
        if (
            _redis_rate_limiter is None
            or _redis_rate_limiter_client is not client
        ):
            _redis_rate_limiter = RedisSlidingWindowRateLimiter(client)
            _redis_rate_limiter_client = client

        return _redis_rate_limiter


def enforce_rate_limit(
    scope: str,
    rate_spec: str | None = None,
):
    """FastAPI dependency enforcing distributed per-IP rate limits."""

    settings = get_settings()
    spec = rate_spec or settings.RATE_LIMIT_DEFAULT

    # Validate configuration when the dependency is created.
    SlidingWindowRateLimiter._parse_limit(spec)

    def _dependency(request: Request) -> None:
        # Preserve the existing test behavior.
        if settings.ENVIRONMENT.lower() == "test":
            return

        client_host = (
            request.client.host
            if request.client
            else "unknown"
        )

        # Enforce the limit using shared Redis state.
        redis_limiter = _get_redis_rate_limiter()

        redis_limiter.check(
            f"{scope}:{client_host}",
            spec,
        )

    return _dependency

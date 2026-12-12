
"""Integration tests for the Redis distributed sliding-window limiter."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError

from app.core.rate_limit import RedisSlidingWindowRateLimiter


@pytest.fixture
def redis_components():
    """Provide an isolated Redis client and limiter for each test."""

    redis_url = os.getenv(
        "REDIS_URL",
        "redis://127.0.0.1:6379/0",
    )

    client = Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )

    try:
        client.ping()
    except RedisError as exc:
        client.close()
        pytest.fail(f"Redis integration tests require Redis: {exc}")

    prefix = f"scamshield:test:{uuid.uuid4().hex}"

    limiter = RedisSlidingWindowRateLimiter(
        client,
        key_prefix=prefix,
    )

    try:
        yield limiter, client, prefix

    finally:
        # Delete only keys created by this test.
        for redis_key in client.scan_iter(match=f"{prefix}:*"):
            client.delete(redis_key)

        client.close()


def test_redis_allows_requests_within_limit(redis_components):
    limiter, _, _ = redis_components

    for _ in range(3):
        limiter.check("login:test-ip", "3/minute")


def test_redis_rejects_excess_requests(redis_components):
    limiter, _, _ = redis_components

    limiter.check("login:test-ip", "2/minute")
    limiter.check("login:test-ip", "2/minute")

    with pytest.raises(HTTPException) as exc:
        limiter.check("login:test-ip", "2/minute")

    assert exc.value.status_code == 429


def test_redis_rejection_includes_retry_after(redis_components):
    limiter, _, _ = redis_components

    limiter.check("retry:test-ip", "2/minute")
    limiter.check("retry:test-ip", "2/minute")

    with pytest.raises(HTTPException) as exc:
        limiter.check("retry:test-ip", "2/minute")

    assert exc.value.status_code == 429

    retry_after = int(exc.value.headers["Retry-After"])

    assert 1 <= retry_after <= 60


def test_redis_removes_expired_requests(redis_components):
    limiter, client, _ = redis_components

    logical_key = "expiry:test-ip"
    redis_key = limiter._build_redis_key(logical_key)

    seconds, microseconds = client.time()
    now_us = seconds * 1_000_000 + microseconds

    # Add old request timestamps outside the next one-second window.
    client.zadd(
        redis_key,
        {
            "expired-request-1": now_us - 2_000_000,
            "expired-request-2": now_us - 1_500_000,
        },
    )
    client.pexpire(redis_key, 10_000)

    limiter.check(logical_key, "2/second")

    # Both expired entries should have been pruned.
    # Only the newly accepted request should remain.
    assert client.zcard(redis_key) == 1


def test_separate_limiter_instances_share_redis_state(redis_components):
    limiter_one, client_one, prefix = redis_components

    redis_url = os.getenv(
        "REDIS_URL",
        "redis://127.0.0.1:6379/0",
    )

    client_two = Redis.from_url(
        redis_url,
        decode_responses=True,
    )

    try:
        limiter_two = RedisSlidingWindowRateLimiter(
            client_two,
            key_prefix=prefix,
        )

        limiter_one.check("shared:test-ip", "1/minute")

        # A second limiter using a separate Redis client must
        # observe the request recorded by the first limiter.
        with pytest.raises(HTTPException) as exc:
            limiter_two.check("shared:test-ip", "1/minute")

        assert exc.value.status_code == 429

    finally:
        client_two.close()


def test_concurrent_requests_respect_redis_limit(redis_components):
    limiter, _, _ = redis_components

    logical_key = "concurrency:test-ip"
    request_count = 20
    allowed_limit = 5

    def make_request(_):
        try:
            limiter.check(
                logical_key,
                f"{allowed_limit}/minute",
            )
            return True

        except HTTPException as exc:
            if exc.status_code != 429:
                raise
            return False

    with ThreadPoolExecutor(max_workers=request_count) as executor:
        results = list(
            executor.map(make_request, range(request_count))
        )

    assert sum(results) == allowed_limit
    assert sum(not result for result in results) == (
        request_count - allowed_limit
    )


def test_redis_key_expires_after_window(redis_components):
    limiter, client, _ = redis_components

    logical_key = "expiry-ttl:test-ip"

    limiter.check(logical_key, "5/minute")

    redis_key = limiter._build_redis_key(logical_key)
    remaining_ttl = client.pttl(redis_key)

    assert 0 < remaining_ttl <= 60_000


def test_redis_connection_failure_returns_503():
    fake_client = Mock()

    fake_client.register_script.return_value = Mock(
        side_effect=RedisConnectionError("Redis unavailable")
    )

    limiter = RedisSlidingWindowRateLimiter(
        fake_client,
        key_prefix="scamshield:test:failure",
    )

    with pytest.raises(HTTPException) as exc:
        limiter.check("failure:test-ip", "5/minute")

    assert exc.value.status_code == 503

@pytest.mark.parametrize(
    "malformed_result",
    [
        [2, 0, 1],       # Invalid allowed value
        [1, -1, 1],      # Negative retry time
        [1, 0, -1],      # Negative request count
        [1, 0, 0],       # Allowed with zero requests recorded
        [1, 0, 6],       # Allowed beyond the configured limit
        [0, 0, 5],       # Rejected without a valid retry time
        [True, 0, 1],    # Boolean instead of an integer
        ["1", 0, 1],     # String instead of an integer
        [1.5, 0, 1],     # Float instead of an integer
        [1, 0],          # Incomplete response
        "invalid",       # Invalid response structure
    ],
)
def test_malformed_redis_response_returns_503(malformed_result):
    """Invalid Redis Lua responses must fail closed."""

    fake_client = Mock()
    fake_client.register_script.return_value = Mock(
        return_value=malformed_result
    )

    limiter = RedisSlidingWindowRateLimiter(
        fake_client,
        key_prefix="scamshield:test:malformed",
    )

    with pytest.raises(HTTPException) as exc:
        limiter.check("malformed:test-ip", "5/minute")

    assert exc.value.status_code == 503

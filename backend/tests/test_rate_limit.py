
"""Unit tests for ScamShield's sliding-window rate limiter."""

import pytest
from fastapi import HTTPException

from app.core.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    """Keep tests isolated from previous rate-limit requests."""
    rate_limiter.reset()
    yield
    rate_limiter.reset()


def test_requests_within_limit_are_allowed():
    """Requests below the configured limit should pass."""

    rate_limiter.check("login:test-ip", "3/minute")
    rate_limiter.check("login:test-ip", "3/minute")
    rate_limiter.check("login:test-ip", "3/minute")


def test_request_exceeding_limit_returns_429():
    """Requests exceeding the limit should be rejected."""

    rate_limiter.check("login:test-ip", "2/minute")
    rate_limiter.check("login:test-ip", "2/minute")

    with pytest.raises(HTTPException) as exc:
        rate_limiter.check("login:test-ip", "2/minute")

    assert exc.value.status_code == 429


def test_sliding_window_expires_old_requests(monkeypatch):
    """Expired requests should stop counting toward the limit."""

    clock = [100.0]

    monkeypatch.setattr(
        "app.core.rate_limit.time.monotonic",
        lambda: clock[0],
    )

    rate_limiter.check("login:test-ip", "2/minute")

    clock[0] = 101.0
    rate_limiter.check("login:test-ip", "2/minute")

    # At 161 seconds, the first request has expired.
    clock[0] = 161.0

    # This request should be permitted.
    rate_limiter.check("login:test-ip", "2/minute")


def test_rate_limits_are_isolated_by_key():
    """Different IP-based keys should have independent limits."""

    rate_limiter.check("login:ip-1", "1/minute")

    # A different key should have its own limit.
    rate_limiter.check("login:ip-2", "1/minute")

    with pytest.raises(HTTPException) as exc:
        rate_limiter.check("login:ip-1", "1/minute")

    assert exc.value.status_code == 429


def test_reset_clears_all_rate_limit_buckets():
    """Reset should allow requests again."""

    rate_limiter.check("login:test-ip", "1/minute")

    rate_limiter.reset()

    rate_limiter.check("login:test-ip", "1/minute")

def test_rate_limit_exceeded_includes_retry_after(monkeypatch):
    """429 responses should tell clients when they can retry."""

    clock = [100.0]

    monkeypatch.setattr(
        "app.core.rate_limit.time.monotonic",
        lambda: clock[0],
    )

    rate_limiter.check("retry:test-ip", "2/minute")

    clock[0] = 101.0
    rate_limiter.check("retry:test-ip", "2/minute")

    clock[0] = 102.0

    with pytest.raises(HTTPException) as exc:
        rate_limiter.check("retry:test-ip", "2/minute")

    assert exc.value.status_code == 429
    assert "Retry-After" in exc.value.headers
    assert int(exc.value.headers["Retry-After"]) > 0


@pytest.mark.parametrize(
    "rate_spec",
    [
        "abc/minute",
        "5/month",
        "0/second",
        "10001/day",
        "5",
    ],
)
def test_invalid_rate_specifications_are_rejected(rate_spec):
    """Invalid rate configurations must raise ValueError."""

    with pytest.raises(ValueError):
        rate_limiter._parse_limit(rate_spec)


def test_expired_buckets_are_cleaned_up(monkeypatch):
    """Expired keys should be removed during periodic cleanup."""

    clock = [100.0]

    monkeypatch.setattr(
        "app.core.rate_limit.time.monotonic",
        lambda: clock[0],
    )

    rate_limiter.check("expired:test-ip", "1/minute")

    assert "expired:test-ip" in rate_limiter._buckets

    clock[0] = 161.0

    rate_limiter.check("active:test-ip", "1/minute")

    assert "expired:test-ip" not in rate_limiter._buckets
    assert "active:test-ip" in rate_limiter._buckets


def test_maximum_bucket_capacity_is_enforced(monkeypatch):
    """New keys must be rejected after maximum bucket capacity."""

    clock = [1000.0]

    monkeypatch.setattr(
        "app.core.rate_limit.time.monotonic",
        lambda: clock[0],
    )

    monkeypatch.setattr(rate_limiter, "MAX_BUCKETS", 2)
    monkeypatch.setattr(rate_limiter, "CLEANUP_INTERVAL", 3600)

    rate_limiter._last_cleanup = 1000.0

    rate_limiter.check("capacity:ip-1", "10/minute")
    rate_limiter.check("capacity:ip-2", "10/minute")

    with pytest.raises(HTTPException) as exc:
        rate_limiter.check("capacity:ip-3", "10/minute")

    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"] == "60"
    assert len(rate_limiter._buckets) == 2

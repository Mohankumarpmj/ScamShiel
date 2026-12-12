
"""Tests for FastAPI rate-limit dependency integration."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

import app.core.rate_limit as rate_limit_module


def make_request(client_host="203.0.113.10"):
    """Create a lightweight request-like object."""

    client = (
        SimpleNamespace(host=client_host)
        if client_host is not None
        else None
    )

    return SimpleNamespace(client=client)


@pytest.mark.parametrize("environment", ["development", "production"])
def test_development_and_production_use_redis(monkeypatch, environment):
    """Development and production must enforce limits through Redis."""

    settings = SimpleNamespace(
        ENVIRONMENT=environment,
        RATE_LIMIT_DEFAULT="10/minute",
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_settings",
        lambda: settings,
    )

    redis_limiter = Mock()

    monkeypatch.setattr(
        rate_limit_module,
        "_get_redis_rate_limiter",
        lambda: redis_limiter,
    )

    dependency = rate_limit_module.enforce_rate_limit(
        "url_scan",
        "3/minute",
    )

    dependency(make_request())

    redis_limiter.check.assert_called_once_with(
        "url_scan:203.0.113.10",
        "3/minute",
    )


def test_test_environment_bypasses_http_rate_limiting(monkeypatch):
    """Existing test mode must not initialize or call Redis."""

    settings = SimpleNamespace(
        ENVIRONMENT="test",
        RATE_LIMIT_DEFAULT="10/minute",
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_settings",
        lambda: settings,
    )

    redis_getter = Mock(
        side_effect=AssertionError(
            "Redis must not be accessed in test mode."
        )
    )

    monkeypatch.setattr(
        rate_limit_module,
        "_get_redis_rate_limiter",
        redis_getter,
    )

    memory_limiter = Mock()

    monkeypatch.setattr(
        rate_limit_module.rate_limiter,
        "check",
        memory_limiter.check,
    )

    dependency = rate_limit_module.enforce_rate_limit(
        "url_scan",
        "3/minute",
    )

    dependency(make_request())

    redis_getter.assert_not_called()
    memory_limiter.check.assert_not_called()


def test_missing_client_address_uses_unknown_key(monkeypatch):
    """Requests without a client address use the unknown identifier."""

    settings = SimpleNamespace(
        ENVIRONMENT="development",
        RATE_LIMIT_DEFAULT="10/minute",
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_settings",
        lambda: settings,
    )

    redis_limiter = Mock()

    monkeypatch.setattr(
        rate_limit_module,
        "_get_redis_rate_limiter",
        lambda: redis_limiter,
    )

    dependency = rate_limit_module.enforce_rate_limit(
        "api",
        "5/minute",
    )

    dependency(make_request(client_host=None))

    redis_limiter.check.assert_called_once_with(
        "api:unknown",
        "5/minute",
    )


def test_uninitialized_redis_returns_503(monkeypatch):
    """An unavailable Redis manager must fail closed."""

    def unavailable_redis():
        raise RuntimeError("Redis client not initialized.")

    monkeypatch.setattr(
        rate_limit_module,
        "get_redis_client",
        unavailable_redis,
    )

    with pytest.raises(HTTPException) as exc:
        rate_limit_module._get_redis_rate_limiter()

    assert exc.value.status_code == 503
    assert exc.value.headers["Retry-After"] == "1"


def test_redis_rate_limit_response_is_propagated(monkeypatch):
    """Redis-generated HTTP 429 responses must reach FastAPI."""

    settings = SimpleNamespace(
        ENVIRONMENT="production",
        RATE_LIMIT_DEFAULT="10/minute",
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_settings",
        lambda: settings,
    )

    redis_limiter = Mock()

    redis_limiter.check.side_effect = HTTPException(
        status_code=429,
        detail="Rate limit exceeded.",
        headers={"Retry-After": "30"},
    )

    monkeypatch.setattr(
        rate_limit_module,
        "_get_redis_rate_limiter",
        lambda: redis_limiter,
    )

    dependency = rate_limit_module.enforce_rate_limit(
        "login",
        "2/minute",
    )

    with pytest.raises(HTTPException) as exc:
        dependency(make_request())

    assert exc.value.status_code == 429
    assert exc.value.headers["Retry-After"] == "30"

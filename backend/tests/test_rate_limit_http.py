
"""HTTP-level integration tests for Redis rate limiting."""

import os
import uuid

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from redis import Redis

from types import SimpleNamespace

import app.core.rate_limit as rate_limit_module
from app.core.rate_limit import RedisSlidingWindowRateLimiter


def test_real_http_endpoint_enforces_redis_rate_limit(monkeypatch):
    """Verify actual HTTP requests receive 429 after the Redis limit."""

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

    client.ping()

    # Use a unique scope so this test cannot interfere with other tests.
    scope = f"http_integration_{uuid.uuid4().hex}"

    settings = SimpleNamespace(
        ENVIRONMENT="development",
        RATE_LIMIT_DEFAULT="3/minute",
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_settings",
        lambda: settings,
    )

    monkeypatch.setattr(
        rate_limit_module,
        "get_redis_client",
        lambda: client,
    )

    # Ensure the dependency creates a limiter for this test client.
    monkeypatch.setattr(
        rate_limit_module,
        "_redis_rate_limiter",
        None,
    )
    monkeypatch.setattr(
        rate_limit_module,
        "_redis_rate_limiter_client",
        None,
    )

    redis_key = RedisSlidingWindowRateLimiter(
        client
    )._build_redis_key(f"{scope}:testclient")

    try:
        app = FastAPI()

        @app.get(
            "/rate-limit-probe",
            dependencies=[
                Depends(
                    rate_limit_module.enforce_rate_limit(
                        scope,
                        "3/minute",
                    )
                )
            ],
        )
        def rate_limit_probe():
            return {"status": "allowed"}

        with TestClient(app) as http_client:
            # First three requests must succeed.
            for _ in range(3):
                response = http_client.get("/rate-limit-probe")

                assert response.status_code == 200
                assert response.json()["status"] == "allowed"

            # Fourth request must be rejected by Redis.
            response = http_client.get("/rate-limit-probe")

            assert response.status_code == 429
            assert "Retry-After" in response.headers

            retry_after = int(response.headers["Retry-After"])
            assert 1 <= retry_after <= 60

    finally:
        client.delete(redis_key)
        client.close()

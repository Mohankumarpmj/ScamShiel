
"""Redis connection management for ScamShield."""

import redis
from redis.exceptions import RedisError

from app.core.config import get_settings


redis_client: redis.Redis | None = None


def connect_redis() -> None:
    """Create and verify the shared Redis connection."""

    global redis_client

    if redis_client is not None:
        return

    settings = get_settings()

    client = redis.Redis.from_url(
        settings.REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
        health_check_interval=30,
    )

    try:
        client.ping()
    except RedisError as exc:
        client.close()
        raise RuntimeError(
            "Unable to connect to the Redis server."
        ) from exc

    redis_client = client


def get_redis_client() -> redis.Redis:
    """Return the initialized Redis client."""

    if redis_client is None:
        raise RuntimeError(
            "Redis client has not been initialized."
        )

    return redis_client


def close_redis() -> None:
    """Close the Redis connection gracefully."""

    global redis_client

    if redis_client is not None:
        redis_client.close()
        redis_client = None

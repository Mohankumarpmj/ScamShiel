
"""ScamShield FastAPI application entry point."""

from __future__ import annotations

import logging
import time
from collections import Counter
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.redis_client import connect_redis, close_redis
from app.services.nlp_classifier import nlp_classifier
from app.services.threat_feed import threat_feed_service


settings = get_settings()
logger = logging.getLogger(__name__)

# Lightweight Prometheus-compatible metrics store.
_REQUEST_COUNT: Counter = Counter()
_REQUEST_LATENCY_SUM: Counter = Counter()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown."""

    # Initialize the NLP classifier.
    nlp_classifier.ensure_trained()

    is_test = settings.ENVIRONMENT.lower() == "test"

    # Redis is required outside the test environment.
    # Fail startup if Redis cannot be reached.
    if not is_test:
        connect_redis()

    try:
        # Refresh threat feeds on startup (best effort).
        if not is_test:
            try:
                await threat_feed_service.refresh_feeds()
            except Exception:
                logger.warning(
                    "Threat-feed refresh failed during startup; "
                    "continuing with cached data.",
                    exc_info=True,
                )

        yield

    finally:
        # Close the Redis connection gracefully during shutdown.
        if not is_test:
            close_redis()


# Create the FastAPI application with the lifespan manager.
app = FastAPI(
    title="ScamShield API",
    description=(
        "Community-driven, multi-modal phishing, fake-job, and UPI-scam detection "
        "and awareness platform."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list + ["chrome-extension://*"],
    allow_origin_regex=r"chrome-extension://.*",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_and_metrics_middleware(request: Request, call_next):
    start = time.perf_counter()
    response: Response = await call_next(request)
    elapsed = time.perf_counter() - start

    route_key = f"{request.method}:{request.url.path}:{response.status_code}"
    _REQUEST_COUNT[route_key] += 1
    _REQUEST_LATENCY_SUM[f"{request.method}:{request.url.path}"] += elapsed

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-Process-Time-Ms"] = f"{elapsed * 1000:.2f}"

    return response


app.include_router(api_router)


@app.get("/", tags=["System"])
def root():
    return {
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "running",
        "docs": "/docs",
    }


@app.get("/health", tags=["System"])
def health_check():
    return {
        "status": "healthy",
        "threat_feed_loaded": bool(threat_feed_service.phishing_urls),
        "nlp_model_ready": nlp_classifier.is_trained,
        "nlp_backend": nlp_classifier.backend_name,
    }


@app.get("/metrics", tags=["Monitoring"])
def prometheus_metrics():
    """Expose Prometheus text metrics for Grafana dashboards."""

    lines = [
        "# HELP scamshield_http_requests_total Total HTTP requests handled by ScamShield",
        "# TYPE scamshield_http_requests_total counter",
    ]

    for key, count in _REQUEST_COUNT.items():
        method, path, status_code = key.split(":", 2)
        lines.append(
            f'scamshield_http_requests_total{{method="{method}",path="{path}",status="{status_code}"}} {count}'
        )

    lines.extend(
        [
            "# HELP scamshield_threat_feed_urls Number of cached malicious URLs in threat feed",
            "# TYPE scamshield_threat_feed_urls gauge",
            f"scamshield_threat_feed_urls {len(threat_feed_service.phishing_urls)}",
        ]
    )

    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4",
    )

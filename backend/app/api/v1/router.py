"""Aggregated API v1 router."""

from fastapi import APIRouter

from app.api.v1 import (
    analyze,
    auth,
    extension,
    indicators,
    moderation,
    reports,
    stats,
    telegram,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(analyze.router)
api_router.include_router(reports.router)
api_router.include_router(indicators.router)
api_router.include_router(moderation.router)
api_router.include_router(stats.router)
api_router.include_router(extension.router)
api_router.include_router(telegram.router)


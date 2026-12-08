"""Schemas for moderation workflow and admin audit/stats endpoints."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class ModerationReviewRequest(BaseModel):
    report_id: int
    action: str = Field(..., pattern=r"^(approve|reject|escalate|mark_under_review)$")
    notes: Optional[str] = Field(default=None, max_length=2000)


class DisputeResolveRequest(BaseModel):
    dispute_id: int
    resolution: str = Field(..., pattern=r"^(accept|dismiss)$")
    notes: Optional[str] = Field(default=None, max_length=2000)


class ModerationActionOut(BaseModel):
    id: int
    report_id: int
    moderator_id: int
    action: str
    notes: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: int
    user_id: Optional[int] = None
    action: str
    entity_type: str
    entity_id: Optional[str] = None
    details_json: str
    ip_address: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class DashboardStatsResponse(BaseModel):
    total_reports: int
    verified_reports: int
    under_review_reports: int
    total_indicators: int
    total_scans: int
    threat_feed_indicators: int
    reports_by_category: Dict[str, int]
    reports_by_city: Dict[str, int]
    risk_distribution: Dict[str, int]
    recent_verified_indicators: List[dict]


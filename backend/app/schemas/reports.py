"""Schemas for community reporting, voting, disputes, and indicator lookup."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field

from app.db.models import IndicatorStatus, IndicatorType, ReportStatus, ScamCategory


class ReportCreateRequest(BaseModel):
    indicator_type: IndicatorType
    indicator_value: str = Field(..., min_length=3, max_length=512)
    category: ScamCategory = ScamCategory.OTHER
    description: str = Field(..., min_length=10, max_length=4000)
    evidence_text: Optional[str] = Field(default=None, max_length=4000)
    city: Optional[str] = Field(default=None, max_length=100)
    related_indicators: List[str] = Field(default_factory=list, max_length=10)
    anonymous: bool = True


class ReportOut(BaseModel):
    id: int
    reporter_pseudonym: str
    indicator_type: IndicatorType
    indicator_value: str
    category: ScamCategory
    description: str
    evidence_text: Optional[str] = None
    city: Optional[str] = None
    status: ReportStatus
    upvotes: int
    downvotes: int
    duplicate_of_id: Optional[int] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class VoteRequest(BaseModel):
    vote: str = Field(..., pattern=r"^(upvote|downvote)$")


class DisputeCreateRequest(BaseModel):
    reason: str = Field(..., min_length=10, max_length=2000)
    evidence: Optional[str] = Field(default=None, max_length=2000)


class DisputeOut(BaseModel):
    id: int
    report_id: int
    claimant_pseudonym: str
    reason: str
    evidence: Optional[str] = None
    status: str
    resolution_notes: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class IndicatorOut(BaseModel):
    id: int
    indicator_type: IndicatorType
    normalized_value: str
    display_value: str
    risk_score: float
    risk_level: str
    status: IndicatorStatus
    total_reports: int
    verified_reports: int
    first_seen_at: datetime
    last_seen_at: datetime

    model_config = {"from_attributes": True}


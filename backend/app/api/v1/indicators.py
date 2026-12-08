"""Indicator search, risk lookup, and verified threat-feed endpoints."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import Indicator, IndicatorStatus, IndicatorType
from app.schemas.reports import IndicatorOut
from app.services.analysis_service import run_multimodal_analysis

router = APIRouter(tags=["Indicators & Threat Feed"])


@router.get("/indicators/search", response_model=List[IndicatorOut])
def search_indicators(
    q: str = Query(..., min_length=2, max_length=200),
    indicator_type: Optional[IndicatorType] = None,
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    query = db.query(Indicator).filter(Indicator.normalized_value.ilike(f"%{q.strip()}%"))
    if indicator_type:
        query = query.filter(Indicator.indicator_type == indicator_type)
    items = query.order_by(Indicator.total_reports.desc()).limit(limit).all()
    return [IndicatorOut.model_validate(i) for i in items]


@router.get("/indicators/{value:path}/risk")
def get_indicator_risk(value: str, db: Session = Depends(get_db)):
    clean = value.strip()
    if clean.startswith(("http://", "https://", "www.")):
        return run_multimodal_analysis(db, url=clean, source="indicator_lookup")
    if "@" in clean and "." not in clean.split("@", 1)[1]:
        return run_multimodal_analysis(db, upi_id=clean, source="indicator_lookup")
    if sum(c.isdigit() for c in clean) >= 10:
        return run_multimodal_analysis(db, phone_number=clean, source="indicator_lookup")
    return run_multimodal_analysis(db, url=clean, source="indicator_lookup")


@router.get("/feed/latest", response_model=List[IndicatorOut])
def get_latest_verified_feed(
    limit: int = Query(default=30, ge=1, le=100),
    include_unverified: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    query = db.query(Indicator)
    if not include_unverified:
        query = query.filter(
            Indicator.status.in_(
                [IndicatorStatus.VERIFIED, IndicatorStatus.POTENTIALLY_RISKY]
            )
        )
    items = query.order_by(Indicator.last_seen_at.desc()).limit(limit).all()
    return [IndicatorOut.model_validate(i) for i in items]


"""Dashboard statistics, audit logs, and threat-feed refresh endpoints."""

from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.db.database import get_db
from app.db.models import (
    AuditLog,
    Indicator,
    IndicatorStatus,
    Report,
    ReportStatus,
    ScanResult,
    ThreatFeed,
    User,
    UserRole,
    utcnow,
)
from app.schemas.moderation import AuditLogOut, DashboardStatsResponse
from app.services.threat_feed import threat_feed_service

router = APIRouter(tags=["Dashboard & Admin"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(db: Session = Depends(get_db)):
    total_reports = db.query(Report).count()
    verified_reports = db.query(Report).filter(Report.status == ReportStatus.VERIFIED).count()
    under_review_reports = (
        db.query(Report)
        .filter(Report.status.in_([ReportStatus.REPORTED, ReportStatus.UNDER_REVIEW]))
        .count()
    )
    total_indicators = db.query(Indicator).count()
    total_scans = db.query(ScanResult).count()

    cat_rows = db.query(Report.category, func.count(Report.id)).group_by(Report.category).all()
    reports_by_category = {
        (cat.value if hasattr(cat, "value") else str(cat)): count for cat, count in cat_rows
    }

    city_rows = (
        db.query(Report.city, func.count(Report.id))
        .filter(Report.city.isnot(None))
        .group_by(Report.city)
        .all()
    )
    reports_by_city = {city: count for city, count in city_rows if city}

    risk_rows = (
        db.query(ScanResult.risk_level, func.count(ScanResult.id))
        .group_by(ScanResult.risk_level)
        .all()
    )
    risk_distribution = {level: count for level, count in risk_rows}

    recent_inds = (
        db.query(Indicator)
        .filter(
            Indicator.status.in_(
                [IndicatorStatus.VERIFIED, IndicatorStatus.POTENTIALLY_RISKY]
            )
        )
        .order_by(Indicator.last_seen_at.desc())
        .limit(8)
        .all()
    )

    return DashboardStatsResponse(
        total_reports=total_reports,
        verified_reports=verified_reports,
        under_review_reports=under_review_reports,
        total_indicators=total_indicators,
        total_scans=total_scans,
        threat_feed_indicators=len(threat_feed_service.phishing_urls)
        + len(threat_feed_service.phishing_domains),
        reports_by_category=reports_by_category,
        reports_by_city=reports_by_city,
        risk_distribution=risk_distribution,
        recent_verified_indicators=[
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type.value,
                "value": ind.display_value,
                "risk_score": ind.risk_score,
                "risk_level": ind.risk_level,
                "status": ind.status.value,
                "total_reports": ind.total_reports,
            }
            for ind in recent_inds
        ],
    )


@router.get("/admin/audit-logs", response_model=List[AuditLogOut])
def get_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.MODERATOR)),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [AuditLogOut.model_validate(log) for log in logs]


@router.post("/admin/feeds/refresh")
async def refresh_threat_feeds(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN, UserRole.MODERATOR)),
):
    counts = await threat_feed_service.refresh_feeds()
    for feed in db.query(ThreatFeed).all():
        feed.last_synced_at = utcnow()
        if "OpenPhish" in feed.feed_name:
            feed.record_count = counts.get("openphish", 0) or len(threat_feed_service.phishing_urls)
        else:
            feed.record_count = counts.get("urlhaus", 0) or len(threat_feed_service.phishing_domains)
        feed.status = "synced"
    db.commit()
    return {"status": "refreshed", "counts": counts}


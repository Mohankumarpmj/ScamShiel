"""Community reporting, duplicate detection, voting, moderation, disputes, and audit logging."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import anonymize_identifier
from app.db.models import (
    AuditLog,
    Dispute,
    Indicator,
    IndicatorLink,
    IndicatorStatus,
    IndicatorType,
    ModerationAction,
    Report,
    ReportStatus,
    User,
    Vote,
    utcnow,
)
from app.schemas.reports import ReportCreateRequest
from app.services.upi_phone_analyzer import normalize_phone, normalize_upi_id
from app.services.url_analyzer import extract_domain, normalize_url


def normalize_indicator_value(indicator_type: IndicatorType, raw_value: str) -> str:
    val = raw_value.strip()
    if indicator_type == IndicatorType.URL:
        return normalize_url(val)
    if indicator_type == IndicatorType.DOMAIN:
        return extract_domain(val)
    if indicator_type == IndicatorType.UPI_ID:
        return normalize_upi_id(val)
    if indicator_type == IndicatorType.PHONE:
        return normalize_phone(val)
    if indicator_type == IndicatorType.EMAIL:
        return val.lower()
    return " ".join(val.lower().split())[:500]


def write_audit_log(
    db: Session,
    *,
    user_id: Optional[int],
    action: str,
    entity_type: str,
    entity_id: Optional[str] = None,
    details: Optional[dict] = None,
    ip_address: Optional[str] = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details_json=json.dumps(details or {}, default=str),
            ip_address=ip_address,
        )
    )


def _upsert_indicator(
    db: Session,
    indicator_type: IndicatorType,
    raw_value: str,
) -> Indicator:
    norm_val = normalize_indicator_value(indicator_type, raw_value)
    indicator = (
        db.query(Indicator)
        .filter(
            Indicator.indicator_type == indicator_type,
            Indicator.normalized_value == norm_val,
        )
        .first()
    )
    now = utcnow()
    if indicator is None:
        indicator = Indicator(
            indicator_type=indicator_type,
            normalized_value=norm_val,
            display_value=raw_value.strip()[:512],
            risk_score=35.0,
            risk_level="MEDIUM",
            status=IndicatorStatus.REPORTED,
            first_seen_at=now,
            last_seen_at=now,
            total_reports=1,
            verified_reports=0,
        )
        db.add(indicator)
        db.flush()
    else:
        indicator.last_seen_at = now
        indicator.total_reports += 1
        if indicator.total_reports >= 3 and indicator.status == IndicatorStatus.REPORTED:
            indicator.status = IndicatorStatus.POTENTIALLY_RISKY
            indicator.risk_score = max(indicator.risk_score, 55.0)
            indicator.risk_level = "HIGH"
    return indicator


def _infer_indicator_type(val: str) -> IndicatorType:
    low = val.strip().lower()
    if low.startswith(("http://", "https://", "www.")):
        return IndicatorType.URL
    if "@" in low and "." not in low.split("@", 1)[1]:
        return IndicatorType.UPI_ID
    if "@" in low:
        return IndicatorType.EMAIL
    digits = sum(ch.isdigit() for ch in low)
    if digits >= 10:
        return IndicatorType.PHONE
    return IndicatorType.DOMAIN


def submit_report(
    db: Session,
    payload: ReportCreateRequest,
    current_user: Optional[User],
    ip_address: Optional[str] = None,
) -> Report:
    norm_val = normalize_indicator_value(payload.indicator_type, payload.indicator_value)

    if current_user and not payload.anonymous:
        pseudonym = current_user.username
    elif current_user:
        pseudonym = anonymize_identifier(f"user:{current_user.id}")
    else:
        pseudonym = anonymize_identifier(f"ip:{ip_address or 'unknown'}")

    # Duplicate-report detection within last 24 hours for same indicator & reporter
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    recent_same = (
        db.query(Report)
        .filter(
            Report.indicator_type == payload.indicator_type,
            Report.indicator_value == norm_val,
            Report.created_at >= cutoff,
        )
        .order_by(Report.created_at.asc())
        .first()
    )
    duplicate_of_id: Optional[int] = None
    if recent_same:
        if recent_same.reporter_pseudonym == pseudonym:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="You have already reported this indicator within the last 24 hours.",
            )
        duplicate_of_id = recent_same.id

    indicator = _upsert_indicator(db, payload.indicator_type, payload.indicator_value)

    # If URL reported, also track & link its parent domain indicator
    if payload.indicator_type == IndicatorType.URL:
        domain = extract_domain(payload.indicator_value)
        if domain:
            dom_ind = _upsert_indicator(db, IndicatorType.DOMAIN, domain)
            if dom_ind.id != indicator.id:
                existing_link = (
                    db.query(IndicatorLink)
                    .filter(
                        IndicatorLink.source_indicator_id == indicator.id,
                        IndicatorLink.target_indicator_id == dom_ind.id,
                    )
                    .first()
                )
                if not existing_link:
                    db.add(
                        IndicatorLink(
                            source_indicator_id=indicator.id,
                            target_indicator_id=dom_ind.id,
                            campaign_label=payload.category.value,
                        )
                    )

    # Link any related indicators submitted together
    for rel_val in payload.related_indicators:
        rel_val = rel_val.strip()
        if not rel_val:
            continue
        rel_type = _infer_indicator_type(rel_val)
        rel_ind = _upsert_indicator(db, rel_type, rel_val)
        if rel_ind.id != indicator.id:
            a, b = min(indicator.id, rel_ind.id), max(indicator.id, rel_ind.id)
            link = (
                db.query(IndicatorLink)
                .filter(
                    IndicatorLink.source_indicator_id == a,
                    IndicatorLink.target_indicator_id == b,
                )
                .first()
            )
            if link:
                link.co_occurrence_count += 1
            else:
                db.add(
                    IndicatorLink(
                        source_indicator_id=a,
                        target_indicator_id=b,
                        campaign_label=payload.category.value,
                    )
                )

    report = Report(
        reporter_id=current_user.id if current_user else None,
        reporter_pseudonym=pseudonym,
        indicator_id=indicator.id,
        indicator_type=payload.indicator_type,
        indicator_value=norm_val,
        category=payload.category,
        description=payload.description.strip(),
        evidence_text=payload.evidence_text.strip() if payload.evidence_text else None,
        city=payload.city.strip() if payload.city else None,
        status=ReportStatus.UNDER_REVIEW if indicator.total_reports >= 2 else ReportStatus.REPORTED,
        duplicate_of_id=duplicate_of_id,
    )
    db.add(report)
    db.flush()

    write_audit_log(
        db,
        user_id=current_user.id if current_user else None,
        action="report.submit",
        entity_type="report",
        entity_id=str(report.id),
        details={"indicator_type": payload.indicator_type.value, "category": payload.category.value},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(report)
    return report


def cast_vote(
    db: Session,
    report_id: int,
    user: User,
    vote_str: str,
    ip_address: Optional[str] = None,
) -> Report:
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    existing = (
        db.query(Vote)
        .filter(Vote.report_id == report_id, Vote.user_id == user.id)
        .first()
    )
    if existing:
        if existing.vote == vote_str:
            return report
        if existing.vote == "upvote":
            report.upvotes = max(0, report.upvotes - 1)
        else:
            report.downvotes = max(0, report.downvotes - 1)
        existing.vote = vote_str
    else:
        db.add(Vote(report_id=report_id, user_id=user.id, vote=vote_str, weight=1.0))

    if vote_str == "upvote":
        report.upvotes += 1
    else:
        report.downvotes += 1

    # Escalate to under_review when community upvotes reach threshold
    if report.upvotes - report.downvotes >= 3 and report.status == ReportStatus.REPORTED:
        report.status = ReportStatus.UNDER_REVIEW

    write_audit_log(
        db,
        user_id=user.id,
        action="report.vote",
        entity_type="report",
        entity_id=str(report.id),
        details={"vote": vote_str},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(report)
    return report


def moderate_report(
    db: Session,
    report_id: int,
    moderator: User,
    action: str,
    notes: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Report:
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    indicator = db.query(Indicator).filter(Indicator.id == report.indicator_id).first()

    if action == "approve":
        report.status = ReportStatus.VERIFIED
        if indicator:
            indicator.status = IndicatorStatus.VERIFIED
            indicator.verified_reports += 1
            indicator.risk_score = max(indicator.risk_score, 85.0)
            indicator.risk_level = "CRITICAL"
    elif action == "reject":
        report.status = ReportStatus.REJECTED
        if indicator and indicator.verified_reports == 0:
            indicator.status = IndicatorStatus.SAFE
            indicator.risk_score = min(indicator.risk_score, 15.0)
            indicator.risk_level = "LOW"
    elif action in ("escalate", "mark_under_review"):
        report.status = ReportStatus.UNDER_REVIEW
        if indicator and indicator.status == IndicatorStatus.REPORTED:
            indicator.status = IndicatorStatus.UNDER_REVIEW

    db.add(
        ModerationAction(
            report_id=report.id,
            moderator_id=moderator.id,
            action=action,
            notes=notes,
        )
    )
    write_audit_log(
        db,
        user_id=moderator.id,
        action=f"moderation.{action}",
        entity_type="report",
        entity_id=str(report.id),
        details={"notes": notes},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(report)
    return report


def create_dispute(
    db: Session,
    report_id: int,
    reason: str,
    evidence: Optional[str],
    current_user: Optional[User],
    ip_address: Optional[str] = None,
) -> Dispute:
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    pseudonym = (
        anonymize_identifier(f"user:{current_user.id}")
        if current_user
        else anonymize_identifier(f"ip:{ip_address or 'unknown'}")
    )
    dispute = Dispute(
        report_id=report.id,
        claimant_pseudonym=pseudonym,
        reason=reason.strip(),
        evidence=evidence.strip() if evidence else None,
        status="open",
    )
    report.status = ReportStatus.DISPUTED
    if report.indicator_id:
        ind = db.query(Indicator).filter(Indicator.id == report.indicator_id).first()
        if ind and ind.status != IndicatorStatus.VERIFIED:
            ind.status = IndicatorStatus.DISPUTED

    db.add(dispute)
    write_audit_log(
        db,
        user_id=current_user.id if current_user else None,
        action="report.dispute",
        entity_type="report",
        entity_id=str(report.id),
        details={"reason": reason[:120]},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(dispute)
    return dispute


def resolve_dispute(
    db: Session,
    dispute_id: int,
    moderator: User,
    resolution: str,
    notes: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> Dispute:
    dispute = db.query(Dispute).filter(Dispute.id == dispute_id).first()
    if not dispute:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Dispute not found.")

    report = db.query(Report).filter(Report.id == dispute.report_id).first()
    if resolution == "accept":
        dispute.status = "accepted"
        if report:
            report.status = ReportStatus.REJECTED
            if report.indicator_id:
                ind = db.query(Indicator).filter(Indicator.id == report.indicator_id).first()
                if ind:
                    ind.status = IndicatorStatus.SAFE
                    ind.risk_score = 10.0
                    ind.risk_level = "LOW"
    else:
        dispute.status = "dismissed"
        if report:
            report.status = ReportStatus.UNDER_REVIEW

    dispute.resolution_notes = notes
    write_audit_log(
        db,
        user_id=moderator.id,
        action=f"dispute.{resolution}",
        entity_type="dispute",
        entity_id=str(dispute.id),
        details={"notes": notes},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(dispute)
    return dispute


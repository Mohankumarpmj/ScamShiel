"""Moderator review and dispute-resolution endpoints."""

from typing import List

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.security import require_roles
from app.db.database import get_db
from app.db.models import Dispute, Report, ReportStatus, User, UserRole
from app.schemas.moderation import DisputeResolveRequest, ModerationReviewRequest
from app.schemas.reports import DisputeOut, ReportOut
from app.services.report_service import moderate_report, resolve_dispute

router = APIRouter(prefix="/moderation", tags=["Moderation"])


@router.get("/queue", response_model=List[ReportOut])
def get_moderation_queue(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.MODERATOR, UserRole.ADMIN)),
):
    items = (
        db.query(Report)
        .filter(
            Report.status.in_(
                [ReportStatus.REPORTED, ReportStatus.UNDER_REVIEW, ReportStatus.DISPUTED]
            )
        )
        .order_by(Report.upvotes.desc(), Report.created_at.desc())
        .limit(100)
        .all()
    )
    return [ReportOut.model_validate(r) for r in items]


@router.post("/review", response_model=ReportOut)
def review_report(
    payload: ModerationReviewRequest,
    request: Request,
    db: Session = Depends(get_db),
    moderator: User = Depends(require_roles(UserRole.MODERATOR, UserRole.ADMIN)),
):
    report = moderate_report(
        db,
        report_id=payload.report_id,
        moderator=moderator,
        action=payload.action,
        notes=payload.notes,
        ip_address=request.client.host if request.client else None,
    )
    return ReportOut.model_validate(report)


@router.get("/disputes", response_model=List[DisputeOut])
def list_disputes(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.MODERATOR, UserRole.ADMIN)),
):
    disputes = db.query(Dispute).order_by(Dispute.created_at.desc()).limit(100).all()
    return [DisputeOut.model_validate(d) for d in disputes]


@router.post("/disputes/resolve", response_model=DisputeOut)
def resolve_dispute_endpoint(
    payload: DisputeResolveRequest,
    request: Request,
    db: Session = Depends(get_db),
    moderator: User = Depends(require_roles(UserRole.MODERATOR, UserRole.ADMIN)),
):
    dispute = resolve_dispute(
        db,
        dispute_id=payload.dispute_id,
        moderator=moderator,
        resolution=payload.resolution,
        notes=payload.notes,
        ip_address=request.client.host if request.client else None,
    )
    return DisputeOut.model_validate(dispute)


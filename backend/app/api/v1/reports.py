"""Community report submission, listing, voting, and dispute endpoints."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import enforce_rate_limit
from app.core.security import get_current_user, get_current_user_optional
from app.db.database import get_db
from app.db.models import Report, ReportStatus, ScamCategory, User
from app.schemas.reports import (
    DisputeCreateRequest,
    DisputeOut,
    ReportCreateRequest,
    ReportOut,
    VoteRequest,
)
from app.services.report_service import (
    cast_vote,
    create_dispute,
    submit_report,
)

router = APIRouter(prefix="/reports", tags=["Community Reports"])
settings = get_settings()


@router.post(
    "",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("report_submit", settings.RATE_LIMIT_REPORT))],
)
def create_report(
    payload: ReportCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    report = submit_report(
        db,
        payload,
        current_user=current_user,
        ip_address=request.client.host if request.client else None,
    )
    return ReportOut.model_validate(report)


@router.get("", response_model=List[ReportOut])
def list_reports(
    category: Optional[ScamCategory] = None,
    status_filter: Optional[ReportStatus] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Report)
    if category:
        query = query.filter(Report.category == category)
    if status_filter:
        query = query.filter(Report.status == status_filter)
    reports = query.order_by(Report.created_at.desc()).offset(offset).limit(limit).all()
    return [ReportOut.model_validate(r) for r in reports]


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: int, db: Session = Depends(get_db)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return ReportOut.model_validate(report)


@router.post("/{report_id}/vote", response_model=ReportOut)
def vote_on_report(
    report_id: int,
    payload: VoteRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    report = cast_vote(
        db,
        report_id=report_id,
        user=current_user,
        vote_str=payload.vote,
        ip_address=request.client.host if request.client else None,
    )
    return ReportOut.model_validate(report)


@router.post(
    "/{report_id}/dispute",
    response_model=DisputeOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("report_dispute", "10/minute"))],
)
def dispute_report(
    report_id: int,
    payload: DisputeCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_current_user_optional),
):
    dispute = create_dispute(
        db,
        report_id=report_id,
        reason=payload.reason,
        evidence=payload.evidence,
        current_user=current_user,
        ip_address=request.client.host if request.client else None,
    )
    return DisputeOut.model_validate(dispute)


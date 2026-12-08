"""Browser-extension real-time URL lookup endpoint."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import enforce_rate_limit
from app.db.database import get_db
from app.schemas.analysis import ExtensionCheckResponse
from app.services.analysis_service import run_url_scan

router = APIRouter(prefix="/extension", tags=["Browser Extension"])
settings = get_settings()


@router.get(
    "/check",
    response_model=ExtensionCheckResponse,
    dependencies=[Depends(enforce_rate_limit("extension_check", "120/minute"))],
)
def extension_check_url(
    url: str = Query(..., min_length=3, max_length=2048),
    db: Session = Depends(get_db),
):
    if url.startswith(("chrome://", "about:", "edge://", "chrome-extension://")):
        return ExtensionCheckResponse(
            url=url,
            domain="browser-internal",
            risk_score=0,
            risk_level="LOW",
            should_warn=False,
            verdict="Internal browser page.",
            reasons=[],
            recommendation="Safe internal browser page.",
        )
    if len(url) > settings.MAX_URL_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL exceeds maximum supported length.",
        )

    res = run_url_scan(db, url, source="chrome_extension")
    reasons = [s["signal"] for s in res["signals"] if s["points"] > 0][:4]
    should_warn = res["risk_score"] >= 50 or res["is_known_phishing"]

    return ExtensionCheckResponse(
        url=res["normalized_url"],
        domain=res["domain"],
        risk_score=res["risk_score"],
        risk_level=res["risk_level"],
        should_warn=should_warn,
        verdict=res["verdict"],
        reasons=reasons,
        recommendation=res["recommendation"],
    )


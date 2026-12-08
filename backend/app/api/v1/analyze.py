"""Multi-modal scam analysis, URL scanning, image OCR/QR, and bulk screening endpoints."""

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import enforce_rate_limit
from app.db.database import get_db
from app.schemas.analysis import (
    BulkAnalyzeRequest,
    BulkAnalyzeResponse,
    BulkAnalyzeResultItem,
    MultiModalAnalyzeRequest,
    MultiModalAnalyzeResponse,
    URLScanRequest,
    URLScanResponse,
)
from app.services.analysis_service import run_multimodal_analysis, run_url_scan
from app.services.nlp_classifier import nlp_classifier
from app.services.ocr_qr_service import extract_from_image_bytes, get_capabilities

router = APIRouter(tags=["Analysis & Detection"])
settings = get_settings()

ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/bmp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB


@router.post(
    "/scan/url",
    response_model=URLScanResponse,
    dependencies=[Depends(enforce_rate_limit("scan_url", settings.RATE_LIMIT_ANALYZE))],
)
def scan_url_endpoint(payload: URLScanRequest, db: Session = Depends(get_db)):
    if len(payload.url) > settings.MAX_URL_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL exceeds maximum supported length.",
        )
    result = run_url_scan(db, payload.url, source="api_url")
    return URLScanResponse(**result)


@router.post(
    "/analyze",
    response_model=MultiModalAnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit("analyze", settings.RATE_LIMIT_ANALYZE))],
)
def analyze_multimodal_endpoint(
    payload: MultiModalAnalyzeRequest,
    db: Session = Depends(get_db),
):
    if not any([payload.url, payload.upi_id, payload.phone_number, payload.message, payload.qr_payload]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least one input: url, upi_id, phone_number, message, or qr_payload.",
        )
    result = run_multimodal_analysis(
        db,
        url=payload.url,
        upi_id=payload.upi_id,
        phone_number=payload.phone_number,
        message=payload.message,
        qr_payload=payload.qr_payload,
        source=payload.source,
    )
    return MultiModalAnalyzeResponse(**result)


@router.post(
    "/analyze/image",
    response_model=MultiModalAnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit("analyze_image", settings.RATE_LIMIT_ANALYZE))],
)
async def analyze_image_endpoint(
    file: UploadFile = File(...),
    message: str | None = Form(default=None),
    url: str | None = Form(default=None),
    upi_id: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    if file.content_type and file.content_type.lower() not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported image format. Upload PNG, JPEG, WEBP, or BMP.",
        )
    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(raw_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Image size must be 5 MB or less.",
        )

    try:
        extracted = extract_from_image_bytes(raw_bytes)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not decode uploaded image: {exc}",
        ) from exc

    result = run_multimodal_analysis(
        db,
        url=url,
        upi_id=upi_id,
        message=message,
        ocr_text=extracted["ocr_text"] or None,
        decoded_qr_payloads=extracted["qr_payloads"],
        source="image_ocr_qr",
    )
    if extracted["warnings"] and not extracted["ocr_text"] and not extracted["qr_payloads"] and not message:
        result["signals"].append(
            {
                "component": "ocr_qr",
                "signal": "OCR/QR native engine note",
                "points": 0.0,
                "explanation": " ".join(extracted["warnings"]),
                "severity": "info",
            }
        )
    return MultiModalAnalyzeResponse(**result)


@router.post(
    "/analyze/bulk",
    response_model=BulkAnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit("analyze_bulk", "15/minute"))],
)
def analyze_bulk_endpoint(
    payload: BulkAnalyzeRequest,
    db: Session = Depends(get_db),
):
    """Placement-cell bulk screening for multiple internship/job messages or URLs."""
    results = []
    high_count = 0
    for idx, item in enumerate(payload.items):
        res = run_multimodal_analysis(
            db,
            url=item.url,
            upi_id=item.upi_id,
            phone_number=item.phone_number,
            message=item.message,
            source="placement_bulk",
        )
        if res["risk_level"] in ("HIGH", "CRITICAL"):
            high_count += 1
        reasons = [s["signal"] for s in res["signals"][:3]] or ["No strong scam indicators found"]
        results.append(
            BulkAnalyzeResultItem(
                label=item.label or f"Item #{idx + 1}",
                risk_score=res["risk_score"],
                risk_level=res["risk_level"],
                predicted_category=res["predicted_category"],
                verdict=res["verdict"],
                top_reasons=reasons,
            )
        )
    return BulkAnalyzeResponse(
        total_checked=len(results),
        high_or_critical_count=high_count,
        results=results,
    )


@router.get("/analyze/capabilities")
def get_analysis_capabilities():
    nlp_classifier.ensure_trained()
    return {
        **get_capabilities(),
        "nlp_backend": nlp_classifier.backend_name,
        "nlp_metrics": nlp_classifier.training_metrics,
    }


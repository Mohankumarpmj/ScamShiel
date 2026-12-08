"""Schemas for multi-modal analysis, URL scanning, OCR/QR, and risk scoring."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SignalItem(BaseModel):
    component: str
    signal: str
    points: float
    explanation: str
    severity: str = "info"  # info | low | medium | high | critical


class ComponentBreakdown(BaseModel):
    domain_score_d: float = 0.0
    threat_feed_score_f: float = 0.0
    nlp_score_n: float = 0.0
    community_score_c: float = 0.0
    qr_score_q: float = 0.0
    correlation_score_m: float = 0.0
    weighted_score: float = 0.0
    active_normalized_score: float = 0.0


class ExtractedEntities(BaseModel):
    urls: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    upi_ids: List[str] = Field(default_factory=list)
    phone_numbers: List[str] = Field(default_factory=list)
    qr_payloads: List[str] = Field(default_factory=list)


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)


class URLScanResponse(BaseModel):
    submitted_url: str
    normalized_url: str
    domain: str
    risk_score: int
    risk_level: str
    verdict: str
    recommendation: str
    is_known_phishing: bool
    signals: List[SignalItem]
    breakdown: ComponentBreakdown
    domain_details: Dict[str, Any] = Field(default_factory=dict)


class MultiModalAnalyzeRequest(BaseModel):
    url: Optional[str] = Field(default=None, max_length=2048)
    upi_id: Optional[str] = Field(default=None, max_length=150)
    phone_number: Optional[str] = Field(default=None, max_length=32)
    message: Optional[str] = Field(default=None, max_length=8000)
    qr_payload: Optional[str] = Field(default=None, max_length=2048)
    source: str = Field(default="web", max_length=50)


class MultiModalAnalyzeResponse(BaseModel):
    scan_id: Optional[int] = None
    risk_score: int
    risk_level: str
    verdict: str
    recommendation: str
    predicted_category: str
    nlp_probability: float
    extracted_entities: ExtractedEntities
    correlated_entities_count: int
    signals: List[SignalItem]
    breakdown: ComponentBreakdown
    community_summary: Dict[str, Any] = Field(default_factory=dict)
    ocr_text: Optional[str] = None
    analyzed_at: datetime


class BulkAnalyzeItem(BaseModel):
    label: Optional[str] = None
    url: Optional[str] = None
    message: Optional[str] = None
    upi_id: Optional[str] = None
    phone_number: Optional[str] = None


class BulkAnalyzeRequest(BaseModel):
    items: List[BulkAnalyzeItem] = Field(..., min_length=1, max_length=50)


class BulkAnalyzeResultItem(BaseModel):
    label: Optional[str] = None
    risk_score: int
    risk_level: str
    predicted_category: str
    verdict: str
    top_reasons: List[str]


class BulkAnalyzeResponse(BaseModel):
    total_checked: int
    high_or_critical_count: int
    results: List[BulkAnalyzeResultItem]


class ExtensionCheckResponse(BaseModel):
    url: str
    domain: str
    risk_score: int
    risk_level: str
    should_warn: bool
    verdict: str
    reasons: List[str]
    recommendation: str


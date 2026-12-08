"""Unit tests for mathematical weighted risk scoring and time-decayed community score."""

from datetime import datetime, timedelta, timezone

from app.db.models import IndicatorType, Report, ReportStatus, ScamCategory
from app.services.correlation_engine import compute_time_decayed_community_score
from app.services.risk_engine import classify_risk_level, compute_final_risk_score, compute_qr_score


def test_section8_example_exact_weighted_formula():
    # Example from Proposal Section 8:
    # D=80, F=0, N=85, C=40, Q=50, M=60 -> 20 + 0 + 17 + 6 + 5 + 3 = 51 (HIGH)
    res = compute_final_risk_score(
        domain_score_d=80,
        feed_score_f=0,
        nlp_score_n=85,
        community_score_c=40,
        qr_score_q=50,
        correlation_score_m=60,
    )
    assert res["breakdown"]["weighted_score"] == 51.0
    assert res["final_score"] == 51
    assert res["risk_level"] == "HIGH"


def test_qr_scoring_levels():
    assert compute_qr_score([], False, False, False) == 0.0
    assert compute_qr_score(["upi://pay?pa=scam@ybl"], True, True, False) == 80.0
    assert compute_qr_score(["upi://pay?pa=unknown@ybl"], False, True, False) == 50.0
    assert compute_qr_score(["https://unknown-site.com"], False, False, True) == 20.0


def test_time_decayed_community_score_decays_with_age():
    now = datetime.now(timezone.utc)
    recent_report = Report(
        indicator_type=IndicatorType.UPI_ID,
        indicator_value="scam@ybl",
        category=ScamCategory.UPI_FRAUD,
        description="Recent scam",
        status=ReportStatus.VERIFIED,
        upvotes=5,
        downvotes=0,
        created_at=now - timedelta(days=1),
    )
    old_report = Report(
        indicator_type=IndicatorType.UPI_ID,
        indicator_value="scam@ybl",
        category=ScamCategory.UPI_FRAUD,
        description="Old scam",
        status=ReportStatus.VERIFIED,
        upvotes=5,
        downvotes=0,
        created_at=now - timedelta(days=90),
    )
    assert compute_time_decayed_community_score([recent_report]) > compute_time_decayed_community_score([old_report])
    assert classify_risk_level(82) == "CRITICAL"
    assert classify_risk_level(12) == "LOW"


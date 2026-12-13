"""Unit tests for mathematical weighted risk scoring and time-decayed community score."""

from datetime import datetime, timedelta, timezone

from app.db.models import IndicatorType, Report, ReportStatus, ScamCategory
from app.services.correlation_engine import (
    compute_time_decayed_community_score,
    correlate_entities,
)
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


def test_correlation_does_not_double_count_suspicious_url(test_db_session):
    result = correlate_entities(
        test_db_session,
        urls=["https://unknown-suspicious.example/pay"],
        upi_ids=[],
        phone_numbers=[],
        has_suspicious_nlp=True,
        has_suspicious_url=True,
    )
    assert result["correlated_entities_count"] == 2
    assert result["correlation_score_m"] == 40.0


def test_correlation_counts_independent_url_upi_and_phone(test_db_session):
    url_upi = correlate_entities(
        test_db_session,
        urls=["https://unknown.example/login"],
        upi_ids=["unknown@upi"],
        phone_numbers=[],
    )
    assert url_upi["correlated_entities_count"] == 2

    url_upi_phone = correlate_entities(
        test_db_session,
        urls=["https://unknown.example/login"],
        upi_ids=["unknown@upi"],
        phone_numbers=["+919876543210"],
    )
    assert url_upi_phone["correlated_entities_count"] >= 3
    assert url_upi_phone["correlation_score_m"] >= 60.0


def test_threat_feed_is_active_only_for_a_match():
    no_match = compute_final_risk_score(
        domain_score_d=63.25,
        feed_score_f=0.0,
        nlp_score_n=80.68,
        correlation_score_m=40.0,
        active_modalities={"D": True, "F": False, "N": True, "C": False, "Q": False, "M": True},
    )
    with_match = compute_final_risk_score(
        domain_score_d=63.25,
        feed_score_f=100.0,
        nlp_score_n=80.68,
        correlation_score_m=40.0,
        active_modalities={"D": True, "F": True, "N": True, "C": False, "Q": False, "M": True},
    )
    assert no_match["final_score"] < with_match["final_score"]


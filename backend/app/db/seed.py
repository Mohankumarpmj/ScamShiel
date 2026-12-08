"""Initial database seeding for demo accounts, threat feeds, and community scam reports."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import anonymize_identifier, hash_password
from app.db.models import (
    Indicator,
    IndicatorLink,
    IndicatorStatus,
    IndicatorType,
    Report,
    ReportStatus,
    ScamCategory,
    ThreatFeed,
    User,
    UserRole,
    utcnow,
)
from app.services.threat_feed import threat_feed_service


def seed_database(db: Session) -> None:
    """Populate initial demo users, threat feed metadata, and sample reports if DB is empty."""
    settings = get_settings()

    if db.query(ThreatFeed).count() == 0:
        db.add_all(
            [
                ThreatFeed(
                    feed_name="OpenPhish Community Feed",
                    feed_url=settings.OPENPHISH_FEED_URL,
                    last_synced_at=utcnow(),
                    record_count=len(threat_feed_service.phishing_urls),
                    status="active",
                ),
                ThreatFeed(
                    feed_name="URLhaus Malicious URLs",
                    feed_url=settings.URLHAUS_FEED_URL,
                    last_synced_at=utcnow(),
                    record_count=len(threat_feed_service.phishing_domains),
                    status="active",
                ),
            ]
        )
        db.commit()

    if db.query(User).count() > 0:
        return

    student = User(
        email="student@scamshield.in",
        username="arjun_student",
        hashed_password=hash_password("Student@123"),
        role=UserRole.USER,
    )
    moderator = User(
        email="moderator@scamshield.in",
        username="priya_mod",
        hashed_password=hash_password("Moderator@123"),
        role=UserRole.MODERATOR,
    )
    admin = User(
        email="admin@scamshield.in",
        username="scamshield_admin",
        hashed_password=hash_password("Admin@1234"),
        role=UserRole.ADMIN,
    )
    db.add_all([student, moderator, admin])
    db.flush()

    # Seed correlated fake-internship campaign (URL + UPI + Phone)
    ind_url = Indicator(
        indicator_type=IndicatorType.URL,
        normalized_value="https://infosys-careers-portal.xyz/apply",
        display_value="https://infosys-careers-portal.xyz/apply",
        risk_score=91.0,
        risk_level="CRITICAL",
        status=IndicatorStatus.VERIFIED,
        total_reports=5,
        verified_reports=2,
    )
    ind_upi = Indicator(
        indicator_type=IndicatorType.UPI_ID,
        normalized_value="hr.onboarding@ybl",
        display_value="hr.onboarding@ybl",
        risk_score=86.0,
        risk_level="CRITICAL",
        status=IndicatorStatus.VERIFIED,
        total_reports=4,
        verified_reports=1,
    )
    ind_phone = Indicator(
        indicator_type=IndicatorType.PHONE,
        normalized_value="+919876543210",
        display_value="+91 98765 43210",
        risk_score=74.0,
        risk_level="HIGH",
        status=IndicatorStatus.UNDER_REVIEW,
        total_reports=3,
        verified_reports=0,
    )
    ind_phish = Indicator(
        indicator_type=IndicatorType.URL,
        normalized_value="https://sbi-yono-kyc-update.xyz/login",
        display_value="https://sbi-yono-kyc-update.xyz/login",
        risk_score=95.0,
        risk_level="CRITICAL",
        status=IndicatorStatus.VERIFIED,
        total_reports=7,
        verified_reports=3,
    )
    ind_delivery = Indicator(
        indicator_type=IndicatorType.URL,
        normalized_value="https://indiapost-track-kyc.xyz/pay",
        display_value="https://indiapost-track-kyc.xyz/pay",
        risk_score=82.0,
        risk_level="CRITICAL",
        status=IndicatorStatus.POTENTIALLY_RISKY,
        total_reports=3,
        verified_reports=0,
    )
    ind_upi_refund = Indicator(
        indicator_type=IndicatorType.UPI_ID,
        normalized_value="refund.helpdesk@okicici",
        display_value="refund.helpdesk@okicici",
        risk_score=78.0,
        risk_level="CRITICAL",
        status=IndicatorStatus.VERIFIED,
        total_reports=4,
        verified_reports=1,
    )
    db.add_all([ind_url, ind_upi, ind_phone, ind_phish, ind_delivery, ind_upi_refund])
    db.flush()

    db.add_all(
        [
            IndicatorLink(
                source_indicator_id=ind_url.id,
                target_indicator_id=ind_upi.id,
                campaign_label="fake_job",
                co_occurrence_count=4,
            ),
            IndicatorLink(
                source_indicator_id=ind_upi.id,
                target_indicator_id=ind_phone.id,
                campaign_label="fake_job",
                co_occurrence_count=3,
            ),
        ]
    )

    db.add_all(
        [
            Report(
                reporter_id=student.id,
                reporter_pseudonym=anonymize_identifier(f"user:{student.id}"),
                indicator_id=ind_url.id,
                indicator_type=IndicatorType.URL,
                indicator_value=ind_url.normalized_value,
                category=ScamCategory.FAKE_JOB,
                description="WhatsApp message claiming Infosys WFH internship asking Rs 499 registration fee via UPI.",
                evidence_text="Congratulations! Selected for Infosys internship. Pay Rs 499 to hr.onboarding@ybl today.",
                city="Bengaluru",
                status=ReportStatus.VERIFIED,
                upvotes=9,
                downvotes=0,
            ),
            Report(
                reporter_id=student.id,
                reporter_pseudonym=anonymize_identifier(f"user:{student.id}"),
                indicator_id=ind_upi.id,
                indicator_type=IndicatorType.UPI_ID,
                indicator_value=ind_upi.normalized_value,
                category=ScamCategory.FAKE_JOB,
                description="UPI ID used to collect fake internship kit and verification fees from B.Tech students.",
                city="Pune",
                status=ReportStatus.VERIFIED,
                upvotes=6,
                downvotes=0,
            ),
            Report(
                reporter_id=student.id,
                reporter_pseudonym=anonymize_identifier("seed:r3"),
                indicator_id=ind_phish.id,
                indicator_type=IndicatorType.URL,
                indicator_value=ind_phish.normalized_value,
                category=ScamCategory.PHISHING,
                description="SMS warning that SBI YONO account will be suspended unless PAN and OTP are entered.",
                city="Hyderabad",
                status=ReportStatus.VERIFIED,
                upvotes=12,
                downvotes=1,
            ),
            Report(
                reporter_id=None,
                reporter_pseudonym=anonymize_identifier("seed:r4"),
                indicator_id=ind_delivery.id,
                indicator_type=IndicatorType.URL,
                indicator_value=ind_delivery.normalized_value,
                category=ScamCategory.DELIVERY_KYC,
                description="Fake India Post SMS requesting Rs 25 redelivery fee and card details.",
                city="Chennai",
                status=ReportStatus.UNDER_REVIEW,
                upvotes=4,
                downvotes=0,
            ),
            Report(
                reporter_id=None,
                reporter_pseudonym=anonymize_identifier("seed:r5"),
                indicator_id=ind_upi_refund.id,
                indicator_type=IndicatorType.UPI_ID,
                indicator_value=ind_upi_refund.normalized_value,
                category=ScamCategory.UPI_FRAUD,
                description="Fraudulent QR code sent on Telegram claiming cashback refund of Rs 2500.",
                city="Delhi",
                status=ReportStatus.VERIFIED,
                upvotes=7,
                downvotes=0,
            ),
            Report(
                reporter_id=None,
                reporter_pseudonym=anonymize_identifier("seed:r6"),
                indicator_id=ind_phone.id,
                indicator_type=IndicatorType.PHONE,
                indicator_value=ind_phone.normalized_value,
                category=ScamCategory.FAKE_JOB,
                description="Caller impersonating HR manager demanding immediate Rs 799 security deposit.",
                city="Mumbai",
                status=ReportStatus.REPORTED,
                upvotes=2,
                downvotes=0,
            ),
        ]
    )
    db.commit()


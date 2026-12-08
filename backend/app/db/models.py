"""SQLAlchemy ORM models matching ScamShield system architecture."""

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.db.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UserRole(str, enum.Enum):
    USER = "user"
    MODERATOR = "moderator"
    ADMIN = "admin"


class IndicatorType(str, enum.Enum):
    URL = "url"
    DOMAIN = "domain"
    UPI_ID = "upi_id"
    PHONE = "phone"
    EMAIL = "email"
    MESSAGE = "message"


class IndicatorStatus(str, enum.Enum):
    REPORTED = "reported"
    UNDER_REVIEW = "under_review"
    POTENTIALLY_RISKY = "potentially_risky"
    VERIFIED = "verified"
    DISPUTED = "disputed"
    SAFE = "safe"


class ReportStatus(str, enum.Enum):
    REPORTED = "reported"
    UNDER_REVIEW = "under_review"
    VERIFIED = "verified"
    REJECTED = "rejected"
    DISPUTED = "disputed"


class ScamCategory(str, enum.Enum):
    PHISHING = "phishing"
    FAKE_JOB = "fake_job"
    UPI_FRAUD = "upi_fraud"
    LOAN_FRAUD = "loan_fraud"
    LOTTERY_SCAM = "lottery_scam"
    DELIVERY_KYC = "delivery_kyc"
    RENTAL_SCAM = "rental_scam"
    OTHER = "other"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.USER, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    reports = relationship("Report", back_populates="reporter")
    votes = relationship("Vote", back_populates="user")


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "normalized_value", name="uq_indicator_type_val"),
    )

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(Enum(IndicatorType), nullable=False, index=True)
    normalized_value = Column(String(512), nullable=False, index=True)
    display_value = Column(String(512), nullable=False)
    risk_score = Column(Float, default=0.0, nullable=False)
    risk_level = Column(String(20), default="LOW", nullable=False)
    status = Column(Enum(IndicatorStatus), default=IndicatorStatus.REPORTED, nullable=False)
    first_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    total_reports = Column(Integer, default=0, nullable=False)
    verified_reports = Column(Integer, default=0, nullable=False)

    reports = relationship("Report", back_populates="indicator")


class IndicatorLink(Base):
    """Links co-occurring indicators into a correlated scam campaign."""

    __tablename__ = "indicator_links"
    __table_args__ = (
        UniqueConstraint("source_indicator_id", "target_indicator_id", name="uq_indicator_link"),
    )

    id = Column(Integer, primary_key=True, index=True)
    source_indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=False, index=True)
    target_indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=False, index=True)
    campaign_label = Column(String(120), nullable=True)
    co_occurrence_count = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    reporter_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    reporter_pseudonym = Column(String(64), nullable=False, default="anon-guest")
    indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=True, index=True)
    indicator_type = Column(Enum(IndicatorType), nullable=False)
    indicator_value = Column(String(512), nullable=False, index=True)
    category = Column(Enum(ScamCategory), default=ScamCategory.OTHER, nullable=False)
    description = Column(Text, nullable=False)
    evidence_text = Column(Text, nullable=True)
    city = Column(String(100), nullable=True)
    status = Column(Enum(ReportStatus), default=ReportStatus.REPORTED, nullable=False, index=True)
    upvotes = Column(Integer, default=0, nullable=False)
    downvotes = Column(Integer, default=0, nullable=False)
    duplicate_of_id = Column(Integer, ForeignKey("reports.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    reporter = relationship("User", back_populates="reports")
    indicator = relationship("Indicator", back_populates="reports")
    votes = relationship("Vote", back_populates="report", cascade="all, delete-orphan")
    moderation_actions = relationship(
        "ModerationAction", back_populates="report", cascade="all, delete-orphan"
    )
    disputes = relationship("Dispute", back_populates="report", cascade="all, delete-orphan")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=True, index=True)
    source = Column(String(50), default="web", nullable=False)
    input_summary = Column(String(512), nullable=False)
    url_score_d = Column(Float, default=0.0, nullable=False)
    feed_score_f = Column(Float, default=0.0, nullable=False)
    nlp_score_n = Column(Float, default=0.0, nullable=False)
    community_score_c = Column(Float, default=0.0, nullable=False)
    qr_score_q = Column(Float, default=0.0, nullable=False)
    correlation_score_m = Column(Float, default=0.0, nullable=False)
    final_score = Column(Float, default=0.0, nullable=False)
    risk_level = Column(String(20), nullable=False)
    verdict = Column(String(255), nullable=False)
    recommendation = Column(Text, nullable=False)
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    signals = relationship("RiskSignal", back_populates="scan_result", cascade="all, delete-orphan")


class RiskSignal(Base):
    __tablename__ = "risk_signals"

    id = Column(Integer, primary_key=True, index=True)
    scan_result_id = Column(Integer, ForeignKey("scan_results.id"), nullable=False, index=True)
    component = Column(String(32), nullable=False)
    signal_name = Column(String(120), nullable=False)
    score_contribution = Column(Float, default=0.0, nullable=False)
    explanation = Column(Text, nullable=False)
    severity = Column(String(20), default="info", nullable=False)

    scan_result = relationship("ScanResult", back_populates="signals")


class Vote(Base):
    __tablename__ = "votes"
    __table_args__ = (UniqueConstraint("report_id", "user_id", name="uq_vote_report_user"),)

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, ForeignKey("reports.id"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    vote = Column(String(16), nullable=False)  # upvote | downvote
    weight = Column(Float, default=1.0, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    report = relationship("Report", back_populates="votes")
    user = relationship("User", back_populates="votes")


class ModerationAction(Base):
    __tablename__ = "moderation_actions"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, ForeignKey("reports.id"), nullable=False, index=True)
    moderator_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    action = Column(String(32), nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    report = relationship("Report", back_populates="moderation_actions")


class Dispute(Base):
    __tablename__ = "disputes"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(Integer, ForeignKey("reports.id"), nullable=False, index=True)
    claimant_pseudonym = Column(String(64), nullable=False)
    reason = Column(Text, nullable=False)
    evidence = Column(Text, nullable=True)
    status = Column(String(32), default="open", nullable=False)  # open | accepted | dismissed
    resolution_notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    report = relationship("Report", back_populates="disputes")


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id = Column(Integer, primary_key=True, index=True)
    feed_name = Column(String(100), unique=True, nullable=False)
    feed_url = Column(String(512), nullable=False)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    record_count = Column(Integer, default=0, nullable=False)
    status = Column(String(32), default="initialized", nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    entity_type = Column(String(50), nullable=False)
    entity_id = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=False, default="{}")
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


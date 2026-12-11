
"""End-to-end API integration tests for ScamShield FastAPI endpoints."""

import io

import bcrypt
from argon2 import PasswordHasher
from PIL import Image, PngImagePlugin

from app.core.security import hash_password, verify_password
from app.db.models import (
    Dispute,
    ModerationAction,
    Report,
    ReportStatus,
    User,
    UserRole,
)


# =============================================================
# General API integration tests
# =============================================================


def test_health_and_root(client):
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert r_root.json()["service"] == "ScamShield"

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "healthy"
    assert "X-Content-Type-Options" in r_health.headers


def test_url_scan_malicious_and_trusted(client):
    r_bad = client.post(
        "/api/v1/scan/url",
        json={"url": "https://paytm-secure-login.xyz/verify-account"},
    )

    assert r_bad.status_code == 200

    data_bad = r_bad.json()
    assert data_bad["is_known_phishing"] is True
    assert data_bad["risk_score"] >= 75
    assert data_bad["risk_level"] == "CRITICAL"

    r_good = client.post(
        "/api/v1/scan/url",
        json={"url": "https://www.rbi.org.in"},
    )

    assert r_good.status_code == 200
    assert r_good.json()["risk_score"] < 25
    assert r_good.json()["risk_level"] == "LOW"


def test_multimodal_analysis_extracts_entities_and_correlates(client):
    resp = client.post(
        "/api/v1/analyze",
        json={
            "message": (
                "Congratulations! Selected for Infosys internship. "
                "Pay Rs 499 registration fee immediately to hr.onboarding@ybl "
                "or visit https://infosys-careers-portal.xyz/apply. "
                "Call +91 9876543210."
            ),
            "qr_payload": "upi://pay?pa=hr.onboarding@ybl&pn=HR&am=499",
        },
    )

    assert resp.status_code == 200

    body = resp.json()
    assert body["risk_score"] >= 70
    assert body["risk_level"] in ("HIGH", "CRITICAL")
    assert "hr.onboarding@ybl" in body["extracted_entities"]["upi_ids"]
    assert "+919876543210" in body["extracted_entities"]["phone_numbers"]
    assert body["correlated_entities_count"] >= 3


def test_image_upload_analysis_and_bulk_screening(client):
    img = Image.new("RGB", (100, 50), color=(240, 240, 240))
    meta = PngImagePlugin.PngInfo()

    meta.add_text(
        "scamshield_text",
        "Pay Rs 500 verification fee to refund.helpdesk@okicici immediately",
    )

    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=meta)

    resp = client.post(
        "/api/v1/analyze/image",
        files={"file": ("offer.png", buf.getvalue(), "image/png")},
    )

    assert resp.status_code == 200
    assert resp.json()["risk_score"] >= 50

    bulk_resp = client.post(
        "/api/v1/analyze/bulk",
        json={
            "items": [
                {
                    "label": "Suspicious Internship",
                    "url": "https://tcs-hiring-verify.xyz/pay",
                    "message": (
                        "Pay Rs 499 registration fee today "
                        "to confirm internship"
                    ),
                },
                {
                    "label": "Official Notice",
                    "url": "https://www.iitb.ac.in",
                    "message": "Lecture shifted to Room 302 tomorrow at 10 AM.",
                },
            ]
        },
    )

    assert bulk_resp.status_code == 200

    bulk_data = bulk_resp.json()
    assert bulk_data["total_checked"] == 2
    assert bulk_data["high_or_critical_count"] == 1


# =============================================================
# Authentication, reporting, voting and RBAC tests
# =============================================================


def test_auth_reporting_voting_moderation_and_disputes(
    client,
    test_db_session,
):
    # Register a new user.
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "testuser@college.edu.in",
            "username": "testuser01",
            "password": "StrongPassword@123",
        },
    )

    assert reg.status_code == 201

    user_token = reg.json()["access_token"]
    user_headers = {"Authorization": f"Bearer {user_token}"}

    # Submit a community report.
    rep = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={
            "indicator_type": "upi_id",
            "indicator_value": "fake.recruiter@ybl",
            "category": "fake_job",
            "description": (
                "Demanding Rs 600 security deposit for WFH internship."
            ),
            "city": "Bengaluru",
            "related_indicators": ["https://wfh-intern-portal.xyz"],
        },
    )

    assert rep.status_code == 201

    report_id = rep.json()["id"]
    assert rep.json()["reporter_pseudonym"].startswith("anon-")

    # Duplicate report by same user within 24h returns 409.
    dup = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={
            "indicator_type": "upi_id",
            "indicator_value": "fake.recruiter@ybl",
            "category": "fake_job",
            "description": "Duplicate attempt within 24 hours.",
        },
    )

    assert dup.status_code == 409

    # Upvote report.
    vote_res = client.post(
        f"/api/v1/reports/{report_id}/vote",
        headers=user_headers,
        json={"vote": "upvote"},
    )

    assert vote_res.status_code == 200
    assert vote_res.json()["upvotes"] == 1

    # ---------------------------------------------------------
    # RBAC: Unauthenticated users cannot access moderation APIs.
    # ---------------------------------------------------------

    assert client.get(
        "/api/v1/moderation/queue"
    ).status_code == 401

    assert client.get(
        "/api/v1/moderation/disputes"
    ).status_code == 401

    anonymous_review = client.post(
        "/api/v1/moderation/review",
        json={
            "report_id": report_id,
            "action": "approve",
            "notes": "Unauthorized test",
        },
    )

    assert anonymous_review.status_code == 401

    # ---------------------------------------------------------
    # RBAC: Normal users cannot access moderation APIs.
    # ---------------------------------------------------------

    assert client.get(
        "/api/v1/moderation/queue",
        headers=user_headers,
    ).status_code == 403

    assert client.get(
        "/api/v1/moderation/disputes",
        headers=user_headers,
    ).status_code == 403

    user_review = client.post(
        "/api/v1/moderation/review",
        headers=user_headers,
        json={
            "report_id": report_id,
            "action": "approve",
            "notes": "Unauthorized test",
        },
    )

    assert user_review.status_code == 403

    # ---------------------------------------------------------
    # Database integrity: Unauthorized review must have no effect.
    # ---------------------------------------------------------

    test_db_session.expire_all()

    report_record = (
        test_db_session.query(Report)
        .filter(Report.id == report_id)
        .one()
    )

    assert report_record.status == ReportStatus.REPORTED

    action_count = (
        test_db_session.query(ModerationAction)
        .filter(ModerationAction.report_id == report_id)
        .count()
    )

    assert action_count == 0

    # ---------------------------------------------------------
    # Login as seeded moderator.
    # ---------------------------------------------------------

    mod_login = client.post(
        "/api/v1/auth/login",
        json={
            "email": "moderator@scamshield.in",
            "password": "Moderator@123",
        },
    )

    assert mod_login.status_code == 200

    mod_token = mod_login.json()["access_token"]
    mod_headers = {"Authorization": f"Bearer {mod_token}"}

    # Moderator can access both moderation read endpoints.
    queue = client.get(
        "/api/v1/moderation/queue",
        headers=mod_headers,
    )

    assert queue.status_code == 200

    disputes_list = client.get(
        "/api/v1/moderation/disputes",
        headers=mod_headers,
    )

    assert disputes_list.status_code == 200

    # Moderator can approve the report.
    review = client.post(
        "/api/v1/moderation/review",
        headers=mod_headers,
        json={
            "report_id": report_id,
            "action": "approve",
            "notes": "Verified UPI scam pattern.",
        },
    )

    assert review.status_code == 200
    assert review.json()["status"] == "verified"

    # Submit a dispute and verify dispute lifecycle.
    dispute = client.post(
        f"/api/v1/reports/{report_id}/dispute",
        json={
            "reason": (
                "Incorrectly flagged during testing; "
                "requesting manual re-check."
            )
        },
    )

    assert dispute.status_code == 201

    dispute_id = dispute.json()["id"]

    # ---------------------------------------------------------
    # RBAC: Unauthenticated users cannot resolve disputes.
    # ---------------------------------------------------------

    anonymous_resolve = client.post(
        "/api/v1/moderation/disputes/resolve",
        json={
            "dispute_id": dispute_id,
            "resolution": "dismiss",
            "notes": "Unauthorized test",
        },
    )

    assert anonymous_resolve.status_code == 401

    # ---------------------------------------------------------
    # RBAC: Normal users cannot resolve disputes.
    # ---------------------------------------------------------

    user_resolve = client.post(
        "/api/v1/moderation/disputes/resolve",
        headers=user_headers,
        json={
            "dispute_id": dispute_id,
            "resolution": "dismiss",
            "notes": "Unauthorized test",
        },
    )

    assert user_resolve.status_code == 403

    # ---------------------------------------------------------
    # Database integrity: Unauthorized resolution must have no effect.
    # ---------------------------------------------------------

    test_db_session.expire_all()

    dispute_record = (
        test_db_session.query(Dispute)
        .filter(Dispute.id == dispute_id)
        .one()
    )

    assert dispute_record.status == "open"
    assert dispute_record.resolution_notes is None

    # ---------------------------------------------------------
    # Moderator can successfully resolve disputes.
    # ---------------------------------------------------------

    resolved = client.post(
        "/api/v1/moderation/disputes/resolve",
        headers=mod_headers,
        json={
            "dispute_id": dispute_id,
            "resolution": "dismiss",
            "notes": "Evidence confirmed scam.",
        },
    )

    assert resolved.status_code == 200
    assert resolved.json()["status"] == "dismissed"


# =============================================================
# Extension, Telegram, statistics and metrics tests
# =============================================================


def test_extension_telegram_stats_and_metrics(client):
    ext = client.get(
        "/api/v1/extension/check",
        params={"url": "https://sbi-yono-kyc-update.xyz/login"},
    )

    assert ext.status_code == 200
    assert ext.json()["should_warn"] is True
    assert ext.json()["risk_level"] == "CRITICAL"

    tg_bad_secret = client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
        json={
            "message": {
                "text": "/check https://sbi-yono-kyc-update.xyz/login"
            }
        },
    )

    assert tg_bad_secret.status_code == 403

    tg_ok = client.post(
        "/api/v1/telegram/webhook",
        headers={
            "X-Telegram-Bot-Api-Secret-Token": (
                "dev-webhook-secret-change-me"
            )
        },
        json={
            "message": {
                "text": "/check https://sbi-yono-kyc-update.xyz/login"
            }
        },
    )

    assert tg_ok.status_code == 200
    assert "ScamShield Risk Report" in tg_ok.json()["reply_text"]

    stats = client.get("/api/v1/stats")

    assert stats.status_code == 200
    assert stats.json()["total_reports"] >= 6

    metrics = client.get("/metrics")

    assert metrics.status_code == 200
    assert "scamshield_http_requests_total" in metrics.text


# =============================================================
# Password migration test helpers
# =============================================================


def _register_migration_test_user(client, email, username, password):
    """Register a test user for password migration tests."""

    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "username": username,
            "password": password,
        },
    )

    assert response.status_code == 201, response.text
    return response


# =============================================================
# Password migration tests
# =============================================================


def test_successful_bcrypt_login_upgrades_hash_to_argon2id(
    client,
    test_db_session,
):
    password = "LegacyPassword@123"

    _register_migration_test_user(
        client,
        "bcrypt-migration@test.com",
        "bcrypt_migration",
        password,
    )

    user = (
        test_db_session.query(User)
        .filter(User.email == "bcrypt-migration@test.com")
        .one()
    )

    # Simulate an account with an existing bcrypt hash.
    legacy_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(),
    ).decode("utf-8")

    user.hashed_password = legacy_hash
    test_db_session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "bcrypt-migration@test.com",
            "password": password,
        },
    )

    assert response.status_code == 200

    test_db_session.refresh(user)

    assert user.hashed_password.startswith("$argon2id$")
    assert verify_password(password, user.hashed_password)


def test_incorrect_password_does_not_upgrade_bcrypt_hash(
    client,
    test_db_session,
):
    password = "LegacyPassword@123"

    _register_migration_test_user(
        client,
        "bcrypt-failure@test.com",
        "bcrypt_failure",
        password,
    )

    user = (
        test_db_session.query(User)
        .filter(User.email == "bcrypt-failure@test.com")
        .one()
    )

    legacy_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(),
    ).decode("utf-8")

    user.hashed_password = legacy_hash
    test_db_session.commit()

    original_hash = user.hashed_password

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "bcrypt-failure@test.com",
            "password": "WrongPassword@123",
        },
    )

    assert response.status_code == 401

    test_db_session.refresh(user)

    assert user.hashed_password == original_hash
    assert user.hashed_password.startswith(("$2a$", "$2b$", "$2y$"))


def test_current_argon2_hash_is_not_replaced_on_login(
    client,
    test_db_session,
):
    password = "ArgonPassword@123"

    _register_migration_test_user(
        client,
        "argon-current@test.com",
        "argon_current",
        password,
    )

    user = (
        test_db_session.query(User)
        .filter(User.email == "argon-current@test.com")
        .one()
    )

    original_hash = user.hashed_password

    assert original_hash.startswith("$argon2id$")

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "argon-current@test.com",
            "password": password,
        },
    )

    assert response.status_code == 200

    test_db_session.refresh(user)

    assert user.hashed_password == original_hash


def test_outdated_argon2_hash_is_upgraded_on_login(
    client,
    test_db_session,
):
    password = "OldArgonPassword@123"

    _register_migration_test_user(
        client,
        "argon-outdated@test.com",
        "argon_outdated",
        password,
    )

    user = (
        test_db_session.query(User)
        .filter(User.email == "argon-outdated@test.com")
        .one()
    )

    # Generate a deliberately weaker Argon2id hash.
    old_hasher = PasswordHasher(
        time_cost=1,
        memory_cost=1024,
        parallelism=1,
    )

    old_hash = old_hasher.hash(password)

    user.hashed_password = old_hash
    test_db_session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "argon-outdated@test.com",
            "password": password,
        },
    )

    assert response.status_code == 200

    test_db_session.refresh(user)

    assert user.hashed_password != old_hash
    assert user.hashed_password.startswith("$argon2id$")
    assert verify_password(password, user.hashed_password)


# =============================================================
# ADMIN RBAC tests
# =============================================================


def test_admin_can_access_all_moderation_endpoints(
    client,
    test_db_session,
):
    # Create a temporary ADMIN account in the test database.
    admin_password = "AdminTest@12345"

    admin = User(
        email="admin-rbac@test.com",
        username="admin_rbac_test",
        hashed_password=hash_password(admin_password),
        role=UserRole.ADMIN,
        is_active=True,
    )

    test_db_session.add(admin)
    test_db_session.commit()
    test_db_session.refresh(admin)

    # Register a normal user who will submit a report.
    registration = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin-report@test.com",
            "username": "admin_report_test",
            "password": "StrongPassword@123",
        },
    )

    assert registration.status_code == 201

    user_token = registration.json()["access_token"]

    # Submit a report.
    report_response = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {user_token}"},
        json={
            "indicator_type": "upi_id",
            "indicator_value": "admin.test.scam@ybl",
            "category": "fake_job",
            "description": "Fake internship demanding a registration fee.",
            "city": "Bengaluru",
        },
    )

    assert report_response.status_code == 201

    report_id = report_response.json()["id"]

    # Login as ADMIN.
    admin_login = client.post(
        "/api/v1/auth/login",
        json={
            "email": "admin-rbac@test.com",
            "password": admin_password,
        },
    )

    assert admin_login.status_code == 200

    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # ADMIN can access the moderation queue.
    queue = client.get(
        "/api/v1/moderation/queue",
        headers=admin_headers,
    )

    assert queue.status_code == 200

    # ADMIN can list disputes.
    disputes = client.get(
        "/api/v1/moderation/disputes",
        headers=admin_headers,
    )

    assert disputes.status_code == 200

    # ADMIN can review and approve a report.
    review = client.post(
        "/api/v1/moderation/review",
        headers=admin_headers,
        json={
            "report_id": report_id,
            "action": "approve",
            "notes": "Approved by administrator during RBAC testing.",
        },
    )

    assert review.status_code == 200
    assert review.json()["status"] == "verified"

    # Create a dispute for the reviewed report.
    dispute_response = client.post(
        f"/api/v1/reports/{report_id}/dispute",
        json={
            "reason": "Requesting a second review of this report."
        },
    )

    assert dispute_response.status_code == 201

    dispute_id = dispute_response.json()["id"]

    # ADMIN can resolve the dispute.
    resolution = client.post(
        "/api/v1/moderation/disputes/resolve",
        headers=admin_headers,
        json={
            "dispute_id": dispute_id,
            "resolution": "dismiss",
            "notes": "Administrator verified the evidence.",
        },
    )

    assert resolution.status_code == 200
    assert resolution.json()["status"] == "dismissed"

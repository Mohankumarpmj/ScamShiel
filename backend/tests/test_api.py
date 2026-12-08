"""End-to-end API integration tests for ScamShield FastAPI endpoints."""

import io
from PIL import Image, PngImagePlugin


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
                "or visit https://infosys-careers-portal.xyz/apply. Call +91 9876543210."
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
                    "message": "Pay Rs 499 registration fee today to confirm internship",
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


def test_auth_reporting_voting_moderation_and_disputes(client):
    # Register a new user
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

    # Submit a community report
    rep = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {user_token}"},
        json={
            "indicator_type": "upi_id",
            "indicator_value": "fake.recruiter@ybl",
            "category": "fake_job",
            "description": "Demanding Rs 600 security deposit for WFH internship.",
            "city": "Bengaluru",
            "related_indicators": ["https://wfh-intern-portal.xyz"],
        },
    )
    assert rep.status_code == 201
    report_id = rep.json()["id"]
    assert rep.json()["reporter_pseudonym"].startswith("anon-")

    # Duplicate report by same user within 24h returns 409
    dup = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {user_token}"},
        json={
            "indicator_type": "upi_id",
            "indicator_value": "fake.recruiter@ybl",
            "category": "fake_job",
            "description": "Duplicate attempt within 24 hours.",
        },
    )
    assert dup.status_code == 409

    # Upvote report
    vote_res = client.post(
        f"/api/v1/reports/{report_id}/vote",
        headers={"Authorization": f"Bearer {user_token}"},
        json={"vote": "upvote"},
    )
    assert vote_res.status_code == 200
    assert vote_res.json()["upvotes"] == 1

    # Regular user cannot access moderator queue
    forbidden = client.get(
        "/api/v1/moderation/queue",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert forbidden.status_code == 403

    # Login as seeded moderator and approve report
    mod_login = client.post(
        "/api/v1/auth/login",
        json={"email": "moderator@scamshield.in", "password": "Moderator@123"},
    )
    assert mod_login.status_code == 200
    mod_token = mod_login.json()["access_token"]

    review = client.post(
        "/api/v1/moderation/review",
        headers={"Authorization": f"Bearer {mod_token}"},
        json={"report_id": report_id, "action": "approve", "notes": "Verified UPI scam pattern."},
    )
    assert review.status_code == 200
    assert review.json()["status"] == "verified"

    # Submit a dispute and verify dispute lifecycle
    dispute = client.post(
        f"/api/v1/reports/{report_id}/dispute",
        json={"reason": "Incorrectly flagged during testing; requesting manual re-check."},
    )
    assert dispute.status_code == 201
    dispute_id = dispute.json()["id"]

    resolved = client.post(
        "/api/v1/moderation/disputes/resolve",
        headers={"Authorization": f"Bearer {mod_token}"},
        json={"dispute_id": dispute_id, "resolution": "dismiss", "notes": "Evidence confirmed scam."},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "dismissed"


def test_extension_telegram_stats_and_metrics(client):
    ext = client.get("/api/v1/extension/check", params={"url": "https://sbi-yono-kyc-update.xyz/login"})
    assert ext.status_code == 200
    assert ext.json()["should_warn"] is True
    assert ext.json()["risk_level"] == "CRITICAL"

    tg_bad_secret = client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong"},
        json={"message": {"text": "/check https://sbi-yono-kyc-update.xyz/login"}},
    )
    assert tg_bad_secret.status_code == 403

    tg_ok = client.post(
        "/api/v1/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "dev-webhook-secret-change-me"},
        json={"message": {"text": "/check https://sbi-yono-kyc-update.xyz/login"}},
    )
    assert tg_ok.status_code == 200
    assert "ScamShield Risk Report" in tg_ok.json()["reply_text"]

    stats = client.get("/api/v1/stats")
    assert stats.status_code == 200
    assert stats.json()["total_reports"] >= 6

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "scamshield_http_requests_total" in metrics.text


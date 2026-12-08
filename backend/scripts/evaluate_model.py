"""Reproducible evaluation script for ScamShield NLP classifier & zero-day detection rate."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.nlp_classifier import nlp_classifier
from app.services.risk_engine import compute_final_risk_score
from app.services.threat_feed import threat_feed_service
from app.services.url_analyzer import analyze_url, extract_domain, normalize_url

ZERO_DAY_TEST_CAMPAIGNS = [
    {
        "url": "https://tcs-campus-verify-2026.xyz/register",
        "message": "Congratulations! Selected for TCS internship. Pay Rs 499 registration fee to tcs.hr@ybl immediately.",
    },
    {
        "url": "http://wipro-onboarding-desk.top/pay",
        "message": "Wipro remote offer letter ready! Pay Rs 799 refundable kit deposit today before 5 PM.",
    },
    {
        "url": "https://hdfc-kyc-unblock-portal.cfd/login",
        "message": "HDFC Bank alert: Netbanking suspended. Update PAN, CVV and OTP immediately.",
    },
    {
        "url": "https://bluedart-customs-clearance.shop/fee",
        "message": "BlueDart courier held at customs. Pay Rs 499 clearance fee within 2 hours.",
    },
    {
        "url": "https://phonepe-cashback-claim.online/reward",
        "message": "PhonePe Rs 2500 cashback unlocked! Scan QR and enter UPI PIN to receive money.",
    },
]


def main() -> None:
    metrics = nlp_classifier.train(force_retrain=True)

    blocklist_hits = 0
    scamshield_hits = 0
    latencies_ms = []

    for sample in ZERO_DAY_TEST_CAMPAIGNS:
        t0 = time.perf_counter()
        norm_url = normalize_url(sample["url"])
        dom = extract_domain(sample["url"])
        feed_res = threat_feed_service.check_url(norm_url, dom)
        if feed_res["matched"]:
            blocklist_hits += 1

        url_res = analyze_url(sample["url"], enable_live_whois=False)
        nlp_res = nlp_classifier.analyze_message(sample["message"])
        risk = compute_final_risk_score(
            domain_score_d=url_res["domain_score_d"],
            feed_score_f=float(feed_res["feed_score_f"]),
            nlp_score_n=nlp_res["nlp_score_n"],
            community_score_c=0.0,
            qr_score_q=0.0,
            correlation_score_m=60.0,
            active_modalities={"D": True, "F": True, "N": True, "C": False, "Q": False, "M": True},
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if risk["final_score"] >= 50:
            scamshield_hits += 1

    total = len(ZERO_DAY_TEST_CAMPAIGNS)
    report = {
        "nlp_cross_validation": metrics,
        "zero_day_comparison": {
            "total_new_campaigns_tested": total,
            "blocklist_only_detected": blocklist_hits,
            "blocklist_detection_rate_pct": round(100.0 * blocklist_hits / total, 2),
            "scamshield_detected": scamshield_hits,
            "scamshield_zero_day_detection_rate_pct": round(100.0 * scamshield_hits / total, 2),
            "avg_analysis_latency_ms": round(sum(latencies_ms) / total, 2),
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()


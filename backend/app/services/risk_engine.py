"""Explainable multi-modal mathematical risk-scoring and decision engine."""

from __future__ import annotations

from typing import Any, Dict, List

WEIGHTS = {
    "D": 0.25,  # Domain-age, WHOIS, lexical, and typosquatting
    "F": 0.25,  # External threat-feed match
    "N": 0.20,  # NLP scam-message probability
    "C": 0.15,  # Time-decayed community-report score
    "Q": 0.10,  # QR-code payload risk score
    "M": 0.05,  # Multi-entity correlation score
}


def classify_risk_level(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def build_verdict_and_recommendation(
    risk_level: str,
    predicted_category: str,
    has_upi_or_qr: bool,
) -> tuple[str, str]:
    if risk_level == "CRITICAL":
        verdict = "High-confidence scam or phishing indicators detected — DO NOT PAY or share credentials."
        rec = (
            "Do not transfer money, scan any QR code, or enter OTP/PIN/passwords. "
            "Report this indicator on ScamShield and cybercrime.gov.in (Helpline 1930) if money was lost."
        )
    elif risk_level == "HIGH":
        verdict = "Potentially dangerous scam pattern detected."
        if predicted_category == "fake_job" or has_upi_or_qr:
            rec = (
                "Do not pay any registration, verification, or kit fee via UPI. "
                "Legitimate employers do not ask candidates for money. Verify via the company's official website."
            )
        else:
            rec = (
                "Avoid clicking links or sharing personal/banking details. "
                "Independently verify the sender using official contact channels."
            )
    elif risk_level == "MEDIUM":
        verdict = "Cautionary signals detected; proceed carefully."
        rec = (
            "Some suspicious or unverified patterns were found. Double-check the domain spelling, "
            "sender identity, and UPI beneficiary name before proceeding."
        )
    else:
        verdict = "No major scam indicators detected at this time."
        rec = (
            "Risk appears low based on current signals, though newly created scams can emerge quickly. "
            "Never share OTPs, UPI PINs, or CVVs with anyone."
        )
    return verdict, rec


def compute_qr_score(
    qr_payloads: List[str],
    has_reported_upi_or_malicious_url: bool,
    has_upi_uri: bool,
    has_unknown_url: bool,
) -> float:
    """
    Section 8 QR-code score:
    80 if QR contains reported UPI ID or malicious URL
    50 if QR contains unverified UPI payment request
    20 if QR contains unknown URL
    0  if benign text / no QR
    """
    if not qr_payloads:
        return 0.0
    if has_reported_upi_or_malicious_url:
        return 80.0
    if has_upi_uri:
        return 50.0
    if has_unknown_url:
        return 20.0
    return 0.0


def compute_final_risk_score(
    *,
    domain_score_d: float = 0.0,
    feed_score_f: float = 0.0,
    nlp_score_n: float = 0.0,
    community_score_c: float = 0.0,
    qr_score_q: float = 0.0,
    correlation_score_m: float = 0.0,
    active_modalities: Dict[str, bool] | None = None,
    is_trusted_domain_only: bool = False,
    upi_heuristic_score: float = 0.0,
    phone_heuristic_score: float = 0.0,
) -> Dict[str, Any]:
    """
    Compute Section 8 weighted risk score:
    R_final = min(100, max(0, w_d*D + w_f*F + w_n*N + w_c*C + w_q*Q + w_m*M))
    Also computes active-modality normalization when only a subset of modalities is submitted
    (e.g., standalone URL scan or standalone message scan) so single-modality threats score accurately.
    """
    weighted_sum = (
        WEIGHTS["D"] * domain_score_d
        + WEIGHTS["F"] * feed_score_f
        + WEIGHTS["N"] * nlp_score_n
        + WEIGHTS["C"] * community_score_c
        + WEIGHTS["Q"] * qr_score_q
        + WEIGHTS["M"] * correlation_score_m
    )

    if active_modalities is None:
        active_modalities = {
            "D": True,
            "F": True,
            "N": True,
            "C": True,
            "Q": True,
            "M": True,
        }

    # Include community/correlation when non-zero or when full pipeline runs
    active_weight = sum(
        WEIGHTS[k]
        for k, is_active in active_modalities.items()
        if is_active
    )
    if active_weight <= 0:
        active_weight = 1.0

    active_normalized = weighted_sum / active_weight

    # Blend when partial modalities are provided (e.g., URL-only without message/QR)
    # If all 6 modalities are active, weighted_sum == active_normalized.
    effective = max(weighted_sum, active_normalized if active_weight < 0.99 else weighted_sum)

    # Account for suspicious UPI/phone heuristics when no message/URL was supplied
    if upi_heuristic_score > 0 and not active_modalities.get("D") and not active_modalities.get("N"):
        effective = max(effective, upi_heuristic_score)
    elif upi_heuristic_score > 0:
        effective = max(effective, weighted_sum + 0.15 * upi_heuristic_score)

    if phone_heuristic_score > 0 and not active_modalities.get("D") and not active_modalities.get("N"):
        effective = max(effective, phone_heuristic_score)

    # Strong guard: exact external threat feed match or verified community report shouldn't stay LOW
    if feed_score_f >= 100.0:
        effective = max(effective, 82.0)
    elif feed_score_f >= 80.0:
        effective = max(effective, 70.0)

    if is_trusted_domain_only:
        effective = max(0.0, effective - 30.0)

    final_score = int(round(min(100.0, max(0.0, effective))))
    risk_level = classify_risk_level(final_score)

    return {
        "final_score": final_score,
        "risk_level": risk_level,
        "breakdown": {
            "domain_score_d": round(domain_score_d, 2),
            "threat_feed_score_f": round(feed_score_f, 2),
            "nlp_score_n": round(nlp_score_n, 2),
            "community_score_c": round(community_score_c, 2),
            "qr_score_q": round(qr_score_q, 2),
            "correlation_score_m": round(correlation_score_m, 2),
            "weighted_score": round(weighted_sum, 2),
            "active_normalized_score": round(min(100.0, active_normalized), 2),
        },
    }


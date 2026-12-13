"""Orchestrates multi-modal analysis across URL, UPI, phone, NLP, OCR/QR, threat feeds, and DB correlation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import RiskSignal, ScanResult
from app.services.correlation_engine import correlate_entities
from app.services.nlp_classifier import nlp_classifier
from app.services.risk_engine import (
    build_verdict_and_recommendation,
    compute_final_risk_score,
    compute_qr_score,
)
from app.services.threat_feed import threat_feed_service
from app.services.upi_phone_analyzer import (
    analyze_phone_number,
    analyze_upi_id,
    extract_entities_from_text,
    normalize_phone,
    normalize_upi_id,
    parse_upi_uri,
)
from app.services.url_analyzer import analyze_url, normalize_url


def _persist_scan_result(
    db: Session,
    *,
    source: str,
    input_summary: str,
    indicator_id: Optional[int],
    breakdown: Dict[str, float],
    final_score: int,
    risk_level: str,
    verdict: str,
    recommendation: str,
    signals: List[Dict[str, Any]],
    details: Dict[str, Any],
) -> ScanResult:
    scan = ScanResult(
        indicator_id=indicator_id,
        source=source,
        input_summary=input_summary[:500],
        url_score_d=breakdown["domain_score_d"],
        feed_score_f=breakdown["threat_feed_score_f"],
        nlp_score_n=breakdown["nlp_score_n"],
        community_score_c=breakdown["community_score_c"],
        qr_score_q=breakdown["qr_score_q"],
        correlation_score_m=breakdown["correlation_score_m"],
        final_score=float(final_score),
        risk_level=risk_level,
        verdict=verdict,
        recommendation=recommendation,
        details_json=json.dumps(details, default=str),
    )
    db.add(scan)
    db.flush()

    for sig in signals:
        db.add(
            RiskSignal(
                scan_result_id=scan.id,
                component=sig.get("component", "general"),
                signal_name=sig.get("signal", "Risk indicator")[:120],
                score_contribution=float(sig.get("points", 0.0)),
                explanation=sig.get("explanation", ""),
                severity=sig.get("severity", "info"),
            )
        )
    db.commit()
    db.refresh(scan)
    return scan


def run_url_scan(
    db: Session,
    raw_url: str,
    source: str = "web",
) -> Dict[str, Any]:
    """Run dedicated URL + Threat-Feed + Community scan."""
    settings = get_settings()
    url_res = analyze_url(raw_url, enable_live_whois=settings.ENABLE_LIVE_WHOIS)
    norm_url = url_res["normalized_url"]
    domain = url_res["domain"]

    feed_res = threat_feed_service.check_url(norm_url, domain)
    corr_res = correlate_entities(
        db,
        urls=[norm_url],
        upi_ids=[],
        phone_numbers=[],
        has_suspicious_url=url_res["domain_score_d"] >= 40.0,
    )

    signals: List[Dict[str, Any]] = list(url_res["signals"])
    if feed_res["matched"]:
        signals.append(
            {
                "component": "threat_feed",
                "signal": f"Matched external threat-intelligence feed ({feed_res['match_type']})",
                "points": 40.0,
                "explanation": f"'{domain}' appears in OpenPhish / URLhaus malicious URL intelligence.",
                "severity": "critical",
            }
        )
    signals.extend(corr_res["signals"])

    is_trusted_only = url_res["is_trusted_domain"] and not feed_res["matched"] and corr_res["total_reports"] == 0
    score_out = compute_final_risk_score(
        domain_score_d=url_res["domain_score_d"],
        feed_score_f=float(feed_res["feed_score_f"]),
        nlp_score_n=0.0,
        community_score_c=corr_res["community_score_c"],
        qr_score_q=0.0,
        correlation_score_m=corr_res["correlation_score_m"],
        active_modalities={
            "D": True,
            "F": feed_res["feed_score_f"] > 0,
            "N": False,
            "C": corr_res["community_score_c"] > 0,
            "Q": False,
            "M": corr_res["correlation_score_m"] > 0,
        },
        is_trusted_domain_only=is_trusted_only,
    )

    verdict, recommendation = build_verdict_and_recommendation(
        score_out["risk_level"], "phishing", False
    )

    _persist_scan_result(
        db,
        source=source,
        input_summary=f"URL: {norm_url}",
        indicator_id=corr_res["indicator_ids"][0] if corr_res["indicator_ids"] else None,
        breakdown=score_out["breakdown"],
        final_score=score_out["final_score"],
        risk_level=score_out["risk_level"],
        verdict=verdict,
        recommendation=recommendation,
        signals=signals,
        details={"domain": domain, "feed_match": feed_res["match_type"]},
    )

    return {
        "submitted_url": raw_url,
        "normalized_url": norm_url,
        "domain": domain,
        "risk_score": score_out["final_score"],
        "risk_level": score_out["risk_level"],
        "verdict": verdict,
        "recommendation": recommendation,
        "is_known_phishing": bool(feed_res["matched"]),
        "signals": signals,
        "breakdown": score_out["breakdown"],
        "domain_details": {
            "is_trusted_domain": url_res["is_trusted_domain"],
            "domain_age_days": url_res["domain_age_days"],
            "matched_brands": url_res["matched_brands"],
            "subscores": url_res["subscores"],
        },
    }


def run_multimodal_analysis(
    db: Session,
    *,
    url: Optional[str] = None,
    upi_id: Optional[str] = None,
    phone_number: Optional[str] = None,
    message: Optional[str] = None,
    qr_payload: Optional[str] = None,
    ocr_text: Optional[str] = None,
    decoded_qr_payloads: Optional[List[str]] = None,
    source: str = "web",
) -> Dict[str, Any]:
    """
    Correlate URL, UPI ID, phone number, message text, OCR text, and QR payloads
    into a unified explainable risk report.
    """
    settings = get_settings()
    all_urls: List[str] = []
    all_upis: List[str] = []
    all_phones: List[str] = []
    all_qr_payloads: List[str] = []

    if url and url.strip():
        all_urls.append(url.strip())
    if upi_id and upi_id.strip():
        all_upis.append(normalize_upi_id(upi_id))
    if phone_number and phone_number.strip():
        all_phones.append(normalize_phone(phone_number))
    if qr_payload and qr_payload.strip():
        all_qr_payloads.append(qr_payload.strip())
    if decoded_qr_payloads:
        for qp in decoded_qr_payloads:
            if qp and qp not in all_qr_payloads:
                all_qr_payloads.append(qp)

    combined_text_parts = [t.strip() for t in (message, ocr_text) if t and t.strip()]
    combined_text = "\n".join(combined_text_parts)

    if combined_text:
        extracted = extract_entities_from_text(combined_text)
        for u in extracted["urls"]:
            if u not in all_urls:
                all_urls.append(u)
        for upi in extracted["upi_ids"]:
            if upi not in all_upis:
                all_upis.append(upi)
        for ph in extracted["phone_numbers"]:
            if ph not in all_phones:
                all_phones.append(ph)

    # Parse QR payloads for UPI URIs or URLs
    has_upi_qr = False
    has_unknown_qr_url = False
    for qp in all_qr_payloads:
        upi_info = parse_upi_uri(qp)
        if upi_info and upi_info.get("pa"):
            has_upi_qr = True
            if upi_info["pa"] not in all_upis:
                all_upis.append(upi_info["pa"])
        elif qp.lower().startswith(("http://", "https://", "www.")):
            has_unknown_qr_url = True
            if qp not in all_urls:
                all_urls.append(qp)
        else:
            qr_entities = extract_entities_from_text(qp)
            for u in qr_entities["urls"]:
                has_unknown_qr_url = True
                if u not in all_urls:
                    all_urls.append(u)
            for upi in qr_entities["upi_ids"]:
                has_upi_qr = True
                if upi not in all_upis:
                    all_upis.append(upi)

    signals: List[Dict[str, Any]] = []

    # 1. URL & Threat Feed evaluation (take worst URL if multiple)
    domain_score_d = 0.0
    feed_score_f = 0.0
    all_trusted_urls = bool(all_urls)
    domains: List[str] = []
    for candidate_url in all_urls:
        url_res = analyze_url(candidate_url, enable_live_whois=settings.ENABLE_LIVE_WHOIS)
        domains.append(url_res["domain"])
        if not url_res["is_trusted_domain"]:
            all_trusted_urls = False
        if url_res["domain_score_d"] > domain_score_d:
            domain_score_d = url_res["domain_score_d"]
        signals.extend(url_res["signals"])

        feed_res = threat_feed_service.check_url(url_res["normalized_url"], url_res["domain"])
        if feed_res["feed_score_f"] > feed_score_f:
            feed_score_f = float(feed_res["feed_score_f"])
        if feed_res["matched"]:
            signals.append(
                {
                    "component": "threat_feed",
                    "signal": f"URL matched external threat feed ({feed_res['match_type']})",
                    "points": 40.0,
                    "explanation": f"'{url_res['domain']}' matches OpenPhish / URLhaus threat feeds.",
                    "severity": "critical",
                }
            )

    # 2. NLP Message analysis
    nlp_score_n = 0.0
    nlp_probability = 0.0
    predicted_category = "other"
    if combined_text:
        nlp_res = nlp_classifier.analyze_message(combined_text)
        nlp_score_n = nlp_res["nlp_score_n"]
        nlp_probability = nlp_res["nlp_probability"]
        predicted_category = nlp_res["predicted_category"]
        signals.extend(nlp_res["signals"])

    # 3. UPI & Phone heuristics
    upi_heuristic = 0.0
    for upi in all_upis:
        upi_res = analyze_upi_id(upi)
        upi_heuristic = max(upi_heuristic, upi_res["heuristic_score"])
        signals.extend(upi_res["signals"])

    phone_heuristic = 0.0
    for ph in all_phones:
        ph_res = analyze_phone_number(ph)
        phone_heuristic = max(phone_heuristic, ph_res["heuristic_score"])
        signals.extend(ph_res["signals"])

    # 4. Cross-entity correlation & Community DB check
    corr_res = correlate_entities(
        db,
        urls=all_urls,
        upi_ids=all_upis,
        phone_numbers=all_phones,
        has_suspicious_nlp=nlp_score_n >= 55.0,
        has_suspicious_url=domain_score_d >= 40.0 or feed_score_f > 0,
    )
    signals.extend(corr_res["signals"])

    # 5. QR payload scoring
    has_reported_qr_entity = bool(
        all_qr_payloads and (feed_score_f >= 80.0 or corr_res["total_reports"] > 0 or upi_heuristic >= 35.0)
    )
    qr_score_q = compute_qr_score(
        qr_payloads=all_qr_payloads,
        has_reported_upi_or_malicious_url=has_reported_qr_entity,
        has_upi_uri=has_upi_qr,
        has_unknown_url=has_unknown_qr_url,
    )
    if qr_score_q > 0:
        signals.append(
            {
                "component": "qr",
                "signal": (
                    "QR code contains payment/UPI request"
                    if has_upi_qr
                    else "QR code embeds external URL"
                ),
                "points": round(qr_score_q * 0.10, 1),
                "explanation": (
                    "Remember: you NEVER need to scan a QR code or enter your UPI PIN to receive money."
                    if has_upi_qr
                    else "QR code redirects to an external website; verify destination before proceeding."
                ),
                "severity": "high" if qr_score_q >= 50 else "medium",
            }
        )

    # Deduplicate signals by signal text while preserving order
    deduped_signals: List[Dict[str, Any]] = []
    seen_sig = set()
    for sig in signals:
        key = (sig["component"], sig["signal"])
        if key not in seen_sig:
            seen_sig.add(key)
            deduped_signals.append(sig)

    is_trusted_only = (
        all_trusted_urls
        and feed_score_f == 0
        and corr_res["total_reports"] == 0
        and nlp_score_n < 40.0
        and not all_qr_payloads
    )

    score_out = compute_final_risk_score(
        domain_score_d=domain_score_d,
        feed_score_f=feed_score_f,
        nlp_score_n=nlp_score_n,
        community_score_c=corr_res["community_score_c"],
        qr_score_q=qr_score_q,
        correlation_score_m=corr_res["correlation_score_m"],
        active_modalities={
            "D": bool(all_urls),
            "F": feed_score_f > 0,
            "N": bool(combined_text),
            "C": corr_res["community_score_c"] > 0,
            "Q": bool(all_qr_payloads),
            "M": corr_res["correlation_score_m"] > 0,
        },
        is_trusted_domain_only=is_trusted_only,
        upi_heuristic_score=upi_heuristic,
        phone_heuristic_score=phone_heuristic,
    )

    if predicted_category == "other" and has_upi_qr:
        predicted_category = "upi_fraud"
    elif predicted_category == "other" and domain_score_d >= 50:
        predicted_category = "phishing"

    verdict, recommendation = build_verdict_and_recommendation(
        score_out["risk_level"],
        predicted_category,
        has_upi_or_qr=bool(all_upis or all_qr_payloads),
    )

    summary_parts = []
    if all_urls:
        summary_parts.append(f"URLs={len(all_urls)}")
    if all_upis:
        summary_parts.append(f"UPIs={len(all_upis)}")
    if all_phones:
        summary_parts.append(f"Phones={len(all_phones)}")
    if combined_text:
        summary_parts.append(f"Text({len(combined_text)} chars)")
    if all_qr_payloads:
        summary_parts.append(f"QR={len(all_qr_payloads)}")

    scan = _persist_scan_result(
        db,
        source=source,
        input_summary=", ".join(summary_parts) or "Empty input",
        indicator_id=corr_res["indicator_ids"][0] if corr_res["indicator_ids"] else None,
        breakdown=score_out["breakdown"],
        final_score=score_out["final_score"],
        risk_level=score_out["risk_level"],
        verdict=verdict,
        recommendation=recommendation,
        signals=deduped_signals,
        details={
            "urls": all_urls,
            "upi_ids": all_upis,
            "phone_numbers": all_phones,
            "predicted_category": predicted_category,
        },
    )

    return {
        "scan_id": scan.id,
        "risk_score": score_out["final_score"],
        "risk_level": score_out["risk_level"],
        "verdict": verdict,
        "recommendation": recommendation,
        "predicted_category": predicted_category,
        "nlp_probability": nlp_probability,
        "extracted_entities": {
            "urls": [normalize_url(u) for u in all_urls],
            "domains": list(dict.fromkeys(d for d in domains if d)),
            "upi_ids": all_upis,
            "phone_numbers": all_phones,
            "qr_payloads": all_qr_payloads,
        },
        "correlated_entities_count": corr_res["correlated_entities_count"],
        "signals": deduped_signals,
        "breakdown": score_out["breakdown"],
        "community_summary": {
            "matched_indicators_count": corr_res["matched_indicators_count"],
            "linked_campaign_indicators": corr_res["linked_campaign_indicators"],
            "total_reports": corr_res["total_reports"],
            "verified_reports": corr_res["verified_reports"],
        },
        "ocr_text": ocr_text,
        "analyzed_at": datetime.now(timezone.utc),
    }

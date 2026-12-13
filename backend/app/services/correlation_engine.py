"""Cross-entity correlation and time-decayed community intelligence engine."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy.orm import Session

from app.db.models import Indicator, IndicatorLink, IndicatorType, Report, ReportStatus
from app.services.upi_phone_analyzer import normalize_phone, normalize_upi_id
from app.services.url_analyzer import extract_domain, normalize_url


def compute_time_decayed_community_score(
    reports: List[Report],
    alpha: float = 0.05,
    lam: float = 0.45,
) -> float:
    """
    Section 8 formula:
    C = 100 * (1 - exp(-lambda * sum(v_i * exp(-alpha * t_i))))
    where v_i is report credibility weight and t_i is age in days.
    """
    if not reports:
        return 0.0

    now = datetime.now(timezone.utc)
    weighted_sum = 0.0
    for report in reports:
        if report.status == ReportStatus.REJECTED:
            continue
        created = report.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = max(0.0, (now - created).total_seconds() / 86400.0)

        # Vote & verification credibility weight
        net_votes = max(0, report.upvotes - report.downvotes)
        status_multiplier = {
            ReportStatus.VERIFIED: 2.0,
            ReportStatus.UNDER_REVIEW: 1.2,
            ReportStatus.REPORTED: 1.0,
            ReportStatus.DISPUTED: 0.4,
        }.get(report.status, 1.0)
        v_i = status_multiplier * (1.0 + 0.2 * min(10, net_votes))
        weighted_sum += v_i * math.exp(-alpha * age_days)

    score = 100.0 * (1.0 - math.exp(-lam * weighted_sum))
    return round(min(100.0, max(0.0, score)), 2)


def correlate_entities(
    db: Session,
    urls: List[str],
    upi_ids: List[str],
    phone_numbers: List[str],
    has_suspicious_nlp: bool = False,
    has_suspicious_url: bool = False,
) -> Dict[str, Any]:
    """
    Look up all submitted/extracted entities in PostgreSQL/SQLite, aggregate
    time-decayed community reports, and count correlated campaign indicators.
    """
    lookup_pairs: List[Tuple[IndicatorType, str]] = []
    for u in urls:
        norm_u = normalize_url(u)
        dom = extract_domain(u)
        lookup_pairs.append((IndicatorType.URL, norm_u))
        if dom:
            lookup_pairs.append((IndicatorType.DOMAIN, dom))
    for upi in upi_ids:
        lookup_pairs.append((IndicatorType.UPI_ID, normalize_upi_id(upi)))
    for ph in phone_numbers:
        lookup_pairs.append((IndicatorType.PHONE, normalize_phone(ph)))

    # Deduplicate pairs
    unique_pairs = list(dict.fromkeys(lookup_pairs))

    matched_indicators: List[Indicator] = []
    matched_reports: List[Report] = []
    seen_report_ids = set()

    for ind_type, norm_val in unique_pairs:
        ind = (
            db.query(Indicator)
            .filter(
                Indicator.indicator_type == ind_type,
                Indicator.normalized_value == norm_val,
            )
            .first()
        )
        if ind:
            matched_indicators.append(ind)
            reports = db.query(Report).filter(Report.indicator_id == ind.id).all()
            for r in reports:
                if r.id not in seen_report_ids:
                    seen_report_ids.add(r.id)
                    matched_reports.append(r)

    # Check linked campaign indicators
    linked_count = 0
    if matched_indicators:
        ind_ids = [ind.id for ind in matched_indicators]
        links = (
            db.query(IndicatorLink)
            .filter(
                (IndicatorLink.source_indicator_id.in_(ind_ids))
                | (IndicatorLink.target_indicator_id.in_(ind_ids))
            )
            .all()
        )
        linked_ids = set()
        for link in links:
            linked_ids.add(link.source_indicator_id)
            linked_ids.add(link.target_indicator_id)
        linked_count = len(linked_ids - set(ind_ids))

    community_score_c = compute_time_decayed_community_score(matched_reports)

    # Count genuinely independent submitted/modal evidence only.
    # A suspicious URL is already represented by the URL/domain D score and
    # must not create a second correlation modality alongside URL presence.
    distinct_modalities = 0
    if urls:
        distinct_modalities += 1
    if upi_ids:
        distinct_modalities += 1
    if phone_numbers:
        distinct_modalities += 1
    if has_suspicious_nlp:
        distinct_modalities += 1

    # Elevate k if community reports or linked campaign entities exist.
    k = distinct_modalities + min(3, len(matched_indicators) + linked_count)
    if distinct_modalities <= 1 and len(matched_indicators) == 0 and not has_suspicious_nlp:
        k = 0
    k_max = 5
    correlation_score_m = round(min(100.0, 100.0 * (min(k, k_max) / k_max)), 2)

    verified_count = sum(1 for r in matched_reports if r.status == ReportStatus.VERIFIED)
    active_reports = [r for r in matched_reports if r.status != ReportStatus.REJECTED]

    signals: List[Dict[str, Any]] = []
    if active_reports:
        signals.append(
            {
                "component": "community",
                "signal": (
                    f"{len(active_reports)} community report(s) matched "
                    f"({verified_count} moderator-verified)"
                ),
                "points": round(community_score_c * 0.15, 1),
                "explanation": (
                    "Other community members have reported one or more indicators in this submission."
                    if verified_count == 0
                    else "Moderator-verified scam reports exist for these indicators."
                ),
                "severity": "critical" if verified_count > 0 else "high",
            }
        )

    if k >= 3:
        signals.append(
            {
                "component": "correlation",
                "signal": f"Multi-entity campaign correlation ({k} linked risk signals)",
                "points": round(correlation_score_m * 0.05, 1),
                "explanation": (
                    "Multiple indicators (URL, UPI ID, phone number, message intent, or prior campaign links) "
                    "co-occur together."
                ),
                "severity": "medium",
            }
        )

    return {
        "community_score_c": community_score_c,
        "correlation_score_m": correlation_score_m,
        "correlated_entities_count": k,
        "matched_indicators_count": len(matched_indicators),
        "linked_campaign_indicators": linked_count,
        "total_reports": len(active_reports),
        "verified_reports": verified_count,
        "indicator_ids": [i.id for i in matched_indicators],
        "signals": signals,
    }


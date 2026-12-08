"""UPI ID, UPI QR URI, and phone number extraction & heuristic validation."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

URL_REGEX = re.compile(
    r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)",
    re.IGNORECASE,
)

# Matches bare domains like tcs-hiring.xyz/apply when not preceded by @
BARE_DOMAIN_REGEX = re.compile(
    r"(?<![\w@])([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.[a-zA-Z]{2,}(?:/[^\s<>\"']*)?)"
)

UPI_ID_REGEX = re.compile(r"\b([a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,20})\b")

PHONE_REGEX = re.compile(r"(?:(?:\+?91[\s\-]?)|0)?([6-9]\d{9})\b|\+(\d{1,3}[\s\-]?\d{6,12})")

COMMON_UPI_HANDLES = {
    "upi",
    "ybl",
    "okicici",
    "okhdfcbank",
    "okaxis",
    "oksbi",
    "paytm",
    "axl",
    "ibl",
    "icici",
    "sbi",
    "hdfcbank",
    "axisbank",
    "kotak",
    "apl",
    "pingpay",
    "waaxis",
    "wahdfcbank",
    "waicici",
    "wasbi",
    "fbl",
    "barodampay",
    "indus",
}

EMAIL_ONLY_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "protonmail.com",
    "icloud.com",
}

SUSPICIOUS_UPI_PREFIXES = {
    "refund",
    "helpdesk",
    "support",
    "kyc",
    "verify",
    "verification",
    "hr",
    "recruit",
    "onboarding",
    "job",
    "intern",
    "internship",
    "lottery",
    "prize",
    "cashback",
    "reward",
    "loan",
    "customs",
    "police",
    "army",
    "lineman",
    "winner",
    "claim",
}


def normalize_upi_id(upi_id: str) -> str:
    return upi_id.strip().lower()


def normalize_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone.strip())
    if len(digits) == 10 and digits[0] in "6789":
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    if len(digits) == 11 and digits.startswith("0"):
        return f"+91{digits[1:]}"
    return f"+{digits}" if digits else phone.strip()


def is_valid_upi_id(upi_id: str) -> bool:
    normalized = normalize_upi_id(upi_id)
    if "@" not in normalized:
        return False
    local, handle = normalized.split("@", 1)
    if "." in handle:
        # Usually email addresses have a dot in domain (gmail.com), UPI handles do not
        return False
    return bool(re.match(r"^[a-z0-9._-]{2,64}$", local)) and bool(
        re.match(r"^[a-z]{2,20}$", handle)
    )


def parse_upi_uri(uri: str) -> Optional[Dict[str, str]]:
    """Parse upi://pay?pa=...&pn=...&am=... URIs."""
    stripped = uri.strip()
    if not stripped.lower().startswith("upi://"):
        return None
    parsed = urlparse(stripped)
    params = parse_qs(parsed.query)
    return {
        "pa": params.get("pa", [""])[0].strip().lower(),
        "pn": params.get("pn", [""])[0].strip(),
        "am": params.get("am", [""])[0].strip(),
        "tn": params.get("tn", [""])[0].strip(),
    }


def extract_entities_from_text(text: str) -> Dict[str, List[str]]:
    """Extract URLs, UPI IDs, and phone numbers from arbitrary message or OCR text."""
    if not text:
        return {"urls": [], "upi_ids": [], "phone_numbers": []}

    urls: List[str] = []
    for match in URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?)")
        if cleaned not in urls:
            urls.append(cleaned)

    for match in BARE_DOMAIN_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?)")
        lower_clean = cleaned.lower()
        if any(lower_clean.endswith(ed) for ed in EMAIL_ONLY_DOMAINS):
            continue
        if not any(cleaned in u for u in urls):
            urls.append(f"http://{cleaned}")

    upi_ids: List[str] = []
    for candidate in UPI_ID_REGEX.findall(text):
        norm = normalize_upi_id(candidate)
        if is_valid_upi_id(norm) and norm not in upi_ids:
            upi_ids.append(norm)

    phone_numbers: List[str] = []
    for m in PHONE_REGEX.finditer(text):
        raw = m.group(0)
        norm = normalize_phone(raw)
        if len(re.sub(r"\D", "", norm)) >= 10 and norm not in phone_numbers:
            phone_numbers.append(norm)

    return {
        "urls": urls,
        "upi_ids": upi_ids,
        "phone_numbers": phone_numbers,
    }


def analyze_upi_id(upi_id: str) -> Dict[str, Any]:
    """Evaluate UPI ID format, VPA handle, and suspicious impersonation keywords."""
    norm = normalize_upi_id(upi_id)
    valid = is_valid_upi_id(norm)
    signals: List[Dict[str, Any]] = []
    heuristic_score = 0.0

    if not valid:
        signals.append(
            {
                "component": "upi",
                "signal": "Malformed or non-standard UPI VPA format",
                "points": 10.0,
                "explanation": f"'{upi_id}' does not match standard NPCI VPA format (<user>@<psp>).",
                "severity": "low",
            }
        )
        return {"upi_id": norm, "is_valid": False, "heuristic_score": 15.0, "signals": signals}

    local, handle = norm.split("@", 1)
    tokens = [t for t in re.split(r"[._-]", local) if t]
    matched_prefixes = [p for p in SUSPICIOUS_UPI_PREFIXES if p in tokens or p in local]

    if matched_prefixes:
        heuristic_score += 35.0
        signals.append(
            {
                "component": "upi",
                "signal": f"Suspicious UPI handle keywords ({', '.join(sorted(set(matched_prefixes)))})",
                "points": 20.0,
                "explanation": (
                    f"UPI ID '{norm}' uses impersonation or lure keywords commonly seen in fake-job, "
                    "refund, or customer-care scams."
                ),
                "severity": "high",
            }
        )

    if handle not in COMMON_UPI_HANDLES:
        heuristic_score += 10.0
        signals.append(
            {
                "component": "upi",
                "signal": f"Uncommon UPI PSP handle (@{handle})",
                "points": 5.0,
                "explanation": f"Handle '@{handle}' is outside common Indian PSP handles; verify merchant name before paying.",
                "severity": "info",
            }
        )

    return {
        "upi_id": norm,
        "is_valid": True,
        "handle": handle,
        "heuristic_score": min(100.0, heuristic_score),
        "signals": signals,
    }


def analyze_phone_number(phone: str) -> Dict[str, Any]:
    """Validate and normalize phone numbers and inspect formatting anomalies."""
    norm = normalize_phone(phone)
    digits = re.sub(r"\D", "", norm)
    signals: List[Dict[str, Any]] = []
    heuristic_score = 0.0

    is_indian = digits.startswith("91") and len(digits) == 12
    is_valid_len = 10 <= len(digits) <= 15

    if not is_valid_len:
        heuristic_score = 15.0
        signals.append(
            {
                "component": "phone",
                "signal": "Invalid phone number length",
                "points": 5.0,
                "explanation": f"Phone number '{phone}' has unusual length ({len(digits)} digits).",
                "severity": "low",
            }
        )
    elif not is_indian:
        heuristic_score = 20.0
        signals.append(
            {
                "component": "phone",
                "signal": "Non-Indian country code on local communication",
                "points": 10.0,
                "explanation": f"Number '{norm}' uses a foreign country code; scammers often use VoIP/foreign numbers for fake job or customs calls.",
                "severity": "medium",
            }
        )

    return {
        "phone_number": norm,
        "is_valid": is_valid_len,
        "is_indian": is_indian,
        "heuristic_score": heuristic_score,
        "signals": signals,
    }


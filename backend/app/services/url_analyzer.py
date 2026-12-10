"""URL normalization, lexical/typosquatting analysis, and WHOIS domain-age heuristics."""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from difflib import SequenceMatcher

try:
    from rapidfuzz import fuzz as _rapidfuzz_fuzz
except ImportError:  # pragma: no cover
    _rapidfuzz_fuzz = None


def _fuzzy_ratio(a: str, b: str) -> float:
    if _rapidfuzz_fuzz is not None:
        return float(_rapidfuzz_fuzz.ratio(a, b))
    return SequenceMatcher(None, a, b).ratio() * 100.0

try:
    import whois as python_whois
except ImportError:  # pragma: no cover
    python_whois = None


TRUSTED_DOMAINS = {
   "paypal.com",
    "rbi.org.in",
    "npci.org.in",
    "cybercrime.gov.in",
    "incometax.gov.in",
    "uidai.gov.in",
    "epfindia.gov.in",
    "indiapost.gov.in",
    "irctc.co.in",
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "paytm.com",
    "phonepe.com",
    "tcs.com",
    "infosys.com",
    "wipro.com",
    "hcltech.com",
    "accenture.com",
    "amazon.in",
    "amazon.com",
    "flipkart.com",
    "google.com",
    "google.co.in",
    "microsoft.com",
    "github.com",
    "iitb.ac.in",
    "nptel.ac.in",
}

TARGET_BRANDS = {
    "paytm": "paytm.com",
   "paypal": "paypal.com",
    "phonepe": "phonepe.com",
    "gpay": "pay.google.com",
    "googlepay": "pay.google.com",
    "bhim": "bhimupi.org.in",
    "npci": "npci.org.in",
    "sbi": "sbi.co.in",
    "onlinesbi": "onlinesbi.sbi",
    "yono": "sbi.co.in",
    "hdfc": "hdfcbank.com",
    "icici": "icicibank.com",
    "axis": "axisbank.com",
    "tcs": "tcs.com",
    "infosys": "infosys.com",
    "wipro": "wipro.com",
    "hcl": "hcltech.com",
    "accenture": "accenture.com",
    "amazon": "amazon.in",
    "flipkart": "flipkart.com",
    "indiapost": "indiapost.gov.in",
    "bluedart": "bluedart.com",
    "dtdc": "dtdc.in",
    "fedex": "fedex.com",
    "fastag": "ihmcl.co.in",
    "epfo": "epfindia.gov.in",
    "incometax": "incometax.gov.in",
    "aadhaar": "uidai.gov.in",
    "irctc": "irctc.co.in",
    "google": "google.com",
    "whatsapp": "whatsapp.com",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "cfd",
    "shop",
    "click",
    "live",
    "online",
    "buzz",
    "work",
    "icu",
    "vip",
    "loan",
    "win",
    "club",
    "pw",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "is.gd",
    "ow.ly",
    "tiny.cc",
}

SUSPICIOUS_URL_KEYWORDS = {
    "login",
    "verify",
    "secure",
    "kyc",
    "refund",
    "bonus",
    "claim",
    "unblock",
    "register",
    "registration",
    "fee",
    "offer",
    "password",
    "otp",
    "update",
    "account",
    "suspend",
    "suspended",
    "confirm",
    "internship",
    "careers",
    "hiring",
    "prize",
    "customs",
    "redelivery",
    "portal",
}


def _ensure_scheme(raw_url: str) -> str:
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = f"http://{url}"
    return url


def normalize_url(raw_url: str) -> str:
    """Normalize URL to a consistent lowercase scheme/host/path form."""
    prepared = _ensure_scheme(raw_url)
    parsed = urlparse(prepared)
    scheme = (parsed.scheme or "http").lower()
    netloc = (parsed.netloc or "").lower().strip()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    if ":" in netloc:
        host, port = netloc.rsplit(":", 1)
        if (scheme == "http" and port == "80") or (scheme == "https" and port == "443"):
            netloc = host
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def extract_domain(raw_url: str) -> str:
    """Extract lowercase hostname without www. or port."""
    prepared = _ensure_scheme(raw_url)
    parsed = urlparse(prepared)
    host = (parsed.hostname or "").lower().strip()
    if host.startswith("www."):
        host = host[4:]
    return host


def is_trusted_domain(domain: str) -> bool:
    if not domain:
        return False
    return any(domain == td or domain.endswith(f".{td}") for td in TRUSTED_DOMAINS)


def _deobfuscate_homoglyphs(label: str) -> str:
    replacements = {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
    out = label.lower()
    for k, v in replacements.items():
        out = out.replace(k, v)
    out = out.replace("rn", "m").replace("vv", "w")
    return out


def _is_ip_address(domain: str) -> bool:
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def _lookup_whois_age_days(domain: str, timeout_seconds: float = 3.0) -> Optional[int]:
    """Query WHOIS registration age in days with a strict timeout."""
    if python_whois is None or not domain or _is_ip_address(domain):
        return None

    def _query() -> Optional[int]:
        record = python_whois.whois(domain)
        creation_date = getattr(record, "creation_date", None)
        if isinstance(creation_date, list):
            creation_date = creation_date[0] if creation_date else None
        if not isinstance(creation_date, datetime):
            return None
        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - creation_date
        return max(0, delta.days)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_query)
        try:
            return future.result(timeout=timeout_seconds)
        except (FuturesTimeoutError, Exception):
            return None


def analyze_url(raw_url: str, enable_live_whois: bool = False) -> Dict[str, Any]:
    """Run lexical, typosquatting, TLD, subdomain, punycode, and WHOIS checks."""
    normalized_url = normalize_url(raw_url)
    domain = extract_domain(raw_url)
    parsed = urlparse(_ensure_scheme(raw_url))

    if is_trusted_domain(domain):
        return {
            "submitted_url": raw_url,
            "normalized_url": normalized_url,
            "domain": domain,
            "is_trusted_domain": True,
            "domain_score_d": 0.0,
            "subscores": {
                "d_age": 0.0,
                "d_lexical": 0.0,
                "d_tld": 0.0,
                "d_subdomain": 0.0,
                "d_punycode": 0.0,
            },
            "domain_age_days": None,
            "matched_brands": [],
            "signals": [
                {
                    "component": "domain",
                    "signal": "Verified official/trusted domain",
                    "points": -30.0,
                    "explanation": f"'{domain}' matches a known official or trusted domain allowlist.",
                    "severity": "info",
                }
            ],
        }

    labels = [p for p in domain.split(".") if p]
    tld = labels[-1] if len(labels) >= 2 else ""
    domain_stem = ".".join(labels[:-1]) if len(labels) >= 2 else domain
    signals: List[Dict[str, Any]] = []

    # 1. TLD risk (D_tld)
    d_tld = 0.0
    if tld in SUSPICIOUS_TLDS:
        d_tld = 90.0
        signals.append(
            {
                "component": "domain",
                "signal": f"High-risk/abused TLD (.{tld})",
                "points": 18.0,
                "explanation": f"The top-level domain '.{tld}' is frequently used in disposable phishing and fake-job campaigns.",
                "severity": "medium",
            }
        )
    elif domain in URL_SHORTENERS:
        d_tld = 70.0
        signals.append(
            {
                "component": "domain",
                "signal": f"URL shortener detected ({domain})",
                "points": 15.0,
                "explanation": "Shortened URLs obscure the final destination and are commonly abused in SMS/WhatsApp scams.",
                "severity": "medium",
            }
        )

    # 2. Subdomain & structural risk (D_subdomain)
    d_subdomain = 0.0
    subdomain_count = max(0, len(labels) - 2)
    if subdomain_count >= 2:
        d_subdomain = min(100.0, 45.0 + (subdomain_count - 2) * 25.0)
        signals.append(
            {
                "component": "domain",
                "signal": f"Excessive subdomains ({subdomain_count} extra levels)",
                "points": 10.0,
                "explanation": "Attackers stack subdomains to mimic legitimate brand hierarchies.",
                "severity": "medium",
            }
        )
    if _is_ip_address(domain):
        d_subdomain = 100.0
        signals.append(
            {
                "component": "domain",
                "signal": "Direct IP address used instead of domain name",
                "points": 20.0,
                "explanation": "Legitimate banking and recruitment portals do not serve login pages via raw IP addresses.",
                "severity": "high",
            }
        )

    # 3. Punycode / Homograph risk (D_punycode)
    d_punycode = 0.0
    has_non_ascii = any(ord(ch) > 127 for ch in domain)
    if "xn--" in domain or has_non_ascii:
        d_punycode = 100.0
        signals.append(
            {
                "component": "domain",
                "signal": "Punycode / internationalized homograph domain detected",
                "points": 20.0,
                "explanation": "Punycode ('xn--') or non-ASCII characters can visually imitate trusted brand names.",
                "severity": "high",
            }
        )

    # 4. Lexical & Typosquatting risk (D_lexical)
    d_lexical = 0.0
    matched_brands: List[str] = []
    deobfuscated_stem = _deobfuscate_homoglyphs(domain_stem)
    stem_tokens = [tok for tok in re.split(r"[-_.]", deobfuscated_stem) if tok]

    for brand, official_domain in TARGET_BRANDS.items():
        if brand in deobfuscated_stem and domain != official_domain:
            matched_brands.append(brand)
            d_lexical = max(d_lexical, 90.0)
            continue
        for token in stem_tokens:
            if len(token) >= 4 and _fuzzy_ratio(token, brand) >= 80:
                matched_brands.append(brand)
                d_lexical = max(d_lexical, 85.0)

    if matched_brands:
        unique_brands = sorted(set(matched_brands))
        signals.append(
            {
                "component": "domain",
                "signal": f"Possible brand impersonation / typosquatting ({', '.join(unique_brands)})",
                "points": 25.0,
                "explanation": f"Domain '{domain}' contains or closely mimics trusted brand(s): {', '.join(unique_brands)}.",
                "severity": "high",
            }
        )

    full_lower = f"{domain}{parsed.path}".lower()
    keyword_hits = sorted({kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in full_lower})
    if keyword_hits:
        kw_score = min(85.0, 30.0 + len(keyword_hits) * 15.0)
        d_lexical = max(d_lexical, kw_score)
        signals.append(
            {
                "component": "domain",
                "signal": f"Suspicious URL keywords ({', '.join(keyword_hits[:5])})",
                "points": round(min(20.0, len(keyword_hits) * 6.0), 1),
                "explanation": "URL contains terms commonly seen in credential-harvesting, KYC, or fake-job fee pages.",
                "severity": "medium",
            }
        )

    if domain.count("-") >= 2:
        d_lexical = max(d_lexical, 60.0)
        signals.append(
            {
                "component": "domain",
                "signal": "Multiple hyphens in domain name",
                "points": 8.0,
                "explanation": "Multi-hyphenated domains (e.g., paytm-secure-login) are a common phishing indicator.",
                "severity": "low",
            }
        )

    if parsed.scheme == "http" and any(k in full_lower for k in ("login", "verify", "kyc", "pay", "bank")):
        d_lexical = max(d_lexical, 70.0)
        signals.append(
            {
                "component": "domain",
                "signal": "Insecure HTTP used on sensitive-looking path",
                "points": 12.0,
                "explanation": "URL uses unencrypted HTTP while requesting login, KYC, or payment actions.",
                "severity": "high",
            }
        )

    # 5. Domain age via WHOIS (D_age)
    domain_age_days: Optional[int] = None
    if enable_live_whois:
        domain_age_days = _lookup_whois_age_days(domain)

    d_age = 0.0
    if domain_age_days is not None:
        if domain_age_days <= 15:
            d_age = 100.0
            signals.append(
                {
                    "component": "domain",
                    "signal": f"Newly registered domain ({domain_age_days} days old)",
                    "points": 25.0,
                    "explanation": "Domains registered within the last 15 days carry high zero-day phishing risk.",
                    "severity": "high",
                }
            )
        elif domain_age_days <= 45:
            d_age = 75.0
            signals.append(
                {
                    "component": "domain",
                    "signal": f"Recently registered domain ({domain_age_days} days old)",
                    "points": 15.0,
                    "explanation": "Young domain (< 45 days) requires extra caution before submitting personal or payment details.",
                    "severity": "medium",
                }
            )
        elif domain_age_days <= 180:
            d_age = 40.0
        else:
            d_age = 0.0
    else:
        # Heuristic fallback when WHOIS cannot be reached or is disabled:
        # Unknown/unverified young-looking disposable TLD + brand/keyword combination
        if d_tld >= 70.0 or (matched_brands and d_lexical >= 70.0):
            d_age = 65.0
            signals.append(
                {
                    "component": "domain",
                    "signal": "Unverified domain age with high-risk lexical/TLD profile",
                    "points": 12.0,
                    "explanation": "Domain exhibits disposable infrastructure patterns often seen in newly spun-up scam sites.",
                    "severity": "medium",
                }
            )

    # Section 8 formula: D = 0.35*D_age + 0.25*D_lexical + 0.20*D_tld + 0.10*D_subdomain + 0.10*D_punycode
    domain_score_d = round(
        min(
            100.0,
            0.35 * d_age
            + 0.25 * d_lexical
            + 0.20 * d_tld
            + 0.10 * d_subdomain
            + 0.10 * d_punycode,
        ),
        2,
    )

    return {
        "submitted_url": raw_url,
        "normalized_url": normalized_url,
        "domain": domain,
        "is_trusted_domain": False,
        "domain_score_d": domain_score_d,
        "subscores": {
            "d_age": d_age,
            "d_lexical": d_lexical,
            "d_tld": d_tld,
            "d_subdomain": d_subdomain,
            "d_punycode": d_punycode,
        },
        "domain_age_days": domain_age_days,
        "matched_brands": sorted(set(matched_brands)),
        "signals": signals,
    }


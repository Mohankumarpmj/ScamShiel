"""External threat-intelligence feed integration (OpenPhish + URLhaus) with caching."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Set

import httpx

from app.core.config import get_settings
from app.services.url_analyzer import extract_domain, normalize_url

# Built-in baseline synthetic/public known-bad indicators so offline testing & demos work immediately
BUILTIN_PHISHING_URLS = {
    "http://paytm-secure-login.xyz/verify-account",
    "https://paytm-secure-login.xyz/verify-account",
    "https://sbi-yono-kyc-update.xyz/login",
    "http://hdfc-secure-verify.top/auth",
    "https://infosys-careers-portal.xyz/apply",
    "https://indiapost-track-kyc.xyz/pay",
}

BUILTIN_PHISHING_DOMAINS = {
    "paytm-secure-login.xyz",
    "sbi-yono-kyc-update.xyz",
    "hdfc-secure-verify.top",
    "infosys-careers-portal.xyz",
    "indiapost-track-kyc.xyz",
    "icici-helpdesk-secure.cfd",
    "axis-card-unblock.tk",
}


class ThreatFeedService:
    """Caches OpenPhish and URLhaus indicators in memory and syncs metadata."""

    def __init__(self) -> None:
        self.phishing_urls: Set[str] = set(BUILTIN_PHISHING_URLS)
        self.phishing_domains: Set[str] = set(BUILTIN_PHISHING_DOMAINS)
        self.feed_sources: Dict[str, int] = {
            "builtin_baseline": len(BUILTIN_PHISHING_URLS),
            "openphish": 0,
            "urlhaus": 0,
        }
        self.last_refreshed: datetime | None = None

    async def refresh_feeds(self) -> Dict[str, int]:
        """Fetch OpenPhish and URLhaus community feeds safely without crashing if offline."""
        settings = get_settings()
        timeout = httpx.Timeout(settings.REQUEST_TIMEOUT_SECONDS)

        new_urls: Set[str] = set(BUILTIN_PHISHING_URLS)
        new_domains: Set[str] = set(BUILTIN_PHISHING_DOMAINS)

        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            # 1. OpenPhish community feed
            try:
                resp = await client.get(settings.OPENPHISH_FEED_URL)
                if resp.status_code == 200:
                    count = 0
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            new_urls.add(normalize_url(line))
                            dom = extract_domain(line)
                            if dom:
                                new_domains.add(dom)
                            count += 1
                    self.feed_sources["openphish"] = count
            except Exception:
                pass

            # 2. URLhaus online feed
            try:
                resp = await client.get(settings.URLHAUS_FEED_URL)
                if resp.status_code == 200:
                    count = 0
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if line and not line.startswith("#"):
                            new_urls.add(normalize_url(line))
                            dom = extract_domain(line)
                            if dom:
                                new_domains.add(dom)
                            count += 1
                    self.feed_sources["urlhaus"] = count
            except Exception:
                pass

        self.phishing_urls = new_urls
        self.phishing_domains = new_domains
        self.last_refreshed = datetime.now(timezone.utc)
        return dict(self.feed_sources)

    def check_url(self, normalized_url: str, domain: str) -> Dict[str, object]:
        """Return threat-feed score F in {100 (exact URL), 80 (domain), 0 (none)}."""
        if normalized_url in self.phishing_urls:
            return {
                "matched": True,
                "match_type": "exact_url",
                "feed_score_f": 100.0,
            }
        if domain in self.phishing_domains:
            return {
                "matched": True,
                "match_type": "domain",
                "feed_score_f": 80.0,
            }
        return {
            "matched": False,
            "match_type": "none",
            "feed_score_f": 0.0,
        }


threat_feed_service = ThreatFeedService()


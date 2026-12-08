"""Unit tests for URL normalization, lexical typosquatting, punycode, and TLD heuristics."""

from app.services.url_analyzer import analyze_url, extract_domain, normalize_url


def test_normalize_and_extract_domain():
    assert normalize_url("HTTPS://WWW.SBI.CO.IN/login/") == "https://sbi.co.in/login"
    assert extract_domain("https://www.paytm.com/offers") == "paytm.com"


def test_trusted_domain_scores_zero():
    res = analyze_url("https://www.rbi.org.in/Scripts/NotificationUser.aspx")
    assert res["is_trusted_domain"] is True
    assert res["domain_score_d"] == 0.0


def test_typosquatting_and_suspicious_tld_detection():
    res = analyze_url("http://paytm-secure-login.xyz/verify-kyc")
    assert res["is_trusted_domain"] is False
    assert "paytm" in res["matched_brands"]
    assert res["domain_score_d"] >= 50.0
    assert res["subscores"]["d_tld"] >= 70.0
    assert res["subscores"]["d_lexical"] >= 80.0


def test_punycode_and_excessive_subdomains():
    res = analyze_url("https://secure.login.verify.xn--sbi-9ta.online/auth")
    assert res["subscores"]["d_punycode"] == 100.0
    assert res["subscores"]["d_subdomain"] > 0.0
    assert res["domain_score_d"] >= 50.0


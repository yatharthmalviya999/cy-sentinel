"""
CyberSentinel — URL Feature Extraction
Extracts structural signals from URL strings without making network requests.
"""

import re
import math
from urllib.parse import urlparse, parse_qs
from collections import Counter


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "banking", "password", "credential", "signin", "authenticate",
    "wallet", "suspend", "locked", "unauthorized", "alert",
    "recover", "restore", "validate", "notification", "urgent",
    "paypal", "apple", "microsoft", "google", "facebook", "amazon",
    "netflix", "instagram", "twitter", "bank", "ebay", "chase",
]

COMMON_TLDS = [
    ".com", ".org", ".net", ".edu", ".gov", ".mil", ".int",
    ".co", ".io", ".us", ".uk", ".ca", ".au", ".de", ".fr",
    ".jp", ".cn", ".in", ".br", ".ru", ".it", ".es", ".nl",
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".work", ".click", ".link", ".info",
    ".online", ".site", ".website", ".space", ".buzz", ".tk",
    ".ml", ".ga", ".cf", ".gq", ".win", ".bid", ".stream",
    ".racing", ".download", ".loan", ".date", ".science",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "short.to", "rebrand.ly",
]


def _entropy(text):
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_ip_address(hostname):
    """Check if hostname is an IP address."""
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    return bool(re.match(ip_pattern, hostname))


def _has_hex_encoding(url):
    """Check for percent-encoded characters (often used to obscure URLs)."""
    return len(re.findall(r'%[0-9a-fA-F]{2}', url))


def extract_url_features(url):
    """
    Extract all structural features from a URL string.
    Returns a dictionary of feature name → value.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("http://invalid.com")

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    scheme = parsed.scheme or ""
    
    # Split domain parts
    domain_parts = hostname.split('.') if hostname else []
    
    # TLD detection
    tld = ""
    if len(domain_parts) >= 2:
        tld = "." + domain_parts[-1]
        # Handle two-part TLDs like .co.uk
        if len(domain_parts) >= 3 and domain_parts[-2] in ["co", "com", "org", "net", "ac", "gov"]:
            tld = "." + domain_parts[-2] + "." + domain_parts[-1]
    
    # Subdomain count (parts before the registered domain)
    num_subdomains = max(0, len(domain_parts) - 2)
    
    # Count special characters
    features = {
        # ── Length features ──────────────────────────────
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        
        # ── Character count features ────────────────────
        "num_dots": url.count('.'),
        "num_hyphens": url.count('-'),
        "num_underscores": url.count('_'),
        "num_slashes": url.count('/'),
        "num_question_marks": url.count('?'),
        "num_equals": url.count('='),
        "num_at_symbols": url.count('@'),
        "num_ampersands": url.count('&'),
        "num_exclamation": url.count('!'),
        "num_tildes": url.count('~'),
        "num_percent": url.count('%'),
        "num_hash": url.count('#'),
        "num_digits_in_domain": sum(c.isdigit() for c in hostname),
        
        # ── Structural features ─────────────────────────
        "has_ip_address": int(_is_ip_address(hostname)),
        "num_subdomains": num_subdomains,
        "has_port": int(bool(parsed.port and parsed.port not in [80, 443])),
        "uses_https": int(scheme == "https"),
        "path_depth": path.count('/') - 1 if path else 0,
        "num_query_params": len(parse_qs(query)),
        "has_at_symbol": int('@' in url),
        "has_double_slash_in_path": int('//' in path[1:]) if len(path) > 1 else 0,
        
        # ── Encoding features ───────────────────────────
        "num_encoded_chars": _has_hex_encoding(url),
        "has_encoded_chars": int(_has_hex_encoding(url) > 0),
        
        # ── Entropy features ────────────────────────────
        "domain_entropy": round(_entropy(hostname), 4),
        "path_entropy": round(_entropy(path), 4),
        "url_entropy": round(_entropy(url), 4),
        
        # ── Keyword features ────────────────────────────
        "num_suspicious_keywords": sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()),
        "has_login_keyword": int(any(kw in url.lower() for kw in ["login", "signin", "log-in", "sign-in"])),
        "has_verify_keyword": int(any(kw in url.lower() for kw in ["verify", "validate", "confirm"])),
        "has_secure_keyword": int(any(kw in url.lower() for kw in ["secure", "security", "safe"])),
        "has_account_keyword": int(any(kw in url.lower() for kw in ["account", "credential", "password"])),
        "has_update_keyword": int(any(kw in url.lower() for kw in ["update", "upgrade", "restore", "recover"])),
        "has_bank_keyword": int(any(kw in url.lower() for kw in ["bank", "banking", "paypal", "chase", "wells"])),
        
        # ── TLD features ────────────────────────────────
        "has_common_tld": int(any(tld.endswith(t) for t in COMMON_TLDS)),
        "has_suspicious_tld": int(any(tld.endswith(t) for t in SUSPICIOUS_TLDS)),
        
        # ── URL shortener detection ─────────────────────
        "is_shortened": int(any(s in hostname for s in URL_SHORTENERS)),
        
        # ── Ratio features ──────────────────────────────
        "digit_ratio_in_url": round(sum(c.isdigit() for c in url) / max(len(url), 1), 4),
        "special_char_ratio": round(sum(not c.isalnum() for c in url) / max(len(url), 1), 4),
    }
    
    return features


# Feature names in consistent order for ML
FEATURE_NAMES = list(extract_url_features("http://example.com").keys())


if __name__ == "__main__":
    # Quick test
    test_urls = [
        "https://www.google.com/search?q=test",
        "http://192.168.1.1/login/verify/account",
        "http://paypa1-secure-login.xyz/verify/credential",
        "http://login.verify.secure.account.update.xyz/confirm",
    ]
    
    for url in test_urls:
        features = extract_url_features(url)
        print(f"\n{'='*60}")
        print(f"URL: {url}")
        print(f"  Length: {features['url_length']}")
        print(f"  IP Address: {features['has_ip_address']}")
        print(f"  Subdomains: {features['num_subdomains']}")
        print(f"  HTTPS: {features['uses_https']}")
        print(f"  Suspicious keywords: {features['num_suspicious_keywords']}")
        print(f"  Suspicious TLD: {features['has_suspicious_tld']}")
        print(f"  Domain entropy: {features['domain_entropy']}")

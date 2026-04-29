"""
CyberSentinel — WHOIS/DNS Feature Extraction
Extracts domain registration and DNS features with graceful timeout/failure handling.
"""

import socket
from urllib.parse import urlparse
from datetime import datetime

# Default values when lookups fail
DEFAULTS = {
    "domain_age_days": -1,
    "has_whois_data": 0,
    "whois_registrar_length": 0,
    "dns_record_count": 0,
    "has_dns_records": 0,
}


def _get_domain(url):
    """Extract the registerable domain from a URL."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        # Simple domain extraction (last two parts)
        parts = hostname.split('.')
        if len(parts) >= 2:
            return '.'.join(parts[-2:])
        return hostname
    except Exception:
        return ""


def extract_whois_features(url, timeout=3):
    """
    Extract WHOIS and DNS features for a URL.
    Returns default values on timeout or failure (graceful degradation).
    """
    features = dict(DEFAULTS)
    domain = _get_domain(url)
    
    if not domain:
        return features
    
    # ── WHOIS lookup ──────────────────────────────────
    try:
        import whois
        w = whois.whois(domain)
        
        if w and w.domain_name:
            features["has_whois_data"] = 1
            
            # Domain age
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date and isinstance(creation_date, datetime):
                age = (datetime.now() - creation_date).days
                features["domain_age_days"] = max(0, age)
            
            # Registrar info
            if w.registrar:
                features["whois_registrar_length"] = len(str(w.registrar))
    except Exception:
        pass  # Graceful failure — use defaults
    
    # ── DNS lookup ────────────────────────────────────
    try:
        import dns.resolver
        record_count = 0
        for rtype in ['A', 'MX', 'NS']:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = timeout
                resolver.lifetime = timeout
                answers = resolver.resolve(domain, rtype)
                record_count += len(answers)
            except Exception:
                pass
        
        features["dns_record_count"] = record_count
        features["has_dns_records"] = int(record_count > 0)
    except Exception:
        pass  # Graceful failure — use defaults
    
    return features


# Feature names for ML
WHOIS_FEATURE_NAMES = list(DEFAULTS.keys())


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "http://totally-fake-phish.xyz",
    ]
    
    for url in test_urls:
        print(f"\n{'='*50}")
        print(f"URL: {url}")
        features = extract_whois_features(url)
        for k, v in features.items():
            print(f"  {k}: {v}")

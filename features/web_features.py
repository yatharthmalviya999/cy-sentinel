"""
CyberSentinel — Web Behavior Feature Extraction
Fetches and analyzes webpage content for phishing indicators.
"""

from urllib.parse import urlparse

# Default values when page fetch fails
DEFAULTS = {
    "num_forms": 0,
    "has_password_field": 0,
    "has_external_form_action": 0,
    "num_external_links": 0,
    "num_script_tags": 0,
    "num_iframe_tags": 0,
    "has_login_form_keywords": 0,
    "num_redirects": 0,
    "page_title_length": 0,
    "has_suspicious_title": 0,
    "content_length": 0,
    "has_favicon": 0,
    "num_images": 0,
    "has_meta_refresh": 0,
}


def extract_web_features(url, timeout=5):
    """
    Fetch a webpage and extract behavioral features.
    Returns default values on timeout or failure (graceful degradation).
    """
    features = dict(DEFAULTS)
    
    try:
        import requests
        from bs4 import BeautifulSoup
        
        response = requests.get(url, timeout=timeout, allow_redirects=True, 
                                headers={"User-Agent": "Mozilla/5.0 CyberSentinel/1.0"})
        
        features["num_redirects"] = len(response.history)
        features["content_length"] = len(response.text)
        
        soup = BeautifulSoup(response.text, 'html.parser')
        parsed_url = urlparse(url)
        source_domain = parsed_url.hostname or ""
        
        # ── Forms analysis ────────────────────────────
        forms = soup.find_all('form')
        features["num_forms"] = len(forms)
        
        for form in forms:
            # Password fields
            pwd_inputs = form.find_all('input', {'type': 'password'})
            if pwd_inputs:
                features["has_password_field"] = 1
            
            # External form action
            action = form.get('action', '')
            if action:
                action_parsed = urlparse(action)
                if action_parsed.hostname and action_parsed.hostname != source_domain:
                    features["has_external_form_action"] = 1
        
        # ── Links analysis ────────────────────────────
        links = soup.find_all('a', href=True)
        external_count = 0
        for link in links:
            href_parsed = urlparse(link['href'])
            if href_parsed.hostname and href_parsed.hostname != source_domain:
                external_count += 1
        features["num_external_links"] = external_count
        
        # ── Script / iframe analysis ──────────────────
        features["num_script_tags"] = len(soup.find_all('script'))
        features["num_iframe_tags"] = len(soup.find_all('iframe'))
        
        # ── Login keyword detection ───────────────────
        page_text = soup.get_text().lower()
        login_keywords = ["login", "sign in", "log in", "username", "password",
                          "verify your", "confirm your", "enter your credentials"]
        features["has_login_form_keywords"] = int(any(kw in page_text for kw in login_keywords))
        
        # ── Title analysis ────────────────────────────
        title_tag = soup.find('title')
        if title_tag and title_tag.string:
            title = title_tag.string.strip()
            features["page_title_length"] = len(title)
            suspicious_title_words = ["login", "verify", "update", "confirm",
                                       "secure", "account", "suspended", "locked"]
            features["has_suspicious_title"] = int(any(w in title.lower() for w in suspicious_title_words))
        
        # ── Favicon ───────────────────────────────────
        favicon = soup.find('link', rel=lambda x: x and 'icon' in ' '.join(x).lower())
        features["has_favicon"] = int(favicon is not None)
        
        # ── Images ────────────────────────────────────
        features["num_images"] = len(soup.find_all('img'))
        
        # ── Meta refresh redirect ─────────────────────
        meta_refresh = soup.find('meta', attrs={'http-equiv': lambda x: x and x.lower() == 'refresh'})
        features["has_meta_refresh"] = int(meta_refresh is not None)
        
    except Exception:
        pass  # Graceful failure — use defaults
    
    return features


# Feature names for ML
WEB_FEATURE_NAMES = list(DEFAULTS.keys())


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "https://github.com",
    ]
    
    for url in test_urls:
        print(f"\n{'='*50}")
        print(f"URL: {url}")
        features = extract_web_features(url, timeout=5)
        for k, v in features.items():
            print(f"  {k}: {v}")

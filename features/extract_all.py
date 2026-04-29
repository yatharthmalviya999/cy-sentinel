"""
CyberSentinel — Combined Feature Extraction
Orchestrates all feature extractors into a single pipeline.
"""

import pandas as pd

from features.url_features import extract_url_features, FEATURE_NAMES as URL_FEATURES
from features.whois_features import extract_whois_features, WHOIS_FEATURE_NAMES, DEFAULTS as WHOIS_DEFAULTS
from features.web_features import extract_web_features, WEB_FEATURE_NAMES, DEFAULTS as WEB_DEFAULTS


# All feature names in order
ALL_FEATURE_NAMES = URL_FEATURES + WHOIS_FEATURE_NAMES + WEB_FEATURE_NAMES


def extract_for_prediction(url, use_whois=True, use_web=True, timeout=3):
    """
    Extract all features for a single URL (real-time prediction).
    
    Args:
        url: The URL to analyze
        use_whois: Whether to perform WHOIS/DNS lookups (slower)
        use_web: Whether to fetch/analyze the webpage (slower)
        timeout: Timeout in seconds for network operations
    
    Returns:
        Dictionary of feature_name → value
    """
    # Always extract URL features (instant, no network)
    features = extract_url_features(url)
    
    # WHOIS/DNS features (optional, ~1-3 seconds)
    if use_whois:
        whois_feats = extract_whois_features(url, timeout=timeout)
    else:
        whois_feats = dict(WHOIS_DEFAULTS)
    features.update(whois_feats)
    
    # Web behavior features (optional, ~2-5 seconds)
    if use_web:
        web_feats = extract_web_features(url, timeout=timeout)
    else:
        web_feats = dict(WEB_DEFAULTS)
    features.update(web_feats)
    
    return features


def extract_for_training(urls, labels, use_whois=False, use_web=False):
    """
    Extract features for a list of URLs (batch, for training).
    For synthetic data, we skip WHOIS/web features by default (use defaults).
    
    Args:
        urls: List of URL strings
        labels: List of labels (0=legit, 1=phishing)
        use_whois: Whether to do WHOIS lookups (very slow for large datasets)
        use_web: Whether to fetch pages (very slow for large datasets)
    
    Returns:
        pandas DataFrame with all features plus 'label' column
    """
    rows = []
    total = len(urls)
    
    for i, (url, label) in enumerate(zip(urls, labels)):
        if (i + 1) % 100 == 0 or i == 0:
            print(f"  Extracting features: {i+1}/{total}...")
        
        features = extract_for_prediction(url, use_whois=use_whois, use_web=use_web)
        features['label'] = label
        features['url'] = url
        rows.append(features)
    
    df = pd.DataFrame(rows)
    print(f"  ✅ Extracted {len(df)} samples with {len(ALL_FEATURE_NAMES)} features")
    return df


def features_to_dataframe(features_dict):
    """Convert a single feature dictionary to a DataFrame row for prediction."""
    return pd.DataFrame([{k: features_dict[k] for k in ALL_FEATURE_NAMES}])

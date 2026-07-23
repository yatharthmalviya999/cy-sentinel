"""
CyberSentinel — Flask API Server
Provides real-time phishing detection via REST API.
"""

import os
import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')
import json
import time
import re
import socket
import functools
import joblib
import numpy as np
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from typing import Optional
import requests as req_lib
import jwt
import bcrypt
import secrets

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from flask import Flask, request, jsonify, send_from_directory, redirect
from flask_cors import CORS

from auth_db import (
    init_db, create_user, authenticate_user, get_user_by_id,
    generate_reset_token, reset_password, check_username_available
)

from features.extract_all import (
    extract_for_prediction, features_to_dataframe, ALL_FEATURE_NAMES
)

# ─── Initialize Flask ────────────────────────────────────────────────────────

app = Flask(__name__)
CORS(app)  # Enable CORS for Chrome extension

# JWT secret key (generated once per server start — tokens invalidate on restart)
# For production, use a persistent key from environment variable
JWT_SECRET = os.environ.get('CYBERSENTINEL_JWT_SECRET', secrets.token_hex(32))
JWT_ALGORITHM = 'HS256'

# ─── Load model artifacts ────────────────────────────────────────────────────

MODEL_DIR = os.path.join(PROJECT_ROOT, "model")
model = None
explainer = None
metadata = None

# Extension heartbeat tracking
_extension_heartbeat = {
    "last_seen": 0,
    "version": None,
    "active_tabs": 0,
}


def load_model():
    """Load trained model and SHAP explainer."""
    global model, explainer, metadata
    
    model_path = os.path.join(MODEL_DIR, "model.pkl")
    explainer_path = os.path.join(MODEL_DIR, "explainer.pkl")
    meta_path = os.path.join(MODEL_DIR, "metadata.json")
    
    if not os.path.exists(model_path):
        print("❌ Model not found! Please run: python model/train.py")
        sys.exit(1)
    
    print("🔄 Loading model artifacts...")
    model = joblib.load(model_path)
    explainer = joblib.load(explainer_path)
    
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            metadata = json.load(f)
    
    print("✅ Model loaded successfully")
    print(f"   Features: {len(ALL_FEATURE_NAMES)}")
    if metadata:
        print(f"   Accuracy: {metadata.get('accuracy', 'N/A')}")


# ─── Geolocation helpers ─────────────────────────────────────────────────────

_geo_cache = {}   # domain → geo dict

def resolve_geo(url):
    """Resolve a URL to geographic coordinates via IP geolocation."""
    try:
        parsed = urlparse(url)
        domain = parsed.hostname or ''
        if not domain:
            return None

        # Check cache
        if domain in _geo_cache:
            return _geo_cache[domain]

        # Resolve domain → IP
        ip = socket.gethostbyname(domain)

        # Skip private/local IPs
        if ip.startswith(('127.', '10.', '192.168.', '172.')) or ip == '0.0.0.0':
            return None

        # Query free geolocation API (no key needed, 45 req/min)
        resp = req_lib.get(
            f'http://ip-api.com/json/{ip}',
            params={'fields': 'status,country,countryCode,city,lat,lon,isp,org'},
            timeout=3
        )
        data = resp.json()

        if data.get('status') != 'success':
            return None

        geo = {
            'ip': ip,
            'country': data.get('country', 'Unknown'),
            'countryCode': data.get('countryCode', ''),
            'city': data.get('city', 'Unknown'),
            'lat': data.get('lat', 0),
            'lon': data.get('lon', 0),
            'isp': data.get('isp', ''),
            'org': data.get('org', ''),
        }

        _geo_cache[domain] = geo
        return geo

    except Exception:
        return None


# ─── Helper functions ─────────────────────────────────────────────────────────

def get_verdict(score):
    """Map risk score to verdict."""
    if score <= 30:
        return "safe"
    elif score <= 60:
        return "warning"
    else:
        return "blocked"


def get_shap_reasons(shap_values, feature_values, top_n=5):
    """Convert SHAP values into human-readable reasons."""
    import shap as shap_lib
    
    # Get feature contributions
    contributions = []
    for i, name in enumerate(ALL_FEATURE_NAMES):
        sv = float(shap_values[i])
        fv = float(feature_values[i])
        
        if abs(sv) > 0.01:  # Only include meaningful contributions
            contributions.append({
                "feature": name,
                "shap_value": round(sv, 4),
                "feature_value": round(fv, 4),
                "direction": "phishing" if sv > 0 else "safe",
            })
    
    # Sort by absolute impact
    contributions.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
    top_contribs = contributions[:top_n]
    
    # Generate human-readable reasons
    REASON_TEMPLATES = {
        "url_length": lambda v, d: f"URL is unusually {'long' if d == 'phishing' else 'short'} ({int(v)} chars)",
        "has_ip_address": lambda v, d: "Uses IP address instead of domain name" if v > 0 else None,
        "num_subdomains": lambda v, d: f"Has {int(v)} subdomains (suspicious depth)" if d == "phishing" else None,
        "uses_https": lambda v, d: "Does not use HTTPS encryption" if v == 0 and d == "phishing" else "Uses HTTPS encryption",
        "has_suspicious_tld": lambda v, d: "Uses a suspicious top-level domain" if v > 0 else None,
        "num_suspicious_keywords": lambda v, d: f"Contains {int(v)} suspicious keywords" if v > 0 else None,
        "has_login_keyword": lambda v, d: "Contains login-related keywords in URL" if v > 0 else None,
        "has_verify_keyword": lambda v, d: "Contains verification keywords in URL" if v > 0 else None,
        "has_account_keyword": lambda v, d: "Contains account/credential keywords" if v > 0 else None,
        "has_bank_keyword": lambda v, d: "Contains banking-related keywords" if v > 0 else None,
        "domain_entropy": lambda v, d: f"Domain name has {'high' if d == 'phishing' else 'normal'} randomness (entropy: {v:.2f})",
        "has_at_symbol": lambda v, d: "URL contains @ symbol (redirect trick)" if v > 0 else None,
        "has_port": lambda v, d: "Uses non-standard port number" if v > 0 else None,
        "num_dots": lambda v, d: f"URL contains {int(v)} dots (unusual structure)" if d == "phishing" else None,
        "is_shortened": lambda v, d: "Uses URL shortener service" if v > 0 else None,
        "has_encoded_chars": lambda v, d: "Contains encoded/obfuscated characters" if v > 0 else None,
        "has_password_field": lambda v, d: "Page contains password input field" if v > 0 else None,
        "has_external_form_action": lambda v, d: "Form submits data to external domain" if v > 0 else None,
        "domain_age_days": lambda v, d: f"Domain is {'very new' if v < 30 else 'established'} ({int(v)} days old)" if v >= 0 else "Domain age unknown",
        "has_common_tld": lambda v, d: "Uses a common, trusted top-level domain" if v > 0 and d == "safe" else None,
        "special_char_ratio": lambda v, d: f"High ratio of special characters ({v:.1%})" if d == "phishing" else None,
        "path_depth": lambda v, d: f"Deep URL path ({int(v)} levels)" if d == "phishing" and v > 3 else None,
    }
    
    reasons = []
    for contrib in top_contribs:
        name = contrib["feature"]
        value = contrib["feature_value"]
        direction = contrib["direction"]
        
        if name in REASON_TEMPLATES:
            reason = REASON_TEMPLATES[name](value, direction)
            if reason:
                reasons.append({
                    "text": reason,
                    "impact": direction,
                    "strength": round(abs(contrib["shap_value"]), 3),
                })
        else:
            # Generic reason
            reasons.append({
                "text": f"{name.replace('_', ' ').title()}: {value:.2f}",
                "impact": direction,
                "strength": round(abs(contrib["shap_value"]), 3),
            })
    
    return reasons


# ─── API Routes ───────────────────────────────────────────────────────────────

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint with detailed component status."""
    # Determine model details
    model_info = {
        "loaded": model is not None,
        "type": type(model).__name__ if model else None,
        "features": len(ALL_FEATURE_NAMES) if model else 0,
    }
    if metadata:
        model_info["accuracy"] = metadata.get("accuracy")
        model_info["precision"] = metadata.get("precision")
        model_info["recall"] = metadata.get("recall")
        model_info["f1"] = metadata.get("f1")
        model_info["trained_on"] = metadata.get("samples")

    # SHAP explainer details
    shap_info = {
        "loaded": explainer is not None,
        "type": type(explainer).__name__ if explainer else None,
    }

    # Extension heartbeat status
    ext_timeout = 60  # consider offline if no ping in 60s
    ext_last = _extension_heartbeat["last_seen"]
    ext_connected = (time.time() - ext_last) < ext_timeout if ext_last > 0 else False
    extension_info = {
        "connected": ext_connected,
        "last_seen": ext_last if ext_last > 0 else None,
        "version": _extension_heartbeat["version"],
        "active_tabs": _extension_heartbeat["active_tabs"],
    }

    return jsonify({
        "status": "healthy",
        "version": "1.0.0",
        "uptime": round(time.time() - _server_start_time, 1),
        "model": model_info,
        "shap": shap_info,
        "extension": extension_info,
    })


@app.route('/extension/heartbeat', methods=['POST'])
def extension_heartbeat():
    """Receive heartbeat pings from the Chrome extension."""
    global _extension_heartbeat
    data = request.get_json() or {}
    _extension_heartbeat["last_seen"] = time.time()
    _extension_heartbeat["version"] = data.get("version", "unknown")
    _extension_heartbeat["active_tabs"] = data.get("active_tabs", 0)
    return jsonify({"status": "ok"})


@app.route('/predict', methods=['POST'])
def predict():
    """
    Predict whether a URL is phishing.
    
    Request body: {"url": "http://example.com"}
    Optional params: {"use_whois": false, "use_web": false}
    """
    if model is None:
        return jsonify({"error": "Model not loaded"}), 503
    
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({"error": "Missing 'url' in request body"}), 400
    
    url = data['url']
    use_whois = data.get('use_whois', False)
    use_web = data.get('use_web', False)
    
    try:
        # Extract features
        features = extract_for_prediction(url, use_whois=use_whois, use_web=use_web)
        
        # Prepare for prediction
        X = features_to_dataframe(features)
        X_values = X.values
        
        # Predict
        prob = model.predict_proba(X_values)[0]
        phishing_prob = float(prob[1])
        
        # Score (0-100)
        score = int(round(phishing_prob * 100))
        label = "phishing" if phishing_prob >= 0.5 else "safe"
        verdict = get_verdict(score)
        
        # SHAP explanations
        shap_values = explainer.shap_values(X_values)[0]
        reasons = get_shap_reasons(shap_values, X_values[0])
        
        # Geolocation
        geo = resolve_geo(url)

        response = {
            "url": url,
            "score": score,
            "probability": round(phishing_prob, 4),
            "label": label,
            "verdict": verdict,
            "reasons": reasons,
            "geo": geo,
            "features": {k: round(float(v), 4) if isinstance(v, (float, np.floating)) else int(v) 
                        for k, v in features.items()},
        }
        
        return jsonify(response)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/batch', methods=['POST'])
def batch_predict():
    """
    Batch prediction for multiple URLs.
    
    Request body: {"urls": ["http://example1.com", "http://example2.com"]}
    """
    if model is None:
        return jsonify({"error": "Model not loaded"}), 503
    
    data = request.get_json()
    if not data or 'urls' not in data:
        return jsonify({"error": "Missing 'urls' in request body"}), 400
    
    urls = data['urls'][:20]  # Limit to 20 URLs
    results = []
    
    for url in urls:
        try:
            features = extract_for_prediction(url, use_whois=False, use_web=False)
            X = features_to_dataframe(features)
            prob = model.predict_proba(X.values)[0]
            score = int(round(float(prob[1]) * 100))
            
            results.append({
                "url": url,
                "score": score,
                "label": "phishing" if prob[1] >= 0.5 else "safe",
                "verdict": get_verdict(score),
            })
        except Exception as e:
            results.append({"url": url, "error": str(e)})
    
    return jsonify({"results": results})


# ─── Geolocation endpoint ─────────────────────────────────────────────────────

@app.route('/geolocate', methods=['POST'])
def geolocate():
    """Resolve geographic location for a URL."""
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({"error": "Missing 'url' in request body"}), 400

    geo = resolve_geo(data['url'])
    if geo:
        return jsonify(geo)
    return jsonify({"error": "Could not resolve location"}), 404


# ─── JWT Helpers ──────────────────────────────────────────────────────────────

def generate_jwt(user: dict, remember: bool = False) -> str:
    """Generate a JWT token for a user."""
    expiry = timedelta(days=30) if remember else timedelta(hours=24)
    payload = {
        'user_id': user['id'],
        'username': user['username'],
        'role': user['role'],
        'exp': datetime.now(timezone.utc) + expiry,
        'iat': datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_jwt(token: str) -> Optional[dict]:
    """Decode and verify a JWT token. Returns payload or None."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def auth_required(f):
    """Decorator to require a valid JWT token."""
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid Authorization header'}), 401

        token = auth_header.split(' ', 1)[1]
        payload = decode_jwt(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401

        # Attach user info to request context
        request.user = payload
        return f(*args, **kwargs)
    return decorated


# ─── Auth Routes ──────────────────────────────────────────────────────────────

@app.route('/auth/signup', methods=['POST'])
def auth_signup():
    """Register a new user."""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Request body required'}), 400

    full_name = (data.get('full_name') or '').strip()
    email = (data.get('email') or '').strip().lower()
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    role = data.get('role', 'analyst')

    # ── Validation ──
    errors = []
    if not full_name or len(full_name) < 2:
        errors.append('Full name is required (min 2 characters).')
    if not email or not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        errors.append('A valid email address is required.')
    if not username or len(username) < 3 or not re.match(r'^[a-zA-Z0-9_]+$', username):
        errors.append('Username must be 3+ alphanumeric characters (underscores allowed).')
    if len(password) < 8:
        errors.append('Password must be at least 8 characters.')
    if role not in ('analyst', 'admin'):
        role = 'analyst'

    if errors:
        return jsonify({'error': errors[0], 'errors': errors}), 400

    try:
        user = create_user(full_name, email, username, password, role)
        token = generate_jwt(user, remember=False)
        return jsonify({
            'message': 'Account created successfully',
            'token': token,
            'user': user,
        }), 201
    except ValueError as e:
        return jsonify({'error': str(e)}), 409


@app.route('/auth/login', methods=['POST'])
def auth_login():
    """Authenticate a user and return a JWT."""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Request body required'}), 400

    identifier = (data.get('identifier') or '').strip()
    password = data.get('password') or ''
    remember = data.get('remember', False)

    if not identifier or not password:
        return jsonify({'error': 'Email/username and password are required.'}), 400

    user = authenticate_user(identifier, password)
    if not user:
        return jsonify({'error': 'Invalid credentials. Please try again.'}), 401

    token = generate_jwt(user, remember=remember)
    return jsonify({
        'message': 'Login successful',
        'token': token,
        'user': user,
    })


@app.route('/auth/guest', methods=['POST'])
def auth_guest():
    """Create a temporary guest session with limited access."""
    import random
    guest_id = f"guest_{secrets.token_hex(4)}"
    guest_user = {
        'id': guest_id,
        'username': guest_id,
        'full_name': 'Guest User',
        'role': 'guest',
    }
    # Short-lived token for guests (2 hours)
    payload = {
        'user_id': guest_id,
        'username': guest_id,
        'role': 'guest',
        'exp': datetime.now(timezone.utc) + timedelta(hours=2),
        'iat': datetime.now(timezone.utc),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return jsonify({
        'message': 'Guest session created',
        'token': token,
        'user': guest_user,
    })


@app.route('/auth/me', methods=['GET'])
@auth_required
def auth_me():
    """Return current authenticated user profile."""
    user = get_user_by_id(request.user['user_id'])
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify({'user': user})


@app.route('/auth/logout', methods=['POST'])
def auth_logout():
    """Logout (client removes token; server acknowledges)."""
    return jsonify({'message': 'Logged out successfully'})


@app.route('/auth/forgot-password', methods=['POST'])
def auth_forgot_password():
    """Generate a password reset token."""
    data = request.get_json()
    email = (data.get('email') or '').strip().lower() if data else ''

    if not email:
        return jsonify({'error': 'Email is required.'}), 400

    token = generate_reset_token(email)
    if token:
        # In a production app, this would be emailed.
        # For local dev, print to console.
        print(f"\n🔑 Password reset token for {email}: {token}\n")

    # Always return success to prevent email enumeration
    return jsonify({
        'message': 'If an account with that email exists, a reset link has been generated. Check the server console.'
    })


@app.route('/auth/reset-password', methods=['POST'])
def auth_reset_password():
    """Reset password using a valid token."""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'Request body required'}), 400

    token = (data.get('token') or '').strip()
    new_password = data.get('new_password') or ''

    if not token:
        return jsonify({'error': 'Reset token is required.'}), 400
    if len(new_password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters.'}), 400

    success = reset_password(token, new_password)
    if success:
        return jsonify({'message': 'Password reset successfully. You can now log in.'})
    else:
        return jsonify({'error': 'Invalid or expired reset token.'}), 400


@app.route('/auth/check-username', methods=['GET'])
def auth_check_username():
    """Check if a username is available."""
    username = request.args.get('username', '').strip()
    if not username or len(username) < 3:
        return jsonify({'available': False, 'error': 'Username too short'})
    available = check_username_available(username)
    return jsonify({'available': available, 'username': username})


# ─── Auth Pages ───────────────────────────────────────────────────────────────

@app.route('/login')
def login_page():
    """Serve the login page."""
    auth_dir = os.path.join(PROJECT_ROOT, "auth")
    return send_from_directory(auth_dir, 'login.html')

@app.route('/signup')
def signup_page():
    """Serve the signup page."""
    auth_dir = os.path.join(PROJECT_ROOT, "auth")
    return send_from_directory(auth_dir, 'signup.html')

@app.route('/forgot-password')
def forgot_password_page():
    """Serve the forgot password page."""
    auth_dir = os.path.join(PROJECT_ROOT, "auth")
    return send_from_directory(auth_dir, 'forgot.html')

@app.route('/auth/<path:filename>')
def auth_static(filename):
    """Serve static files for auth pages (css, js)."""
    auth_dir = os.path.join(PROJECT_ROOT, "auth")
    return send_from_directory(auth_dir, filename)

@app.route('/')
def root_redirect():
    """Redirect root to login page."""
    return redirect('/login')


# ─── Dashboard ────────────────────────────────────────────────────────────────

@app.route('/dashboard')
def dashboard_index():
    """Serve the analytics dashboard."""
    dashboard_dir = os.path.join(PROJECT_ROOT, "dashboard")
    return send_from_directory(dashboard_dir, 'index.html')

@app.route('/dashboard/<path:filename>')
def dashboard_static(filename):
    """Serve static files for the dashboard (css, js, etc.)."""
    dashboard_dir = os.path.join(PROJECT_ROOT, "dashboard")
    return send_from_directory(dashboard_dir, filename)


# ─── Main ─────────────────────────────────────────────────────────────────────

_server_start_time = time.time()

if __name__ == '__main__':
    _server_start_time = time.time()
    init_db()  # Initialize auth database
    load_model()
    print("\n🛡️  CyberSentinel API Server")
    print("   http://localhost:5050")
    print("   POST /predict  — Analyze a URL")
    print("   POST /batch    — Batch analysis")
    print("   GET  /health   — Health check")
    print("   POST /auth/signup  — Register")
    print("   POST /auth/login   — Authenticate")
    print("   GET  /login        — Login page")
    print("   GET  /dashboard    — Dashboard\n")
    app.run(debug=True, host='0.0.0.0', port=5050)

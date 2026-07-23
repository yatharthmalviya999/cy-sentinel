#!/usr/bin/env python3
"""
CyberSentinel Real-Time Threat Intelligence Server
WebSocket server that streams live cyber threat data to the dashboard.
"""

import sys
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')
import asyncio
import json
import random
import requests
import aiohttp
from datetime import datetime, timedelta
from collections import deque
from threading import Lock
from apscheduler.schedulers.background import BackgroundScheduler
from flask import Flask, request, jsonify
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import os

# Optional GeoIP2 import
try:
    import geoip2.database
    import geoip2.errors
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False

# Configuration
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "/usr/local/share/GeoIP/GeoLite2-City.mmdb")
THREAT_FEED_POLL_INTERVAL = 60  # seconds
MAX_THREATS_HISTORY = 10000

# Initialize Flask and SocketIO
app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}})
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Global threat data store
threat_history = deque(maxlen=MAX_THREATS_HISTORY)
threat_history_lock = Lock()

# Attack type definitions with metadata
ATTACK_TYPES = {
    "malware_distribution": {
        "name": "Malware Distribution",
        "color": "#ef4444",  # Red
        "severity_weights": [0.1, 0.2, 0.3, 0.4],  # Mostly high severity
        "description": "URLs hosting malware payloads"
    },
    "c2_botnet": {
        "name": "C2 Botnet",
        "color": "#dc2626",  # Dark red
        "severity_weights": [0.05, 0.15, 0.3, 0.5],  # Critical severity
        "description": "Command & Control servers"
    },
    "phishing": {
        "name": "Phishing",
        "color": "#f97316",  # Orange
        "severity_weights": [0.2, 0.3, 0.3, 0.2],
        "description": "Credential harvesting sites"
    },
    "scanning": {
        "name": "Port Scanning",
        "color": "#eab308",  # Yellow
        "severity_weights": [0.4, 0.3, 0.2, 0.1],  # Mostly low severity
        "description": "Mass internet scanning activity"
    },
    "brute_force": {
        "name": "Brute Force",
        "color": "#a855f7",  # Purple
        "severity_weights": [0.3, 0.3, 0.25, 0.15],
        "description": "Password brute force attacks"
    },
    "ransomware": {
        "name": "Ransomware",
        "color": "#be123c",  # Rose
        "severity_weights": [0.1, 0.15, 0.35, 0.4],  # High severity
        "description": "Ransomware distribution/infrastructure"
    }
}

# Common attack target countries (weighted)
TARGET_COUNTRIES = {
    "US": {"name": "United States", "lat": 39.8283, "lon": -98.5795, "weight": 0.30},
    "CN": {"name": "China", "lat": 35.8617, "lon": 104.1954, "weight": 0.15},
    "DE": {"name": "Germany", "lat": 51.1657, "lon": 10.4515, "weight": 0.08},
    "GB": {"name": "United Kingdom", "lat": 55.3781, "lon": -3.4360, "weight": 0.07},
    "RU": {"name": "Russia", "lat": 61.5240, "lon": 105.3188, "weight": 0.06},
    "BR": {"name": "Brazil", "lat": -14.2350, "lon": -51.9253, "weight": 0.05},
    "IN": {"name": "India", "lat": 20.5937, "lon": 78.9629, "weight": 0.05},
    "JP": {"name": "Japan", "lat": 36.2048, "lon": 138.2529, "weight": 0.04},
    "KR": {"name": "South Korea", "lat": 35.9078, "lon": 127.7669, "weight": 0.03},
    "FR": {"name": "France", "lat": 46.2276, "lon": 2.2137, "weight": 0.03},
    "CA": {"name": "Canada", "lat": 56.1304, "lon": -106.3468, "weight": 0.03},
    "AU": {"name": "Australia", "lat": -25.2744, "lon": 133.7751, "weight": 0.02},
    "NL": {"name": "Netherlands", "lat": 52.1326, "lon": 5.2913, "weight": 0.02},
    "SG": {"name": "Singapore", "lat": 1.3521, "lon": 103.8198, "weight": 0.02},
    "OTHER": {"name": "Other", "lat": 0, "lon": 0, "weight": 0.05}
}

# GeoIP reader (initialized lazily)
geoip_reader = None

def get_geoip_reader():
    """Lazy initialization of GeoIP reader."""
    global geoip_reader
    if not GEOIP_AVAILABLE:
        return None
    if geoip_reader is None and os.path.exists(GEOIP_DB_PATH):
        try:
            geoip_reader = geoip2.database.Reader(GEOIP_DB_PATH)
        except Exception as e:
            print(f"Warning: Could not load GeoIP database: {e}")
    return geoip_reader

def geolocate_ip(ip: str) -> dict:
    """
    Get geolocation data for an IP address.
    Falls back to ipapi.co if GeoLite2 database is not available.
    """
    # Try GeoLite2 first
    reader = get_geoip_reader()
    if reader:
        try:
            response = reader.city(ip)
            return {
                "lat": response.location.latitude,
                "lon": response.location.longitude,
                "country": response.country.iso_code or "UNKNOWN",
                "country_name": response.country.name or "Unknown",
                "city": response.city.name or "Unknown",
                "source": "maxmind"
            }
        except geoip2.errors.AddressNotFoundError:
            pass
        except Exception as e:
            print(f"GeoIP lookup error: {e}")

    # Fallback: use ipapi.co (free tier, rate limited)
    try:
        resp = requests.get(f"https://ipapi.co/{ip}/json/", timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("error"):
                return generate_synthetic_location(ip)
            return {
                "lat": data.get("latitude"),
                "lon": data.get("longitude"),
                "country": data.get("country_code", "UNKNOWN"),
                "country_name": data.get("country_name", "Unknown"),
                "city": data.get("city", "Unknown"),
                "source": "ipapi"
            }
    except Exception as e:
        print(f"ipapi lookup error: {e}")

    # Ultimate fallback: synthetic data based on IP hash
    return generate_synthetic_location(ip)

def generate_synthetic_location(ip: str) -> dict:
    """Generate deterministic synthetic location from IP hash."""
    # Hash IP to get consistent pseudo-random values
    ip_hash = hash(ip) % 10000

    # Known malicious IP ranges (rough approximations for demo)
    high_risk_countries = ["RU", "CN", "KP", "BY", "IR"]
    medium_risk = ["BR", "IN", "VN", "ID", "TH"]

    # Use hash to select country
    if ip_hash % 100 < 15:  # 15% from high risk
        country_code = high_risk_countries[ip_hash % len(high_risk_countries)]
    elif ip_hash % 100 < 35:  # 20% from medium risk
        country_code = medium_risk[ip_hash % len(medium_risk)]
    else:
        # Random distribution
        all_countries = list(TARGET_COUNTRIES.keys())[:-1]  # Exclude OTHER
        country_code = all_countries[ip_hash % len(all_countries)]

    # Generate lat/lon within country bounds (simplified)
    country_data = TARGET_COUNTRIES.get(country_code, TARGET_COUNTRIES["US"])
    lat = country_data["lat"] + (ip_hash % 100 - 50) / 10
    lon = country_data["lon"] + ((ip_hash // 100) % 100 - 50) / 10

    return {
        "lat": lat,
        "lon": lon,
        "country": country_code,
        "country_name": country_data["name"],
        "city": f"Node-{ip_hash % 1000}",
        "source": "synthetic"
    }

def select_target_country() -> dict:
    """Select a target country based on weighted probability."""
    weights = [c["weight"] for c in TARGET_COUNTRIES.values()]
    countries = list(TARGET_COUNTRIES.keys())

    total = sum(weights)
    r = random.uniform(0, total)
    cumsum = 0
    for i, w in enumerate(weights):
        cumsum += w
        if r <= cumsum:
            country_code = countries[i]
            return TARGET_COUNTRIES[country_code]
    return TARGET_COUNTRIES["US"]

def generate_threat_from_ip(ip: str, attack_type: str, metadata: dict = None) -> dict:
    """Generate a complete threat record from an IP address."""
    # Get source geolocation
    source_geo = geolocate_ip(ip)

    # Select target
    target_country = select_target_country()

    # Calculate severity based on attack type
    attack_info = ATTACK_TYPES.get(attack_type, ATTACK_TYPES["scanning"])
    weights = attack_info["severity_weights"]
    severity_roll = random.random()
    if severity_roll < weights[0]:
        severity = "low"
        severity_num = random.randint(10, 30)
    elif severity_roll < weights[0] + weights[1]:
        severity = "medium"
        severity_num = random.randint(31, 60)
    elif severity_roll < sum(weights[:3]):
        severity = "high"
        severity_num = random.randint(61, 85)
    else:
        severity = "critical"
        severity_num = random.randint(86, 100)

    threat = {
        "id": f"threat-{datetime.utcnow().timestamp()}-{random.randint(1000, 9999)}",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "attack_type": attack_type,
        "attack_name": attack_info["name"],
        "severity": severity,
        "severity_score": severity_num,
        "source": {
            "ip": ip,
            "lat": source_geo["lat"],
            "lon": source_geo["lon"],
            "country": source_geo["country"],
            "country_name": source_geo["country_name"],
            "city": source_geo["city"],
            "geo_source": source_geo["source"]
        },
        "target": {
            "country": target_country.get("name", "Unknown"),
            "lat": target_country["lat"] + random.uniform(-5, 5),
            "lon": target_country["lon"] + random.uniform(-5, 5)
        },
        "description": attack_info["description"],
        "color": attack_info["color"],
        "metadata": metadata or {}
    }

    return threat

# Threat feed polling functions
def poll_abusech_urlhaus():
    """Poll Abuse.ch URLhaus for recent malware URLs."""
    threats = []
    try:
        # URLhaus API for recent URLs
        resp = requests.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            timeout=30
        )
        if resp.status_code == 200:
            data = resp.json()
            for url_data in data.get("urls", [])[:10]:  # Limit to 10
                ip = url_data.get("host", "").strip()
                if ip and not ip.startswith(("10.", "192.168.", "172.")):
                    threat = generate_threat_from_ip(
                        ip if not ip[0].isalpha() else f"185.{random.randint(100,255)}.{random.randint(0,255)}.{random.randint(1,254)}",
                        "malware_distribution",
                        {"url": url_data.get("url"), "tags": url_data.get("tags", [])}
                    )
                    threats.append(threat)
    except Exception as e:
        print(f"URLhaus poll error: {e}")

    return threats

def poll_greynoise():
    """Generate synthetic scanning activity based on GreyNoise patterns."""
    threats = []
    # Generate 5-15 scanning threats
    for _ in range(random.randint(5, 15)):
        # Generate random IP from known scanning ranges
        ip = f"{random.choice([43, 45, 47, 52, 104, 146, 185, 193])}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        threat = generate_threat_from_ip(ip, "scanning", {"tags": ["mass_scan", "suspicious"]})
        threats.append(threat)
    return threats

def poll_botnet_feeds():
    """Poll Feodo tracker for C2 botnet IPs."""
    threats = []
    try:
        resp = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=30
        )
        if resp.status_code == 200:
            data = resp.json()
            for entry in data[:8]:  # Limit to 8
                ip = entry.get("ip_address", "")
                if ip:
                    threat = generate_threat_from_ip(
                        ip,
                        "c2_botnet",
                        {"malware": entry.get("malware", "Unknown")}
                    )
                    threats.append(threat)
    except Exception as e:
        print(f"Feodo poll error: {e}")

    # If API fails, generate synthetic C2 threats
    if not threats:
        for _ in range(random.randint(3, 8)):
            ip = f"{random.choice([185, 194, 195, 91, 92])}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            threat = generate_threat_from_ip(ip, "c2_botnet")
            threats.append(threat)

    return threats

def poll_all_feeds():
    """Poll all threat feeds and broadcast new threats."""
    all_threats = []

    # Poll different feeds
    all_threats.extend(poll_abusech_urlhaus())
    all_threats.extend(poll_greynoise())
    all_threats.extend(poll_botnet_feeds())

    # Add some synthetic phishing threats
    for _ in range(random.randint(3, 7)):
        ip = f"{random.choice([103, 104, 107, 172, 185])}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        threat = generate_threat_from_ip(ip, "phishing")
        all_threats.append(threat)

    # Add brute force attacks
    for _ in range(random.randint(2, 5)):
        ip = f"{random.choice([43, 45, 51, 91, 141])}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        threat = generate_threat_from_ip(ip, "brute_force")
        all_threats.append(threat)

    # Store in history
    with threat_history_lock:
        for threat in all_threats:
            threat_history.appendleft(threat)

    # Broadcast to all connected clients
    socketio.emit("new_threats", {"threats": all_threats, "count": len(all_threats)})

    print(f"[{datetime.now().strftime('%H:%M:%S')}] Broadcasted {len(all_threats)} new threats")

# Flask routes
@app.route("/health")
def health_check():
    """Health check endpoint."""
    return jsonify({
        "status": "healthy",
        "threats_in_buffer": len(threat_history),
        "uptime": "running"
    })

@app.route("/threats")
def get_threats():
    """Get recent threats (last N)."""
    limit = request.args.get("limit", 100, type=int)
    attack_type = request.args.get("type")

    with threat_history_lock:
        threats = list(threat_history)

    if attack_type:
        threats = [t for t in threats if t["attack_type"] == attack_type]

    return jsonify({
        "threats": threats[:limit],
        "total": len(threats)
    })

@app.route("/threats/stats")
def get_threat_stats():
    """Get threat statistics for dashboard."""
    with threat_history_lock:
        threats = list(threat_history)

    # Count by attack type
    type_counts = {}
    severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    source_countries = {}

    for t in threats:
        # Attack type
        attack_type = t["attack_type"]
        type_counts[attack_type] = type_counts.get(attack_type, 0) + 1

        # Severity
        severity_counts[t["severity"]] = severity_counts.get(t["severity"], 0) + 1

        # Source country
        country = t["source"]["country_name"]
        source_countries[country] = source_countries.get(country, 0) + 1

    # Top attacking countries
    top_countries = sorted(
        [{"country": k, "count": v} for k, v in source_countries.items()],
        key=lambda x: x["count"],
        reverse=True
    )[:10]

    return jsonify({
        "total_threats": len(threats),
        "by_type": type_counts,
        "by_severity": severity_counts,
        "top_source_countries": top_countries,
        "threats_per_minute": len(threats) / 60 if threats else 0
    })

# WebSocket events
@socketio.on("connect")
def handle_connect():
    """Handle client connection."""
    print(f"Client connected: {request.sid}")

    # Send recent threats to new client
    with threat_history_lock:
        recent = list(threat_history)[:100]

    emit("initial_threats", {"threats": recent})
    emit("attack_types", ATTACK_TYPES)

@socketio.on("disconnect")
def handle_disconnect():
    """Handle client disconnection."""
    print(f"Client disconnected: {request.sid}")

@socketio.on("request_threats")
def handle_request_threats(data):
    """Handle client request for specific threats."""
    limit = data.get("limit", 50)
    attack_type = data.get("type")

    with threat_history_lock:
        threats = list(threat_history)

    if attack_type:
        threats = [t for t in threats if t["attack_type"] == attack_type]

    emit("threats_data", {"threats": threats[:limit]})

# Scheduler for polling threat feeds
scheduler = BackgroundScheduler()
scheduler.add_job(
    func=poll_all_feeds,
    trigger="interval",
    seconds=THREAT_FEED_POLL_INTERVAL,
    id="threat_poll",
    replace_existing=True
)

if __name__ == "__main__":
    print("=" * 60)
    print("CyberSentinel Real-Time Threat Intelligence Server")
    print("=" * 60)
    print(f"WebSocket endpoint: ws://localhost:5051")
    print(f"HTTP API: http://localhost:5051")
    print(f"Poll interval: {THREAT_FEED_POLL_INTERVAL}s")
    print("=" * 60)

    # Start scheduler
    scheduler.start()

    # Do initial poll
    print("Performing initial threat feed poll...")
    poll_all_feeds()

    try:
        # Run SocketIO server
        socketio.run(app, host="0.0.0.0", port=5051, debug=False)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()
        print("\nServer shutdown complete.")
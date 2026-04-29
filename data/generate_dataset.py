"""
CyberSentinel — Synthetic Dataset Generator
Generates a balanced dataset of phishing and legitimate URLs for training.
Includes realistic legitimate patterns: UUIDs, session IDs, long paths, OAuth, etc.
"""

import csv
import random
import string
import uuid
import os

random.seed(42)

# ─── Legitimate URL patterns ─────────────────────────────────────────────────

LEGIT_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com", "wikipedia.org",
    "twitter.com", "instagram.com", "linkedin.com", "reddit.com", "netflix.com",
    "microsoft.com", "apple.com", "github.com", "stackoverflow.com", "medium.com",
    "dropbox.com", "spotify.com", "pinterest.com", "tumblr.com", "wordpress.com",
    "adobe.com", "salesforce.com", "shopify.com", "zoom.us", "slack.com",
    "trello.com", "notion.so", "figma.com", "canva.com", "stripe.com",
    "paypal.com", "ebay.com", "walmart.com", "target.com", "bestbuy.com",
    "homedepot.com", "lowes.com", "costco.com", "ikea.com", "nike.com",
    "adidas.com", "underarmour.com", "espn.com", "cnn.com", "bbc.com",
    "nytimes.com", "washingtonpost.com", "reuters.com", "bloomberg.com", "forbes.com",
    "techcrunch.com", "wired.com", "theverge.com", "arstechnica.com", "engadget.com",
    "coursera.org", "udemy.com", "edx.org", "khanacademy.org", "duolingo.com",
    "airbnb.com", "booking.com", "expedia.com", "tripadvisor.com", "kayak.com",
    "uber.com", "lyft.com", "doordash.com", "grubhub.com", "instacart.com",
    "twitch.tv", "discord.com", "telegram.org", "whatsapp.com", "signal.org",
    "gitlab.com", "bitbucket.org", "npmjs.com", "pypi.org", "docker.com",
    "aws.amazon.com", "cloud.google.com", "azure.microsoft.com", "heroku.com",
    "digitalocean.com", "cloudflare.com", "fastly.com", "akamai.com",
    "mongodb.com", "postgresql.org", "mysql.com", "redis.io", "elastic.co",
    # AI / SaaS platforms with unusual TLDs
    "claude.ai", "openai.com", "anthropic.com", "huggingface.co", "perplexity.ai",
    "gemini.google.com", "copilot.microsoft.com", "bard.google.com",
    "vercel.com", "netlify.com", "supabase.com", "firebase.google.com",
    "planetscale.com", "railway.app", "render.com", "fly.io",
    # Auth / login-oriented legitimate domains
    "accounts.google.com", "login.microsoftonline.com", "auth0.com",
    "appleid.apple.com", "id.atlassian.com", "sso.godaddy.com",
    "auth.docker.io", "login.salesforce.com", "signin.aws.amazon.com",
]

LEGIT_PATHS = [
    "", "/", "/about", "/contact", "/help", "/pricing", "/blog",
    "/docs", "/support", "/terms", "/privacy", "/careers",
    "/products", "/services", "/features", "/login", "/signup",
    "/news", "/articles", "/resources", "/faq", "/community",
    "/download", "/updates", "/changelog", "/api", "/developers",
    "/settings", "/profile", "/dashboard", "/account", "/notifications",
    "/search", "/explore", "/trending", "/popular", "/new",
    "/signin", "/register", "/auth/callback", "/oauth/authorize",
]


def _random_uuid():
    return str(uuid.uuid4())


def _random_hex(length=24):
    return ''.join(random.choices('0123456789abcdef', k=length))


def _random_slug():
    words = ["getting-started", "how-to-use", "best-practices", "introduction",
             "tutorial", "quick-start", "advanced-guide", "release-notes",
             "machine-learning", "data-science", "web-development",
             "cloud-computing", "artificial-intelligence", "deep-learning",
             "open-source", "version-control", "continuous-integration"]
    return random.choice(words)


def generate_legit_url():
    """Generate a realistic legitimate URL — including long paths, UUIDs, IDs."""
    domain = random.choice(LEGIT_DOMAINS)
    scheme = "https" if random.random() < 0.97 else "http"

    # Sometimes add a subdomain
    if random.random() < 0.15 and not any(domain.startswith(s) for s in ["accounts.", "login.", "auth.", "id.", "sso.", "signin.", "cloud.", "gemini.", "copilot.", "bard.", "firebase.", "aws."]):
        subdomain = random.choice(["www", "blog", "docs", "help", "support", "app", "mail", "api", "m", "my"])
        domain = f"{subdomain}.{domain}"

    # Weighted path patterns — realistic distribution
    pattern = random.choices(
        ["simple", "with_id", "with_uuid", "with_slug", "deep_path",
         "with_query", "oauth_flow", "api_path", "article_path", "chat_session"],
        weights=[25, 15, 15, 10, 8, 10, 5, 5, 5, 7],
        k=1
    )[0]

    if pattern == "simple":
        path = random.choice(LEGIT_PATHS)
        query = ""

    elif pattern == "with_id":
        # /user/12345 or /post/789012 or /item/A0B1C2D3
        resource = random.choice(["user", "post", "item", "video", "watch",
                                   "product", "order", "thread", "issue", "pull",
                                   "commit", "repo", "channel", "playlist"])
        id_val = random.choice([
            str(random.randint(1, 9999999)),
            _random_hex(8),
            _random_hex(12),
            f"{random.randint(100,999)}-{random.randint(1000,9999)}",
        ])
        path = f"/{resource}/{id_val}"
        query = ""

    elif pattern == "with_uuid":
        # /chat/550e8400-e29b-41d4-... or /session/uuid or /doc/uuid
        resource = random.choice(["chat", "session", "document", "project",
                                   "workspace", "conversation", "thread",
                                   "file", "notebook", "board", "space"])
        path = f"/{resource}/{_random_uuid()}"
        query = ""

    elif pattern == "with_slug":
        # /blog/getting-started or /docs/how-to-use
        section = random.choice(["blog", "docs", "articles", "guides",
                                  "tutorials", "posts", "wiki", "help"])
        path = f"/{section}/{_random_slug()}"
        query = ""

    elif pattern == "deep_path":
        # /docs/api/v2/reference/endpoints or /en/stable/api/module/class
        parts = random.sample(["docs", "api", "v2", "v3", "reference", "guide",
                                "stable", "latest", "en", "modules", "endpoints",
                                "resources", "examples", "configuration",
                                "authentication", "authorization"], k=random.randint(3, 5))
        path = "/" + "/".join(parts)
        query = ""

    elif pattern == "with_query":
        path = random.choice(["/search", "/results", "/explore", "/products",
                               "/catalog", "/browse", "/filter", "/watch"])
        params = []
        param_options = [
            ("q", random.choice(["python tutorial", "best laptops", "recipe", "machine learning"])),
            ("page", str(random.randint(1, 50))),
            ("sort", random.choice(["relevance", "date", "popular", "price"])),
            ("category", random.choice(["tech", "science", "sports", "news"])),
            ("ref", random.choice(["homepage", "navbar", "sidebar", "email"])),
            ("utm_source", random.choice(["google", "newsletter", "twitter", "facebook"])),
            ("utm_medium", random.choice(["cpc", "email", "social", "organic"])),
            ("v", _random_hex(8)),
            ("id", str(random.randint(10000, 999999))),
            ("t", str(random.randint(1, 3600))),
        ]
        for p_name, p_val in random.sample(param_options, k=random.randint(1, 4)):
            params.append(f"{p_name}={p_val}")
        query = "?" + "&".join(params)

    elif pattern == "oauth_flow":
        path = random.choice(["/oauth/authorize", "/auth/callback", "/oauth2/v2/auth",
                               "/login/oauth/authorize", "/connect/authorize",
                               "/o/oauth2/auth", "/signin/oauth", "/auth/realms/master"])
        params = [
            f"client_id={_random_hex(20)}",
            f"redirect_uri=https://{random.choice(LEGIT_DOMAINS[:30])}/callback",
            f"response_type={random.choice(['code', 'token'])}",
            f"scope={random.choice(['openid', 'profile email', 'read write'])}",
            f"state={_random_hex(16)}",
        ]
        query = "?" + "&".join(random.sample(params, k=random.randint(2, 4)))

    elif pattern == "api_path":
        version = random.choice(["v1", "v2", "v3", "v4"])
        resource = random.choice(["users", "posts", "repos", "projects",
                                   "organizations", "teams", "files", "data"])
        id_val = random.choice([str(random.randint(1, 99999)), _random_hex(12), _random_uuid()])
        path = f"/api/{version}/{resource}/{id_val}"
        query = ""

    elif pattern == "article_path":
        # /2024/03/15/article-title-here or /p/abc123def456
        year = random.randint(2020, 2026)
        month = random.randint(1, 12)
        day = random.randint(1, 28)
        slug = _random_slug()
        path_style = random.choice(["date", "hash"])
        if path_style == "date":
            path = f"/{year}/{month:02d}/{day:02d}/{slug}"
        else:
            path = f"/p/{_random_hex(12)}"
        query = ""

    elif pattern == "chat_session":
        # /chat/uuid, /c/uuid, /t/1234567
        fmt = random.choice(["uuid_long", "hex_short", "numeric"])
        prefix = random.choice(["chat", "c", "t", "thread", "conversation", "new"])
        if fmt == "uuid_long":
            path = f"/{prefix}/{_random_uuid()}"
        elif fmt == "hex_short":
            path = f"/{prefix}/{_random_hex(random.randint(8, 16))}"
        else:
            path = f"/{prefix}/{random.randint(100000, 99999999)}"
        query = ""

    else:
        path = random.choice(LEGIT_PATHS)
        query = ""

    return f"{scheme}://{domain}{path}{query}"


# ─── Phishing URL patterns ───────────────────────────────────────────────────

PHISH_TECHNIQUES = [
    "ip_address",
    "lookalike_domain",
    "excessive_subdomains",
    "suspicious_tld",
    "keyword_stuffing",
    "url_shortener_abuse",
    "encoded_chars",
    "long_path",
    "at_symbol",
    "port_number",
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm",
    "banking", "password", "credential", "signin", "authenticate",
    "wallet", "suspend", "locked", "unauthorized", "alert",
    "recover", "restore", "validate", "notification", "urgent",
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".work", ".click", ".link", ".info",
    ".online", ".site", ".website", ".space", ".buzz", ".tk",
    ".ml", ".ga", ".cf", ".gq", ".win", ".bid", ".stream",
]

TARGET_BRANDS = [
    "google", "facebook", "apple", "microsoft", "amazon", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "dropbox", "chase",
    "wellsfargo", "bankofamerica", "citibank", "usps", "fedex", "dhl",
]


def random_string(length=8):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))


def generate_phishing_url():
    """Generate a realistic phishing URL using various deception techniques."""
    technique = random.choice(PHISH_TECHNIQUES)

    if technique == "ip_address":
        ip = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
        keyword = random.choice(SUSPICIOUS_KEYWORDS)
        path = f"/{keyword}/{random_string(12)}"
        scheme = random.choice(["http", "https"])
        return f"{scheme}://{ip}{path}"

    elif technique == "lookalike_domain":
        brand = random.choice(TARGET_BRANDS)
        modifications = [
            lambda b: b.replace('o', '0'),
            lambda b: b.replace('l', '1'),
            lambda b: b.replace('i', '1'),
            lambda b: b + random_string(3),
            lambda b: b[:len(b)//2] + '-' + b[len(b)//2:],
            lambda b: b + '-' + random.choice(SUSPICIOUS_KEYWORDS),
            lambda b: random.choice(SUSPICIOUS_KEYWORDS) + '-' + b,
        ]
        modified = random.choice(modifications)(brand)
        tld = random.choice(SUSPICIOUS_TLDS + [".com", ".net", ".org"])
        path = f"/{random.choice(SUSPICIOUS_KEYWORDS)}"
        return f"http://{modified}{tld}{path}"

    elif technique == "excessive_subdomains":
        brand = random.choice(TARGET_BRANDS)
        num_subs = random.randint(3, 6)
        subdomains = '.'.join([random.choice([brand, random.choice(SUSPICIOUS_KEYWORDS), random_string(5)]) for _ in range(num_subs)])
        tld = random.choice(SUSPICIOUS_TLDS)
        return f"http://{subdomains}.{random_string(8)}{tld}/{random.choice(SUSPICIOUS_KEYWORDS)}"

    elif technique == "suspicious_tld":
        keyword = random.choice(SUSPICIOUS_KEYWORDS)
        tld = random.choice(SUSPICIOUS_TLDS)
        return f"http://{keyword}-{random_string(6)}{tld}/{random_string(10)}"

    elif technique == "keyword_stuffing":
        keywords = random.sample(SUSPICIOUS_KEYWORDS, k=random.randint(2, 4))
        domain = '-'.join(keywords) + random.choice(SUSPICIOUS_TLDS)
        path = '/' + '/'.join(random.sample(SUSPICIOUS_KEYWORDS, k=2))
        return f"http://{domain}{path}"

    elif technique == "url_shortener_abuse":
        shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]
        shortener = random.choice(shorteners)
        return f"http://{shortener}/{random_string(6)}"

    elif technique == "encoded_chars":
        brand = random.choice(TARGET_BRANDS)
        encoded_parts = brand.replace('a', '%61').replace('e', '%65')
        return f"http://{encoded_parts}.{random_string(8)}.com/{random.choice(SUSPICIOUS_KEYWORDS)}"

    elif technique == "long_path":
        domain = f"{random_string(10)}.com"
        path_parts = [random.choice(SUSPICIOUS_KEYWORDS + [random_string(8)]) for _ in range(random.randint(4, 8))]
        path = '/' + '/'.join(path_parts)
        return f"http://{domain}{path}"

    elif technique == "at_symbol":
        brand = random.choice(TARGET_BRANDS)
        return f"http://{brand}.com@{random_string(10)}.com/{random.choice(SUSPICIOUS_KEYWORDS)}"

    elif technique == "port_number":
        domain = f"{random_string(8)}.com"
        port = random.choice([8080, 8443, 3000, 4443, 9090, 1337])
        return f"http://{domain}:{port}/{random.choice(SUSPICIOUS_KEYWORDS)}/{random_string(12)}"

    # Fallback
    return f"http://{random_string(12)}.com/{random.choice(SUSPICIOUS_KEYWORDS)}"


def generate_dataset(n_samples=3000, output_path=None):
    """Generate balanced dataset of phishing and legitimate URLs."""
    if output_path is None:
        output_path = os.path.join(os.path.dirname(__file__), "dataset.csv")

    n_each = n_samples // 2

    urls = []

    # Generate legitimate URLs
    seen = set()
    while len(urls) < n_each:
        url = generate_legit_url()
        if url not in seen:
            seen.add(url)
            urls.append((url, 0))

    # Generate phishing URLs
    while len(urls) < n_samples:
        url = generate_phishing_url()
        if url not in seen:
            seen.add(url)
            urls.append((url, 1))

    # Shuffle
    random.shuffle(urls)

    # Write CSV
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label'])
        for url, label in urls:
            writer.writerow([url, label])

    print(f"✅ Generated {len(urls)} URLs ({n_each} legit, {n_samples - n_each} phishing)")
    print(f"📁 Saved to: {output_path}")
    return output_path


if __name__ == "__main__":
    generate_dataset()

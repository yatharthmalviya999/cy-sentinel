/**
 * CyberSentinel — Background Service Worker
 * Intercepts tab URL changes and sends them to the Flask API for analysis.
 */

const API_BASE = "http://localhost:5050";
const SCAN_TIMEOUT = 10000; // 10 seconds
const BYPASS_WINDOW_MS = 30000; // 30 second window to navigate after bypass

// Tab-based bypass (avoids URL matching issues from browser normalization)
const bypassedTabs = new Map(); // tabId -> expiry timestamp

// ─── Badge Colors ───────────────────────────────────────────────────────────

const BADGE_COLORS = {
  safe:    { bg: "#10B981", text: "#FFFFFF" },
  warning: { bg: "#F59E0B", text: "#000000" },
  blocked: { bg: "#EF4444", text: "#FFFFFF" },
  scanning:{ bg: "#6366F1", text: "#FFFFFF" },
  error:   { bg: "#6B7280", text: "#FFFFFF" },
};

// ─── URL Filtering ──────────────────────────────────────────────────────────

const SKIP_PROTOCOLS = ["chrome://", "chrome-extension://", "about:", "edge://", "brave://", "data:", "file://"];
const SKIP_HOSTS = ["localhost", "127.0.0.1", "0.0.0.0", "[::1]"];

function shouldScan(url) {
  if (!url) return false;
  if (SKIP_PROTOCOLS.some(protocol => url.startsWith(protocol))) return false;

  // Skip localhost / loopback addresses (API server, local dev)
  try {
    const hostname = new URL(url).hostname;
    if (SKIP_HOSTS.includes(hostname)) return false;
  } catch (e) {
    // Invalid URL — skip it
    return false;
  }

  return true;
}

// ─── Trusted Domains (auto-safe, skip API call) ─────────────────────────────

const TRUSTED_DOMAINS = new Set([
  // Search & portals
  "google.com", "bing.com", "yahoo.com", "duckduckgo.com", "baidu.com",
  // Social media
  "facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com",
  "reddit.com", "pinterest.com", "tumblr.com", "tiktok.com", "snapchat.com",
  // Video & media
  "youtube.com", "netflix.com", "twitch.tv", "spotify.com", "vimeo.com",
  "soundcloud.com", "hulu.com", "disneyplus.com", "hbomax.com", "peacocktv.com",
  // Messaging
  "discord.com", "telegram.org", "whatsapp.com", "signal.org", "slack.com",
  "teams.microsoft.com", "zoom.us",
  // Tech & developer
  "github.com", "gitlab.com", "bitbucket.org", "stackoverflow.com",
  "npmjs.com", "pypi.org", "docker.com", "hub.docker.com",
  "digitalocean.com", "heroku.com", "vercel.com", "netlify.com",
  "cloudflare.com", "fastly.com", "akamai.com", "render.com",
  "railway.app", "fly.io", "supabase.com",
  // AI & ML platforms
  "openai.com", "claude.ai", "anthropic.com", "huggingface.co",
  "perplexity.ai", "gemini.google.com", "bard.google.com",
  "copilot.microsoft.com", "chat.openai.com", "chatgpt.com",
  // Cloud providers
  "aws.amazon.com", "cloud.google.com", "azure.microsoft.com",
  "console.cloud.google.com", "portal.azure.com",
  "firebase.google.com", "planetscale.com",
  // Major tech
  "microsoft.com", "apple.com", "amazon.com", "adobe.com",
  "salesforce.com", "oracle.com", "ibm.com", "intel.com",
  // Productivity & SaaS
  "notion.so", "figma.com", "canva.com", "trello.com",
  "asana.com", "monday.com", "airtable.com", "miro.com",
  "dropbox.com", "box.com", "drive.google.com", "docs.google.com",
  // E-commerce
  "shopify.com", "ebay.com", "walmart.com", "target.com",
  "bestbuy.com", "etsy.com", "aliexpress.com", "wish.com",
  // Finance
  "paypal.com", "stripe.com", "square.com", "venmo.com",
  "chase.com", "bankofamerica.com", "wellsfargo.com",
  "capitalone.com", "americanexpress.com", "wise.com",
  // Auth providers
  "accounts.google.com", "login.microsoftonline.com", "auth0.com",
  "appleid.apple.com", "id.atlassian.com", "okta.com",
  "signin.aws.amazon.com", "login.salesforce.com",
  // News & media
  "cnn.com", "bbc.com", "nytimes.com", "washingtonpost.com",
  "reuters.com", "bloomberg.com", "forbes.com", "medium.com",
  "theguardian.com", "wsj.com", "techcrunch.com", "wired.com",
  "theverge.com", "arstechnica.com", "engadget.com",
  // Education
  "coursera.org", "udemy.com", "edx.org", "khanacademy.org",
  "duolingo.com", "brilliant.org", "mit.edu", "stanford.edu",
  // Travel & transport
  "airbnb.com", "booking.com", "expedia.com", "tripadvisor.com",
  "uber.com", "lyft.com", "maps.google.com",
  // Food delivery
  "doordash.com", "grubhub.com", "instacart.com", "ubereats.com",
  // Sports & gaming
  "espn.com", "nba.com", "nfl.com", "steam.com", "steampowered.com",
  "epicgames.com", "ea.com", "roblox.com",
  // Other major
  "wikipedia.org", "archive.org", "wordpress.com", "wordpress.org",
  "blogger.com", "quora.com", "yelp.com", "zillow.com", "craigslist.org",
  "nike.com", "adidas.com", "ikea.com", "costco.com",
]);

/**
 * Extract the base domain from a hostname (e.g., "mail.google.com" → "google.com")
 */
function getBaseDomain(hostname) {
  const parts = hostname.split('.');
  if (parts.length <= 2) return hostname;
  // Handle cases like "co.uk", "com.au" etc.
  const twoPartTlds = ["co.uk", "com.au", "co.in", "co.jp", "com.br", "co.kr", "co.nz"];
  const lastTwo = parts.slice(-2).join('.');
  if (twoPartTlds.includes(lastTwo)) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

/**
 * Check if a URL belongs to a trusted domain.
 * Matches base domain so subdomains (mail.google.com, docs.google.com) are also trusted.
 */
function isTrustedDomain(url) {
  try {
    const hostname = new URL(url).hostname;
    // Direct match
    if (TRUSTED_DOMAINS.has(hostname)) return true;
    // Base domain match (e.g., "chat.openai.com" → "openai.com")
    const baseDomain = getBaseDomain(hostname);
    if (TRUSTED_DOMAINS.has(baseDomain)) return true;
    // Check if hostname ends with a trusted domain (subdomain matching)
    for (const domain of TRUSTED_DOMAINS) {
      if (hostname === domain || hostname.endsWith('.' + domain)) return true;
    }
    return false;
  } catch (e) {
    return false;
  }
}

// ─── Bypass Management (tab-based) ──────────────────────────────────────────

function addTabBypass(tabId, url) {
  const expiry = Date.now() + BYPASS_WINDOW_MS;
  bypassedTabs.set(tabId, { expiry, url, used: false });
  console.log(`[CyberSentinel] Tab ${tabId} bypassed for ${url} until ${new Date(expiry).toLocaleTimeString()}`);
}

function isTabBypassed(tabId, currentUrl) {
  const bypass = bypassedTabs.get(tabId);
  if (!bypass) return false;

  if (Date.now() > bypass.expiry) {
    bypassedTabs.delete(tabId);
    return false;
  }

  // Match the bypassed URL (ignore trailing slashes/fragments for robustness)
  const normalizeUrl = (u) => u.replace(/\/+$/, '').split('#')[0];
  if (bypass.url && normalizeUrl(currentUrl) !== normalizeUrl(bypass.url)) {
    return false;
  }

  // Mark as used but keep alive for BYPASS_WINDOW_MS
  // (multiple onUpdated events fire per navigation)
  bypass.used = true;
  return true;
}

// ─── Badge Management ───────────────────────────────────────────────────────

function setBadge(tabId, verdict) {
  const config = BADGE_COLORS[verdict] || BADGE_COLORS.error;

  const badgeText = {
    safe: "✓",
    warning: "⚠",
    blocked: "✗",
    scanning: "...",
    error: "?",
  };

  chrome.action.setBadgeText({ tabId, text: badgeText[verdict] || "?" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: config.bg });
}

// ─── API Communication ──────────────────────────────────────────────────────

async function scanURL(url) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), SCAN_TIMEOUT);

  try {
    const response = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, use_whois: false, use_web: false }),
      signal: controller.signal,
    });

    clearTimeout(timeout);

    if (!response.ok) {
      throw new Error(`API error: ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    clearTimeout(timeout);
    console.error("[CyberSentinel] Scan failed:", error.message);
    return null;
  }
}

// ─── Result Storage ─────────────────────────────────────────────────────────

async function storeResult(tabId, result) {
  await chrome.storage.local.set({ [`tab_${tabId}`]: result });

  const { scanHistory = [] } = await chrome.storage.local.get("scanHistory");

  scanHistory.unshift({
    url: result.url,
    score: result.score,
    verdict: result.verdict,
    label: result.label,
    timestamp: Date.now(),
  });

  if (scanHistory.length > 50) {
    scanHistory.length = 50;
  }

  await chrome.storage.local.set({ scanHistory });
}

// ─── Message Listener (from blocked.html) ───────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab ? sender.tab.id : null;

  if (message.action === "goBackSafely") {
    console.log("[CyberSentinel] Go back request received");

    if (tabId) {
      // Navigate back past the phishing URL (go back 2 entries)
      // Entry 1: blocked.html, Entry 2: phishing URL, Entry 3: previous safe page
      chrome.tabs.goBack(tabId, () => {
        if (chrome.runtime.lastError) {
          // If goBack fails, just open a new tab page
          chrome.tabs.update(tabId, { url: "chrome://newtab" });
        }
      });
    }
    sendResponse({ ok: true });
    return true; // keep message channel open for async
  }

  if (message.action === "addBypass") {
    console.log("[CyberSentinel] Adding tab bypass, tabId:", tabId, "url:", message.url);

    if (tabId) {
      addTabBypass(tabId, message.url);
    }
    sendResponse({ ok: true });
    return true;
  }

  if (message.action === "proceedToUrl") {
    const targetUrl = message.url;
    console.log("[CyberSentinel] Proceed request — tabId:", tabId, "url:", targetUrl);

    if (tabId && targetUrl) {
      // Step 1: Register bypass FIRST
      addTabBypass(tabId, targetUrl);

      // Step 2: Navigate from background (bypass is guaranteed set)
      chrome.tabs.update(tabId, { url: targetUrl }, () => {
        if (chrome.runtime.lastError) {
          console.error("[CyberSentinel] Navigate failed:", chrome.runtime.lastError.message);
        }
      });
    }
    sendResponse({ ok: true });
    return true;
  }

  return false;
});

// ─── Main Tab Listener ──────────────────────────────────────────────────────

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "loading" || !tab.url) return;
  if (!shouldScan(tab.url)) return;

  // Check tab-based bypass (user clicked "Proceed Anyway")
  if (isTabBypassed(tabId, tab.url)) {
    console.log(`[CyberSentinel] Tab ${tabId} bypassed (user override): ${tab.url}`);
    setBadge(tabId, "warning");
    return;
  }

  // Trusted domains get instant safe verdict (no API call needed)
  if (isTrustedDomain(tab.url)) {
    console.log(`[CyberSentinel] Trusted domain: ${tab.url}`);
    setBadge(tabId, "safe");
    const trustedResult = {
      url: tab.url,
      score: 0,
      probability: 0,
      label: "safe",
      verdict: "safe",
      reasons: [{ text: "Verified trusted domain", impact: "safe", strength: 1.0 }],
    };
    await storeResult(tabId, trustedResult);
    return;
  }

  console.log(`[CyberSentinel] Scanning: ${tab.url}`);
  setBadge(tabId, "scanning");

  const result = await scanURL(tab.url);

  if (!result) {
    setBadge(tabId, "error");
    await chrome.storage.local.set({
      [`tab_${tabId}`]: { url: tab.url, error: true, verdict: "error" }
    });
    return;
  }

  setBadge(tabId, result.verdict);
  await storeResult(tabId, result);

  // If blocked, redirect to warning page
  if (result.verdict === "blocked") {
    const blockedUrl = chrome.runtime.getURL("blocked.html") +
      `?url=${encodeURIComponent(result.url)}` +
      `&score=${result.score}` +
      `&reasons=${encodeURIComponent(JSON.stringify(result.reasons))}`;

    chrome.tabs.update(tabId, { url: blockedUrl });
  }
});

// ─── SPA / History Navigation Support ───────────────────────────────────────

chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!shouldScan(details.url)) return;

  if (isTabBypassed(details.tabId, details.url)) {
    console.log(`[CyberSentinel] Bypassed SPA navigation: ${details.url}`);
    return;
  }

  // Trusted domains — auto-safe
  if (isTrustedDomain(details.url)) {
    console.log(`[CyberSentinel] Trusted SPA navigation: ${details.url}`);
    setBadge(details.tabId, "safe");
    return;
  }

  console.log(`[CyberSentinel] SPA navigation: ${details.url}`);
  setBadge(details.tabId, "scanning");

  const result = await scanURL(details.url);

  if (result) {
    setBadge(details.tabId, result.verdict);
    await storeResult(details.tabId, result);
  } else {
    setBadge(details.tabId, "error");
  }
});

// ─── Cleanup on tab close ───────────────────────────────────────────────────

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});

// ─── Heartbeat (tells API the extension is alive) ───────────────────────────

async function sendHeartbeat() {
  try {
    const tabs = await chrome.tabs.query({});
    const activeTabs = tabs.filter(t => t.url && shouldScan(t.url)).length;
    const manifest = chrome.runtime.getManifest();

    await fetch(`${API_BASE}/extension/heartbeat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        version: manifest.version,
        active_tabs: activeTabs,
      }),
    });
  } catch (e) {
    // API might be down — that's fine, we'll retry
  }
}

// Send heartbeat every 30 seconds
setInterval(sendHeartbeat, 30000);
// Send immediately on startup
sendHeartbeat();

console.log("[CyberSentinel] Service worker initialized ✅");

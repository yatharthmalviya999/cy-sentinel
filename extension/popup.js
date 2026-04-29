/**
 * CyberSentinel — Popup Logic
 * Handles data display, score animation, and history rendering.
 */

// ─── DOM Elements ───────────────────────────────────────────────────────────

const elements = {
  statusDot:       document.getElementById("statusDot"),
  currentUrl:      document.getElementById("currentUrl"),
  scoreSection:    document.getElementById("scoreSection"),
  scoreRing:       document.getElementById("scoreRingProgress"),
  scoreNumber:     document.getElementById("scoreNumber"),
  verdictBadge:    document.getElementById("verdictBadge"),
  verdictIcon:     document.getElementById("verdictIcon"),
  verdictText:     document.getElementById("verdictText"),
  reasonsSection:  document.getElementById("reasonsSection"),
  reasonsList:     document.getElementById("reasonsList"),
  errorSection:    document.getElementById("errorSection"),
  errorSubtext:    document.getElementById("errorSubtext"),
  historyList:     document.getElementById("historyList"),
};

// ─── Constants ──────────────────────────────────────────────────────────────

const VERDICT_CONFIG = {
  safe: {
    icon: "✅",
    text: "Safe",
    class: "safe",
  },
  warning: {
    icon: "⚠️",
    text: "Warning",
    class: "warning",
  },
  blocked: {
    icon: "🚫",
    text: "Blocked",
    class: "blocked",
  },
};

const CIRCUMFERENCE = 2 * Math.PI * 52; // 326.73

// ─── Score Ring Animation ───────────────────────────────────────────────────

function animateScoreRing(score, verdict) {
  const progress = score / 100;
  const offset = CIRCUMFERENCE * (1 - progress);
  
  // Reset
  elements.scoreRing.classList.remove("safe", "warning", "blocked");
  
  // Animate after a brief delay
  requestAnimationFrame(() => {
    elements.scoreRing.style.strokeDashoffset = offset;
    elements.scoreRing.classList.add(verdict);
  });
}

function animateScoreNumber(targetScore) {
  let current = 0;
  const duration = 1200;
  const startTime = performance.now();
  
  function step(timestamp) {
    const elapsed = timestamp - startTime;
    const progress = Math.min(elapsed / duration, 1);
    
    // Ease out cubic
    const eased = 1 - Math.pow(1 - progress, 3);
    current = Math.round(eased * targetScore);
    
    elements.scoreNumber.textContent = current;
    
    if (progress < 1) {
      requestAnimationFrame(step);
    }
  }
  
  requestAnimationFrame(step);
}

// ─── Display Functions ──────────────────────────────────────────────────────

function showResult(result) {
  // Hide error, show score
  elements.errorSection.style.display = "none";
  elements.scoreSection.style.display = "flex";
  elements.scoreSection.classList.remove("scanning-state");
  
  // URL
  elements.currentUrl.textContent = truncateUrl(result.url);
  elements.currentUrl.title = result.url;
  
  // Score ring
  const verdict = result.verdict || "safe";
  animateScoreRing(result.score, verdict);
  animateScoreNumber(result.score);
  
  // Verdict badge
  const config = VERDICT_CONFIG[verdict] || VERDICT_CONFIG.safe;
  elements.verdictBadge.className = `verdict-badge ${config.class}`;
  elements.verdictIcon.textContent = config.icon;
  elements.verdictText.textContent = config.text;
  
  // Reasons
  if (result.reasons && result.reasons.length > 0) {
    elements.reasonsSection.style.display = "block";
    renderReasons(result.reasons);
  } else {
    elements.reasonsSection.style.display = "none";
  }
}

function showError(url, message) {
  elements.scoreSection.style.display = "none";
  elements.reasonsSection.style.display = "none";
  elements.errorSection.style.display = "block";
  
  if (url) {
    elements.currentUrl.textContent = truncateUrl(url);
    elements.currentUrl.title = url;
  }
  
  if (message) {
    elements.errorSubtext.textContent = message;
  }
}

function showScanning(url) {
  elements.errorSection.style.display = "none";
  elements.scoreSection.style.display = "flex";
  elements.scoreSection.classList.add("scanning-state");
  elements.reasonsSection.style.display = "none";
  
  elements.scoreNumber.textContent = "--";
  elements.scoreRing.style.strokeDashoffset = CIRCUMFERENCE;
  elements.verdictBadge.className = "verdict-badge";
  elements.verdictIcon.textContent = "⏳";
  elements.verdictText.textContent = "Scanning...";
  
  if (url) {
    elements.currentUrl.textContent = truncateUrl(url);
    elements.currentUrl.title = url;
  }
}

// ─── Reasons Rendering ─────────────────────────────────────────────────────

function renderReasons(reasons) {
  elements.reasonsList.innerHTML = "";
  
  reasons.forEach((reason, index) => {
    const item = document.createElement("div");
    item.className = "reason-item";
    item.style.animationDelay = `${index * 0.08}s`;
    
    const impact = reason.impact || "phishing";
    const strengthLabel = reason.strength > 0.5 ? "HIGH" : reason.strength > 0.2 ? "MED" : "LOW";
    
    item.innerHTML = `
      <span class="reason-dot ${impact}"></span>
      <span class="reason-text">${escapeHtml(reason.text)}</span>
      <span class="reason-strength">${strengthLabel}</span>
    `;
    
    elements.reasonsList.appendChild(item);
  });
}

// ─── History ────────────────────────────────────────────────────────────────

async function loadHistory() {
  try {
    const { scanHistory = [] } = await chrome.storage.local.get("scanHistory");
    
    if (scanHistory.length === 0) {
      elements.historyList.innerHTML = '<div class="history-empty">No scans yet</div>';
      return;
    }
    
    elements.historyList.innerHTML = "";
    
    // Show last 10
    scanHistory.slice(0, 10).forEach((entry) => {
      const item = document.createElement("div");
      item.className = "history-item";
      
      const verdict = entry.verdict || "safe";
      const timeAgo = getTimeAgo(entry.timestamp);
      
      item.innerHTML = `
        <div class="history-score ${verdict}">${entry.score}</div>
        <div class="history-info">
          <div class="history-url" title="${escapeHtml(entry.url)}">${escapeHtml(truncateUrl(entry.url))}</div>
          <div class="history-time">${timeAgo}</div>
        </div>
      `;
      
      elements.historyList.appendChild(item);
    });
  } catch (e) {
    console.error("Failed to load history:", e);
  }
}

// ─── API Health Check ───────────────────────────────────────────────────────

async function checkApiHealth() {
  try {
    const response = await fetch("http://localhost:5050/health", { 
      method: "GET",
      signal: AbortSignal.timeout(3000)
    });
    const data = await response.json();
    
    if (data.status === "healthy" && data.model_loaded) {
      elements.statusDot.classList.add("online");
      elements.statusDot.title = "API Online";
      return true;
    }
  } catch (e) {
    // API not running
  }
  
  elements.statusDot.classList.remove("online");
  elements.statusDot.title = "API Offline";
  return false;
}

// ─── Utilities ──────────────────────────────────────────────────────────────

function truncateUrl(url) {
  if (!url) return "Unknown";
  try {
    const parsed = new URL(url);
    let display = parsed.hostname + parsed.pathname;
    if (display.length > 45) {
      display = display.substring(0, 42) + "...";
    }
    return display;
  } catch {
    return url.length > 45 ? url.substring(0, 42) + "..." : url;
  }
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text;
  return div.innerHTML;
}

function getTimeAgo(timestamp) {
  const seconds = Math.floor((Date.now() - timestamp) / 1000);
  
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

// ─── Initialize ─────────────────────────────────────────────────────────────

async function init() {
  // Check API health
  checkApiHealth();
  
  // Load history
  loadHistory();
  
  // Get current tab
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    
    if (!tab || !tab.url) {
      showError(null, "No active tab found");
      return;
    }
    
    // Check if we have stored results for this tab
    const key = `tab_${tab.id}`;
    const stored = await chrome.storage.local.get(key);
    const result = stored[key];
    
    if (result && result.error) {
      showError(tab.url, "Analysis failed — API may be offline");
    } else if (result && result.score !== undefined) {
      showResult(result);
    } else {
      showScanning(tab.url);
    }
  } catch (e) {
    console.error("Init error:", e);
    showError(null, "Failed to get tab info");
  }
}

// Start when DOM is ready
document.addEventListener("DOMContentLoaded", init);

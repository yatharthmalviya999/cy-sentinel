/**
 * CyberSentinel Dashboard — Interactive Script
 * Handles all button actions, navigation, scanning, data display, and exports.
 */

const API_BASE = 'http://localhost:5050';

// ─── Auth Helpers ────────────────────────────────────────────────────────────

function getToken() {
    return localStorage.getItem('cy_token') || sessionStorage.getItem('cy_token');
}

function getUser() {
    const raw = localStorage.getItem('cy_user') || sessionStorage.getItem('cy_user');
    try { return raw ? JSON.parse(raw) : null; } catch { return null; }
}

function clearAuth() {
    localStorage.removeItem('cy_token');
    localStorage.removeItem('cy_user');
    localStorage.removeItem('cy_remember');
    sessionStorage.removeItem('cy_token');
    sessionStorage.removeItem('cy_user');
}

function isAuthenticated() {
    const token = getToken();
    if (!token) return false;
    try {
        const payload = JSON.parse(atob(token.split('.')[1]));
        return payload.exp * 1000 > Date.now();
    } catch { return false; }
}

function authHeaders() {
    const token = getToken();
    return token ? { 'Authorization': `Bearer ${token}` } : {};
}

// ─── Global State ────────────────────────────────────────────────────────────

const state = {
    scanHistory: [],   // Array of scan result objects
    currentView: 'dashboard',
};

// ─── Utility Functions ───────────────────────────────────────────────────────

function $(sel) { return document.querySelector(sel); }
function $$(sel) { return document.querySelectorAll(sel); }

function timeAgo(date) {
    const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) return 'just now';
    const mins = Math.floor(seconds / 60);
    if (mins < 60) return `${mins}m ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs}h ago`;
    return `${Math.floor(hrs / 24)}d ago`;
}

function truncateUrl(url, max = 55) {
    return url.length > max ? url.slice(0, max) + '…' : url;
}

function getScoreColor(score) {
    if (score <= 30) return 'var(--success)';
    if (score <= 60) return 'var(--warning)';
    return 'var(--danger)';
}

function getVerdictClass(verdict) {
    if (verdict === 'safe') return 'safe';
    if (verdict === 'warning') return 'warning';
    return 'blocked';
}

// ─── Toast Notifications ─────────────────────────────────────────────────────

function showToast(message, type = 'info') {
    const container = $('#toast-container');
    const icons = { success: 'ph-check-circle', error: 'ph-x-circle', info: 'ph-info' };
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `<i class="ph ${icons[type] || icons.info}"></i><span>${message}</span>`;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 3200);
}

// ─── Navigation ──────────────────────────────────────────────────────────────

function switchView(viewName) {
    // Update nav items
    $$('.nav-item').forEach(item => item.classList.remove('active'));
    const navItem = $(`[data-view="${viewName}"]`);
    if (navItem) navItem.classList.add('active');

    // Update view panels
    $$('.view-panel').forEach(p => p.classList.remove('active'));
    const panel = $(`#view-${viewName}`);
    if (panel) panel.classList.add('active');

    state.currentView = viewName;

    // Refresh view-specific data
    if (viewName === 'detections') renderDetectionsTable();
    if (viewName === 'incidents') renderIncidentsTable();
    if (viewName === 'vault') updateVaultCount();
    if (viewName === 'integrations') checkApiHealth();
    if (viewName === 'compliance') updateComplianceData();
}

function initNavigation() {
    $$('.nav-item[data-view]').forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            switchView(item.dataset.view);
        });
    });
}

// ─── New Scan Modal ──────────────────────────────────────────────────────────

function initScanModal() {
    const modal = $('#scan-modal');
    const openBtn = $('#btn-new-scan');
    const closeBtn = $('#modal-close');
    const runBtn = $('#btn-run-scan');
    const input = $('#scan-url-input');

    openBtn.addEventListener('click', () => {
        modal.classList.add('open');
        input.value = '';
        $('#scan-result').classList.remove('active');
        $('#scan-progress').classList.remove('active');
        runBtn.disabled = false;
        setTimeout(() => input.focus(), 100);
    });

    closeBtn.addEventListener('click', () => modal.classList.remove('open'));
    modal.addEventListener('click', (e) => {
        if (e.target === modal) modal.classList.remove('open');
    });

    runBtn.addEventListener('click', () => performScan());
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') performScan();
    });
}

async function performScan() {
    const input = $('#scan-url-input');
    const runBtn = $('#btn-run-scan');
    const progress = $('#scan-progress');
    const resultDiv = $('#scan-result');

    let url = input.value.trim();
    if (!url) { showToast('Please enter a URL to scan.', 'error'); return; }

    // Auto-add scheme if missing
    if (!url.match(/^https?:\/\//)) url = 'http://' + url;
    input.value = url;

    // UI state: scanning
    runBtn.disabled = true;
    progress.classList.add('active');
    resultDiv.classList.remove('active');

    // Read scan option checkboxes
    const useWhois = $('#opt-whois')?.checked || false;
    const useWeb = $('#opt-web')?.checked || false;

    try {
        const resp = await fetch(`${API_BASE}/predict`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url, use_whois: useWhois, use_web: useWeb }),
        });

        if (!resp.ok) throw new Error(`API error: ${resp.status}`);

        const data = await resp.json();
        if (data.error) throw new Error(data.error);

        // Store in history
        const record = { ...data, timestamp: new Date(), id: Date.now() };
        state.scanHistory.unshift(record);

        // Show result
        renderScanResult(data);
        resultDiv.classList.add('active');

        // Update dashboard metrics
        updateDashboardMetrics();

        // Plot on threat map
        if (typeof ThreatMap !== 'undefined') {
            ThreatMap.addThreat(data);
        }

        // Update activity feed
        renderActivityFeed();

        const verdict = data.verdict;
        const geoStr = data.geo ? ` — ${data.geo.city}, ${data.geo.country}` : '';
        const emoji = verdict === 'safe' ? '✅' : verdict === 'warning' ? '⚠️' : '🚫';
        showToast(`${emoji} ${verdict.toUpperCase()}: Score ${data.score}/100${geoStr}`, verdict === 'safe' ? 'success' : 'error');

    } catch (err) {
        showToast(`Scan failed: ${err.message}`, 'error');
    } finally {
        runBtn.disabled = false;
        progress.classList.remove('active');
    }
}

function renderScanResult(data) {
    const resultDiv = $('#scan-result');
    const vc = getVerdictClass(data.verdict);

    // Determine which scan options were used based on non-default feature values
    const usedWhois = data.features && (data.features.has_whois_data !== 0 || data.features.dns_record_count > 0 || data.features.domain_age_days >= 0);
    const usedWeb = data.features && (data.features.content_length > 0 || data.features.num_forms > 0 || data.features.num_script_tags > 0);

    let reasonsHTML = '';
    if (data.reasons && data.reasons.length) {
        reasonsHTML = '<ul class="result-reasons">' +
            data.reasons.map(r =>
                `<li class="${r.impact}"><i class="ph ${r.impact === 'phishing' ? 'ph-warning-circle' : 'ph-shield-check'}"></i>${r.text} <span style="margin-left:auto;opacity:0.5">${r.strength?.toFixed(2) || ''}</span></li>`
            ).join('') + '</ul>';
    }

    const scanModeTags = `
        <div class="scan-mode-tags" style="display:flex;gap:6px;margin-top:6px;flex-wrap:wrap">
            <span style="font-size:11px;padding:2px 8px;border-radius:10px;background:rgba(99,102,241,0.15);color:var(--primary);font-weight:500">
                <i class="ph ph-link"></i> URL Analysis
            </span>
            ${usedWhois ? `<span style="font-size:11px;padding:2px 8px;border-radius:10px;background:rgba(16,185,129,0.15);color:var(--success);font-weight:500">
                <i class="ph ph-globe"></i> WHOIS/DNS
            </span>` : ''}
            ${usedWeb ? `<span style="font-size:11px;padding:2px 8px;border-radius:10px;background:rgba(245,158,11,0.15);color:var(--warning);font-weight:500">
                <i class="ph ph-code"></i> Web Content
            </span>` : ''}
        </div>
    `;

    resultDiv.innerHTML = `
        <div class="result-card">
            <div class="result-header">
                <div>
                    <div class="verdict-badge ${vc}">${data.verdict.toUpperCase()}</div>
                </div>
                <div class="result-score-ring ${vc}">${data.score}</div>
            </div>
            <div class="result-url">${data.url}</div>
            ${scanModeTags}
            ${reasonsHTML}
        </div>
    `;
}

// ─── Help Modal ──────────────────────────────────────────────────────────────

function initHelpModal() {
    const modal = $('#help-modal');
    const openBtn = $('#nav-help');
    const closeBtn = $('#help-modal-close');

    openBtn.addEventListener('click', (e) => {
        e.preventDefault();
        modal.classList.add('open');
    });
    closeBtn.addEventListener('click', () => modal.classList.remove('open'));
    modal.addEventListener('click', (e) => {
        if (e.target === modal) modal.classList.remove('open');
    });
}

// ─── Keyboard Shortcuts ──────────────────────────────────────────────────────

function initKeyboardShortcuts() {
    document.addEventListener('keydown', (e) => {
        // Don't trigger when typing in inputs
        if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;

        if (e.key === 'n' || e.key === 'N') { $('#scan-modal').classList.add('open'); setTimeout(() => $('#scan-url-input').focus(), 100); }
        if (e.key === 'Escape') { $$('.modal-overlay').forEach(m => m.classList.remove('open')); }
        if (e.key === '1') switchView('dashboard');
        if (e.key === '2') switchView('detections');
        if (e.key === '3') switchView('incidents');
        if (e.key === '4') switchView('compliance');
        if (e.key === '5') switchView('vault');
        if (e.key === '6') switchView('integrations');
    });
}

// ─── Filter Dropdowns ────────────────────────────────────────────────────────

function initFilterDropdowns() {
    $$('.filter-dropdown').forEach(dropdown => {
        const btn = dropdown.querySelector('.filter-btn');
        const textEl = dropdown.querySelector('.filter-btn span');
        const options = dropdown.querySelectorAll('.filter-option');

        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            // Close others
            $$('.filter-dropdown.open').forEach(d => { if (d !== dropdown) d.classList.remove('open'); });
            dropdown.classList.toggle('open');
        });

        options.forEach(opt => {
            opt.addEventListener('click', () => {
                options.forEach(o => o.classList.remove('active'));
                opt.classList.add('active');
                textEl.textContent = opt.textContent;
                dropdown.classList.remove('open');
                showToast(`Filter changed to: ${opt.textContent}`, 'info');
            });
        });
    });

    // Close dropdowns on outside click
    document.addEventListener('click', () => {
        $$('.filter-dropdown.open').forEach(d => d.classList.remove('open'));
    });
}

// ─── Dashboard Metrics ───────────────────────────────────────────────────────

function updateDashboardMetrics() {
    const total = state.scanHistory.length;
    const phishing = state.scanHistory.filter(s => s.verdict === 'blocked').length;
    const safe = state.scanHistory.filter(s => s.verdict === 'safe').length;
    const avgScore = total > 0 ? Math.round(state.scanHistory.reduce((a, s) => a + s.score, 0) / total) : 0;

    // Animate counter
    animateCounter('#val-phishing', phishing);
    animateCounter('#val-scans', total);
    $('#val-score').textContent = avgScore + '%';
    animateCounter('#val-safe', safe);

    // Footers
    $('#foot-phishing').textContent = `${total} total scans performed`;
    $('#foot-scans').textContent = `${state.scanHistory.filter(s => s.verdict === 'warning').length} warnings`;
    $('#foot-score').textContent = avgScore > 50 ? 'High risk environment' : 'Low risk environment';
    $('#foot-safe').textContent = total > 0 ? `${Math.round(safe / total * 100)}% safe rate` : '—';
}

function animateCounter(selector, target) {
    const el = $(selector);
    const start = parseInt(el.textContent) || 0;
    if (start === target) return;
    const duration = 600;
    const startTime = performance.now();

    function step(now) {
        const elapsed = now - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
        el.textContent = Math.round(start + (target - start) * eased);
        if (progress < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
}

// ─── Mini Charts ─────────────────────────────────────────────────────────────

function initMiniCharts() {
    // Bar chart
    const barChart = $('#chart-phishing');
    if (barChart) {
        const heights = [35, 55, 25, 70, 45, 80, 60, 40, 90, 50, 65, 75];
        heights.forEach(h => {
            const bar = document.createElement('div');
            bar.className = 'bar';
            bar.style.height = h + '%';
            barChart.appendChild(bar);
        });
    }

    // Radial (spinner)
    const scansChart = $('#chart-scans');
    if (scansChart) {
        const ring = document.createElement('div');
        ring.className = 'pulse-ring';
        scansChart.style.justifyContent = 'center';
        scansChart.style.alignItems = 'center';
        scansChart.appendChild(ring);
    }

    // Gauge
    const gaugeChart = $('#chart-score');
    if (gaugeChart) {
        const arc = document.createElement('div');
        arc.className = 'gauge-arc';
        const fill = document.createElement('div');
        fill.className = 'gauge-fill';
        arc.appendChild(fill);
        gaugeChart.style.justifyContent = 'center';
        gaugeChart.style.alignItems = 'center';
        gaugeChart.appendChild(arc);
    }

    // Sparkline
    const sparkChart = $('#chart-safe');
    if (sparkChart) {
        const vals = [60, 80, 45, 70, 90, 50, 75, 85, 65, 55, 70, 80];
        vals.forEach(h => {
            const bar = document.createElement('div');
            bar.className = 'bar';
            bar.style.height = h + '%';
            bar.style.background = 'linear-gradient(to top, var(--success), #34d399)';
            sparkChart.appendChild(bar);
        });
    }
}

// ─── Threat Map ──────────────────────────────────────────────────────────────
// The D3 threat map is handled entirely by threat_map.js (ThreatMap module).

function initThreatMap() {
    // ThreatMap.init() is called by threat_map.js on DOMContentLoaded.
    // Nothing to do here — kept for compatibility.
}

// ─── Activity Feed ───────────────────────────────────────────────────────────

function initActivityFeed() {
    renderActivityFeed();
}

function renderActivityFeed() {
    const list = $('#activity-list');
    list.innerHTML = '';

    // Combine scan history with some default items if history is empty
    const items = state.scanHistory.length > 0
        ? state.scanHistory.slice(0, 15)
        : getDefaultActivities();

    items.forEach(item => {
        const el = document.createElement('div');
        el.className = 'activity-item';

        if (item.url) {
            // Real scan result
            const vc = getVerdictClass(item.verdict);
            const icon = item.verdict === 'safe' ? 'ph-shield-check' : item.verdict === 'warning' ? 'ph-warning' : 'ph-shield-warning';
            const geoInfo = item.geo ? ` • ${item.geo.city}, ${item.geo.country}` : '';
            el.innerHTML = `
                <div class="activity-icon ${vc}"><i class="ph ${icon}"></i></div>
                <div class="activity-content">
                    <div class="activity-title">${item.verdict === 'blocked' ? 'Phishing URL blocked' : item.verdict === 'warning' ? 'Suspicious URL detected' : 'URL verified safe'}</div>
                    <div class="activity-meta">${truncateUrl(item.url, 40)} • Score: ${item.score}${geoInfo} • ${timeAgo(item.timestamp)}</div>
                </div>
                <i class="ph ph-arrow-up-right activity-arrow"></i>
            `;
            el.addEventListener('click', () => {
                switchView('detections');
            });
        } else {
            // Default activity
            el.innerHTML = `
                <div class="activity-icon ${item.type}"><i class="ph ${item.icon}"></i></div>
                <div class="activity-content">
                    <div class="activity-title">${item.title}</div>
                    <div class="activity-meta">${item.text}</div>
                </div>
                <i class="ph ph-arrow-up-right activity-arrow"></i>
            `;
        }

        list.appendChild(el);
    });
}

function getDefaultActivities() {
    return [
        { icon: 'ph-shield-check', type: 'safe', title: 'System initialized', text: 'CyberSentinel model loaded • Ready to scan' },
        { icon: 'ph-brain', type: 'info', title: 'XGBoost model active', text: '61 features • 99.17% accuracy' },
        { icon: 'ph-lightning', type: 'info', title: 'Trusted domains loaded', text: '130+ verified domains whitelisted' },
        { icon: 'ph-globe', type: 'safe', title: 'API server online', text: `Running at ${API_BASE}` },
        { icon: 'ph-scan', type: 'info', title: 'Waiting for scans...', text: 'Click "New Scan" to analyze a URL' },
    ];
}

// ─── Detections Table ────────────────────────────────────────────────────────

function renderDetectionsTable(filterText = '') {
    const tbody = $('#detections-tbody');
    const empty = $('#detections-empty');
    tbody.innerHTML = '';

    let results = [...state.scanHistory];
    if (filterText) {
        results = results.filter(r => r.url.toLowerCase().includes(filterText.toLowerCase()));
    }

    if (results.length === 0) {
        empty.style.display = 'flex';
        return;
    }
    empty.style.display = 'none';

    results.forEach(r => {
        const vc = getVerdictClass(r.verdict);
        const topReason = r.reasons && r.reasons[0] ? r.reasons[0].text : '—';
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td class="url-cell" title="${r.url}">${truncateUrl(r.url, 50)}</td>
            <td>
                <div class="score-bar-cell">
                    <span>${r.score}</span>
                    <div class="score-bar-outer">
                        <div class="score-bar-inner" style="width:${r.score}%;background:${getScoreColor(r.score)}"></div>
                    </div>
                </div>
            </td>
            <td><span class="verdict-badge ${vc}">${r.verdict}</span></td>
            <td>${topReason}</td>
            <td style="color:var(--text-muted);font-size:12px">${timeAgo(r.timestamp)}</td>
        `;
        tbody.appendChild(tr);
    });
}

function initDetectionSearch() {
    const searchInput = $('#detection-search');
    if (searchInput) {
        searchInput.addEventListener('input', (e) => {
            renderDetectionsTable(e.target.value);
        });
    }
}

// ─── Incidents Table ─────────────────────────────────────────────────────────

function renderIncidentsTable() {
    const tbody = $('#incidents-tbody');
    const empty = $('#incidents-empty');
    tbody.innerHTML = '';

    const incidents = state.scanHistory.filter(s => s.verdict === 'blocked');

    if (incidents.length === 0) {
        empty.style.display = 'flex';
        return;
    }
    empty.style.display = 'none';

    incidents.forEach(r => {
        const topReason = r.reasons && r.reasons[0] ? r.reasons[0].text : '—';
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td class="url-cell" title="${r.url}">${truncateUrl(r.url, 45)}</td>
            <td>
                <div class="score-bar-cell">
                    <span>${r.score}</span>
                    <div class="score-bar-outer">
                        <div class="score-bar-inner" style="width:${r.score}%;background:var(--danger)"></div>
                    </div>
                </div>
            </td>
            <td>${topReason}</td>
            <td><span class="status-badge open"><i class="ph ph-warning-circle"></i> Open</span></td>
            <td style="color:var(--text-muted);font-size:12px">${timeAgo(r.timestamp)}</td>
        `;
        tbody.appendChild(tr);
    });
}

// ─── Compliance ──────────────────────────────────────────────────────────────

async function updateComplianceData() {
    try {
        const resp = await fetch(`${API_BASE}/health`);
        const data = await resp.json();
        const el = $('#compliance-accuracy');
        if (el && data.model && data.model.accuracy) el.textContent = (data.model.accuracy * 100).toFixed(2) + '%';
    } catch { /* ignore */ }
}

// ─── Vault (Export & Clear) ──────────────────────────────────────────────────

function initVault() {
    $('#btn-export-csv').addEventListener('click', exportCSV);
    $('#btn-export-json').addEventListener('click', exportJSON);
    $('#btn-clear-history').addEventListener('click', clearHistory);
}

function updateVaultCount() {
    $('#vault-count').textContent = state.scanHistory.length;
}

function exportCSV() {
    if (state.scanHistory.length === 0) { showToast('No scan data to export.', 'error'); return; }

    const headers = ['URL', 'Score', 'Verdict', 'Label', 'Probability', 'Top Reason', 'Timestamp'];
    const rows = state.scanHistory.map(r => [
        `"${r.url}"`,
        r.score,
        r.verdict,
        r.label,
        r.probability,
        `"${r.reasons?.[0]?.text || ''}"`,
        r.timestamp?.toISOString() || '',
    ]);

    const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    downloadFile(csv, 'cybersentinel_detections.csv', 'text/csv');
    showToast(`Exported ${state.scanHistory.length} records as CSV.`, 'success');
}

function exportJSON() {
    if (state.scanHistory.length === 0) { showToast('No scan data to export.', 'error'); return; }
    const json = JSON.stringify(state.scanHistory, null, 2);
    downloadFile(json, 'cybersentinel_detections.json', 'application/json');
    showToast(`Exported ${state.scanHistory.length} records as JSON.`, 'success');
}

function clearHistory() {
    if (state.scanHistory.length === 0) { showToast('History is already empty.', 'info'); return; }
    const count = state.scanHistory.length;
    state.scanHistory = [];
    updateDashboardMetrics();
    updateVaultCount();
    renderActivityFeed();
    showToast(`Cleared ${count} records from history.`, 'success');
}

function downloadFile(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { document.body.removeChild(a); URL.revokeObjectURL(url); }, 100);
}

// ─── Integrations Health Check ───────────────────────────────────────────────

async function checkApiHealth() {
    const apiStatus = $('#int-api-status');
    const extStatus = $('#int-ext-status');
    const modelStatus = $('#int-model-status');
    const shapStatus = $('#int-shap-status');
    const modelFeatures = $('#int-model-features');
    const modelType = $('#int-model-type');
    const shapType = $('#int-shap-type');
    const extDesc = $('#int-ext-desc');

    // Set all to checking
    if (apiStatus) { apiStatus.textContent = 'Checking...'; apiStatus.className = 'integration-status checking'; }
    if (extStatus) { extStatus.textContent = 'Checking...'; extStatus.className = 'integration-status checking'; }
    if (modelStatus) { modelStatus.textContent = 'Checking...'; modelStatus.className = 'integration-status checking'; }
    if (shapStatus) { shapStatus.textContent = 'Checking...'; shapStatus.className = 'integration-status checking'; }

    try {
        const resp = await fetch(`${API_BASE}/health`);
        if (!resp.ok) throw new Error('API error');
        const data = await resp.json();

        // ── Flask API card ──
        if (apiStatus) {
            apiStatus.textContent = 'Connected';
            apiStatus.className = 'integration-status connected';
        }

        // ── Chrome Extension card ──
        if (extStatus) {
            if (data.extension && data.extension.connected) {
                extStatus.textContent = 'Connected';
                extStatus.className = 'integration-status connected';
                if (extDesc) extDesc.textContent = `v${data.extension.version || '1.0.0'} · ${data.extension.active_tabs || 0} active tab${data.extension.active_tabs !== 1 ? 's' : ''}`;
            } else {
                extStatus.textContent = 'Offline';
                extStatus.className = 'integration-status offline';
                if (extDesc) extDesc.textContent = 'No heartbeat received';
            }
        }

        // ── XGBoost Model card ──
        if (data.model) {
            if (modelStatus) {
                if (data.model.loaded) {
                    modelStatus.textContent = 'Loaded';
                    modelStatus.className = 'integration-status connected';
                } else {
                    modelStatus.textContent = 'Not Loaded';
                    modelStatus.className = 'integration-status offline';
                }
            }
            if (modelFeatures) modelFeatures.textContent = `${data.model.features} features`;
            if (modelType) {
                const acc = data.model.accuracy ? ` · ${(data.model.accuracy * 100).toFixed(1)}% acc` : '';
                modelType.textContent = (data.model.type || 'Unknown') + acc;
            }
        }

        // ── SHAP Explainer card ──
        if (data.shap) {
            if (shapStatus) {
                if (data.shap.loaded) {
                    shapStatus.textContent = 'Active';
                    shapStatus.className = 'integration-status connected';
                } else {
                    shapStatus.textContent = 'Inactive';
                    shapStatus.className = 'integration-status offline';
                }
            }
            if (shapType) shapType.textContent = data.shap.type || 'Unknown';
        }

    } catch {
        // API is completely down
        if (apiStatus) { apiStatus.textContent = 'Offline'; apiStatus.className = 'integration-status offline'; }
        if (extStatus) { extStatus.textContent = 'Unknown'; extStatus.className = 'integration-status offline'; }
        if (modelStatus) { modelStatus.textContent = 'Unknown'; modelStatus.className = 'integration-status offline'; }
        if (shapStatus) { shapStatus.textContent = 'Unknown'; shapStatus.className = 'integration-status offline'; }
    }
}

// ─── Initialize Everything ───────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    // ── Auth Guard ──
    if (!isAuthenticated()) {
        clearAuth();
        window.location.href = '/login';
        return;
    }

    // ── Populate User Profile ──
    const user = getUser();
    if (user) {
        const sidebarUser = $('#sidebar-user');
        const avatarEl = $('#user-avatar');
        const nameEl = $('#user-name');
        const roleEl = $('#user-role');
        if (sidebarUser) sidebarUser.style.display = 'flex';
        if (avatarEl) avatarEl.textContent = (user.full_name || user.username || '?')[0].toUpperCase();
        if (nameEl) nameEl.textContent = user.full_name || user.username;
        if (roleEl) roleEl.textContent = (user.role || 'analyst').charAt(0).toUpperCase() + (user.role || 'analyst').slice(1);
    }

    // ── Sign Out ──
    const signOutBtn = $('#nav-signout');
    if (signOutBtn) {
        signOutBtn.addEventListener('click', (e) => {
            e.preventDefault();
            clearAuth();
            window.location.href = '/login';
        });
    }

    initNavigation();
    initScanModal();
    initHelpModal();
    initKeyboardShortcuts();
    initFilterDropdowns();
    initMiniCharts();
    initThreatMap();
    initActivityFeed();
    initDetectionSearch();
    initVault();
    updateDashboardMetrics();
    checkApiHealth();
    updateComplianceData();

    // Refresh integrations status every 15 seconds
    setInterval(checkApiHealth, 15000);

    showToast('CyberSentinel Dashboard loaded.', 'success');
});

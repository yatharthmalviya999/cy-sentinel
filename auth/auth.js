/**
 * CyberSentinel — Auth Shared JavaScript
 * Handles form validation, API calls, JWT storage, and toast notifications.
 */

const API_BASE = 'http://localhost:5050';

// ─── Toast Notifications ─────────────────────────────────────────────────────

function showToast(message, type = 'info') {
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.className = 'toast-container';
        document.body.appendChild(container);
    }
    const icons = { success: '✓', error: '✕', info: 'ℹ' };
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `<span class="toast-icon">${icons[type] || icons.info}</span><span>${message}</span>`;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4000);
}

// ─── JWT Token Management ────────────────────────────────────────────────────

function saveToken(token, user, remember = false) {
    const storage = remember ? localStorage : sessionStorage;
    storage.setItem('cy_token', token);
    storage.setItem('cy_user', JSON.stringify(user));
    // Also save to localStorage if remember is true for cross-tab access
    if (remember) {
        localStorage.setItem('cy_remember', 'true');
    }
}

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
    // Check JWT expiry client-side
    try {
        const payload = JSON.parse(atob(token.split('.')[1]));
        return payload.exp * 1000 > Date.now();
    } catch { return false; }
}

// ─── Auth Guard ──────────────────────────────────────────────────────────────

function requireAuth() {
    if (!isAuthenticated()) {
        clearAuth();
        window.location.href = '/login';
        return false;
    }
    return true;
}

function redirectIfAuthenticated() {
    if (isAuthenticated()) {
        window.location.href = '/dashboard';
        return true;
    }
    return false;
}

// ─── Password Strength Calculator ────────────────────────────────────────────

function calcPasswordStrength(password) {
    let score = 0;
    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^a-zA-Z0-9]/.test(password)) score++;

    if (score <= 1) return { level: 'weak', text: 'Weak' };
    if (score === 2) return { level: 'fair', text: 'Fair' };
    if (score === 3) return { level: 'good', text: 'Good' };
    return { level: 'strong', text: 'Strong' };
}

function updateStrengthMeter(password) {
    const fill = document.getElementById('strength-fill');
    const text = document.getElementById('strength-text');
    if (!fill || !text) return;

    if (!password) {
        fill.className = 'strength-fill';
        text.className = 'strength-text';
        text.textContent = '';
        return;
    }

    const strength = calcPasswordStrength(password);
    fill.className = `strength-fill ${strength.level}`;
    text.className = `strength-text ${strength.level}`;
    text.textContent = strength.text;
}

// ─── Form Validation Helpers ─────────────────────────────────────────────────

function showFieldError(fieldId, message) {
    const wrapper = document.getElementById(fieldId)?.closest('.input-wrapper');
    const errorEl = document.getElementById(`${fieldId}-error`);
    if (wrapper) wrapper.classList.add('error');
    if (errorEl) { errorEl.textContent = message; errorEl.classList.add('visible'); }
}

function clearFieldError(fieldId) {
    const wrapper = document.getElementById(fieldId)?.closest('.input-wrapper');
    const errorEl = document.getElementById(`${fieldId}-error`);
    if (wrapper) wrapper.classList.remove('error');
    if (errorEl) errorEl.classList.remove('visible');
}

function clearAllErrors() {
    document.querySelectorAll('.input-wrapper.error').forEach(el => el.classList.remove('error'));
    document.querySelectorAll('.field-error.visible').forEach(el => el.classList.remove('visible'));
}

function validateEmail(email) {
    return /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(email);
}

// ─── API Helpers ─────────────────────────────────────────────────────────────

async function authFetch(endpoint, data) {
    const resp = await fetch(`${API_BASE}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
    });
    const json = await resp.json();
    if (!resp.ok) throw new Error(json.error || 'Request failed');
    return json;
}

// ─── Toggle Password Visibility ──────────────────────────────────────────────

function initPasswordToggles() {
    document.querySelectorAll('.toggle-password').forEach(btn => {
        btn.addEventListener('click', () => {
            const input = btn.parentElement.querySelector('input');
            const isPassword = input.type === 'password';
            input.type = isPassword ? 'text' : 'password';
            btn.innerHTML = isPassword ? '◉' : '◎';
        });
    });
}

// ─── Button Loading State ────────────────────────────────────────────────────

function setLoading(btn, loading) {
    if (loading) {
        btn.classList.add('loading');
        btn.disabled = true;
    } else {
        btn.classList.remove('loading');
        btn.disabled = false;
    }
}

// ─── Username Availability Check ─────────────────────────────────────────────

let usernameCheckTimeout;
function initUsernameCheck() {
    const input = document.getElementById('username');
    const indicator = document.getElementById('username-availability');
    if (!input || !indicator) return;

    input.addEventListener('input', () => {
        clearTimeout(usernameCheckTimeout);
        const val = input.value.trim();
        if (val.length < 3) { indicator.className = 'availability-indicator'; return; }

        indicator.className = 'availability-indicator checking';
        indicator.textContent = '⟳';

        usernameCheckTimeout = setTimeout(async () => {
            try {
                const resp = await fetch(`${API_BASE}/auth/check-username?username=${encodeURIComponent(val)}`);
                const data = await resp.json();
                if (data.available) {
                    indicator.className = 'availability-indicator available';
                    indicator.textContent = '✓';
                    input.closest('.input-wrapper')?.classList.remove('error');
                    input.closest('.input-wrapper')?.classList.add('success');
                } else {
                    indicator.className = 'availability-indicator taken';
                    indicator.textContent = '✕';
                    input.closest('.input-wrapper')?.classList.remove('success');
                    input.closest('.input-wrapper')?.classList.add('error');
                }
            } catch {
                indicator.className = 'availability-indicator';
            }
        }, 500);
    });
}

// ─── Role Selector ───────────────────────────────────────────────────────────

function initRoleSelector() {
    document.querySelectorAll('.role-option').forEach(option => {
        option.addEventListener('click', () => {
            document.querySelectorAll('.role-option').forEach(o => o.classList.remove('selected'));
            option.classList.add('selected');
            option.querySelector('input[type="radio"]').checked = true;
        });
    });
}

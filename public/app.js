/**
 * public/app.js
 * InterVision_Secure_Auth_System — all event wiring via addEventListener (CSP-safe).
 */

const API = '/api/auth';

// ── State ────────────────────────────────────────────────────────
let state = {
    accessToken: null,
    refreshToken: null,
    preAuthToken: null,
    user: null,
};

// ── Utility ───────────────────────────────────────────────────────
const $ = (id) => document.getElementById(id);
const qs = (sel) => document.querySelector(sel);

function showScreen(name) {
    document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
    $({ auth: 'auth-screen', mfa: 'mfa-screen', dashboard: 'dashboard-screen' }[name])
        ?.classList.add('active');
}

function setLoading(btnId, loading) {
    const btn = $(btnId);
    if (!btn) return;
    btn.disabled = loading;
    btn.querySelector('.btn-text')?.classList.toggle('hidden', loading);
    btn.querySelector('.btn-spinner')?.classList.toggle('hidden', !loading);
}

function showMsg(id, msg, type = 'error') {
    const el = $(id);
    if (!el) return;
    el.textContent = msg;
    el.className = type === 'success' ? 'success-msg' : 'error-msg';
    el.classList.remove('hidden');
}
function hideMsg(id) { $(id)?.classList.add('hidden'); }

async function apiFetch(path, { method = 'GET', body, noAuth } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (!noAuth && state.accessToken) headers['Authorization'] = `Bearer ${state.accessToken}`;
    try {
        const res = await fetch(`${API}${path}`, {
            method,
            headers,
            ...(body ? { body: JSON.stringify(body) } : {}),
        });
        const data = await res.json().catch(() => ({}));
        return { status: res.status, data };
    } catch (err) {
        console.error('[apiFetch error]', path, err);
        return { status: 0, data: { error: 'Could not reach the server. Is it running?' } };
    }
}

// ── Dashboard tab switching ──────────────────────────────────────
function switchDashTab(tabName) {
    document.querySelectorAll('.dash-tab').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    document.querySelectorAll('.dash-panel').forEach(panel => {
        panel.classList.toggle('active', panel.id === `panel-${tabName}`);
    });
}

// ── Auth tab switching ─────────────────────────────────────────────
function switchTab(tab) {
    const isLogin = tab === 'login';
    $('tab-login').classList.toggle('active', isLogin);
    $('tab-register').classList.toggle('active', !isLogin);
    $('tab-indicator').classList.toggle('right', !isLogin);
    $('login-form').classList.toggle('hidden', !isLogin);
    $('register-form').classList.toggle('hidden', isLogin);
    hideMsg('login-error');
    hideMsg('reg-error');
    $('reg-success').classList.add('hidden');
}

// ── Password policy ───────────────────────────────────────────────
function updatePwRules(v) {
    const rules = [
        ['pw-len', v.length >= 10, '10+ characters'],
        ['pw-upper', /[A-Z]/.test(v), 'Uppercase'],
        ['pw-lower', /[a-z]/.test(v), 'Lowercase'],
        ['pw-digit', /[0-9]/.test(v), 'Digit'],
        ['pw-sym', /[^A-Za-z0-9]/.test(v), 'Symbol'],
    ];
    rules.forEach(([id, ok, label]) => {
        const el = $(id);
        el.textContent = (ok ? '✓ ' : '✗ ') + label;
        el.classList.toggle('ok', ok);
    });
}

// ── Register ──────────────────────────────────────────────────────
async function handleRegister(e) {
    e.preventDefault();
    hideMsg('reg-error');
    $('reg-success').classList.add('hidden');
    setLoading('reg-btn', true);

    const email = $('reg-email').value.trim();
    const username = $('reg-username').value.trim();
    const password = $('reg-password').value;

    if (!email || !username || !password) {
        showMsg('reg-error', 'Please fill in all fields.');
        setLoading('reg-btn', false); return;
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        showMsg('reg-error', 'Invalid email address.');
        setLoading('reg-btn', false); return;
    }

    const { status, data } = await apiFetch('/register', { method: 'POST', body: { email, username, password } });
    setLoading('reg-btn', false);

    if (status === 201) {
        showMsg('reg-success', `Account created! Welcome, ${data.user.username}. You can now sign in.`, 'success');
        setTimeout(() => switchTab('login'), 1800);
    } else {
        const msg = Array.isArray(data.details) ? data.details.join(' · ') : (data.error || 'Registration failed.');
        showMsg('reg-error', msg);
    }
}

// ── Login ─────────────────────────────────────────────────────────
async function handleLogin(e) {
    e.preventDefault();
    hideMsg('login-error');
    setLoading('login-btn', true);

    const email = $('login-email').value.trim();
    const password = $('login-password').value;

    try {
        const { status, data } = await apiFetch('/login', { method: 'POST', body: { email, password } });

        if (status === 200) {
            if (data.mfaRequired) {
                state.preAuthToken = data.preAuthToken;
                clearOtp();
                $('mfa-error').classList.add('hidden');
                setLoading('login-btn', false);
                showScreen('mfa');
                setTimeout(() => $('otp0').focus(), 100);
            } else {
                state.accessToken = data.accessToken;
                state.refreshToken = data.refreshToken;
                setLoading('login-btn', false);
                await loadDashboard();
            }
        } else if (status === 423) {
            showMsg('login-error', data.error || 'Account is locked. Try again later.');
            setLoading('login-btn', false);
        } else if (status === 0) {
            showMsg('login-error', data.error);
            setLoading('login-btn', false);
        } else {
            showMsg('login-error', data.error || 'Invalid email or password.');
            setLoading('login-btn', false);
        }
    } catch (err) {
        console.error('[handleLogin]', err);
        showMsg('login-error', 'Something went wrong. Please try again.');
        setLoading('login-btn', false);
    }
}

// ── OTP helpers ───────────────────────────────────────────────────
function getOtp() { return [0, 1, 2, 3, 4, 5].map(i => $('otp' + i).value).join(''); }
function clearOtp() { [0, 1, 2, 3, 4, 5].forEach(i => { $('otp' + i).value = ''; }); }

function wireOtpInputs() {
    for (let i = 0; i < 6; i++) {
        const input = $('otp' + i);
        input.addEventListener('input', () => {
            input.value = input.value.replace(/\D/g, '').slice(-1);
            if (input.value && i < 5) $('otp' + (i + 1)).focus();
            if (getOtp().length === 6) handleMfaValidate();
        });
        input.addEventListener('keydown', (e) => {
            if (e.key === 'Backspace' && !input.value && i > 0) $('otp' + (i - 1)).focus();
        });
    }
}

// ── MFA validate (login) ──────────────────────────────────────────
async function handleMfaValidate() {
    const token = getOtp();
    if (token.length !== 6) { showMsg('mfa-error', 'Enter all 6 digits.'); return; }
    $('mfa-error').classList.add('hidden');

    const { status, data } = await apiFetch('/mfa/validate', {
        method: 'POST',
        body: { preAuthToken: state.preAuthToken, token },
        noAuth: true,
    });

    if (status === 200) {
        state.accessToken = data.accessToken;
        state.refreshToken = data.refreshToken;
        state.preAuthToken = null;
        await loadDashboard();
    } else {
        showMsg('mfa-error', data.error || 'Invalid code. Try again.');
        clearOtp(); $('otp0').focus();
    }
}

// ── Dashboard ─────────────────────────────────────────────────────
async function loadDashboard() {
    const { status, data } = await apiFetch('/me');
    if (status !== 200) {
        // Token might be bad — clear state, go back, show reason
        state = { accessToken: null, refreshToken: null, preAuthToken: null, user: null };
        switchTab('login');
        showScreen('auth');
        showMsg('login-error', data.error || 'Session error. Please sign in again.');
        return;
    }
    state.user = data;

    $('nav-user').textContent = data.username;
    $('welcome-avatar').textContent = data.username[0].toUpperCase();
    $('dash-username').textContent = data.username;
    $('dash-email').textContent = data.email;

    const mfaOn = !!data.mfa_enabled;
    const badge = $('mfa-status-badge');
    badge.textContent = mfaOn ? '🛡 MFA Enabled' : '⚠ MFA Disabled';
    badge.className = 'status-badge ' + (mfaOn ? 'enabled' : 'disabled');

    $('stat-mfa-icon').textContent = mfaOn ? '📱' : '📵';
    $('stat-mfa-val').textContent = mfaOn ? 'Enabled' : 'Disabled';

    const mfaBtn = $('mfa-toggle-btn');
    mfaBtn.textContent = mfaOn ? 'MFA Active ✓' : 'Set Up MFA';
    mfaBtn.disabled = mfaOn;

    $('info-id').textContent = data.id;
    $('info-email').textContent = data.email;
    $('info-username').textContent = data.username;
    $('info-created').textContent = data.created_at
        ? new Date(data.created_at * 1000).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })
        : '—';

    // Hide setup flow on each dashboard load
    $('mfa-setup-flow').classList.add('hidden');
    $('mfa-setup-msg').classList.add('hidden');

    showScreen('dashboard');
}

// ── MFA setup (dashboard) ─────────────────────────────────────────
async function toggleMfaSetup() {
    const flow = $('mfa-setup-flow');
    if (!flow.classList.contains('hidden')) { flow.classList.add('hidden'); return; }

    const { status, data } = await apiFetch('/mfa/setup', { method: 'POST' });
    if (status !== 200) return;

    $('qr-img').src = data.qrCode;
    $('mfa-secret-text').textContent = data.secret;
    $('mfa-verify-code').value = '';
    $('mfa-setup-msg').classList.add('hidden');
    flow.classList.remove('hidden');
}

async function handleMfaActivate() {
    const token = $('mfa-verify-code').value.trim();
    if (token.length !== 6) {
        showMsg('mfa-setup-msg', 'Enter the 6-digit code from your authenticator app.');
        return;
    }
    const { status, data } = await apiFetch('/mfa/verify', { method: 'POST', body: { token } });
    if (status === 200) {
        showMsg('mfa-setup-msg', 'MFA enabled! Your account is now extra secure. ✓', 'success');
        setTimeout(() => loadDashboard(), 1600);
    } else {
        showMsg('mfa-setup-msg', data.error || 'Invalid code. Try again.');
    }
}

// ── Logout ────────────────────────────────────────────────────────
async function handleLogout() {
    if (state.accessToken && state.refreshToken) {
        await apiFetch('/logout', { method: 'POST', body: { refreshToken: state.refreshToken } });
    }
    state = { accessToken: null, refreshToken: null, preAuthToken: null, user: null };
    $('login-email').value = '';
    $('login-password').value = '';
    switchTab('login');
    showScreen('auth');
}

// ── Token auto-refresh (every 13 min, JWT lasts 15) ───────────────
async function silentRefresh() {
    if (!state.refreshToken) return;
    const { status, data } = await apiFetch('/refresh', {
        method: 'POST', body: { refreshToken: state.refreshToken }, noAuth: true,
    });
    if (status === 200) {
        state.accessToken = data.accessToken;
        state.refreshToken = data.refreshToken;
    } else {
        handleLogout();
    }
}
setInterval(silentRefresh, 13 * 60 * 1000);

// ══════════════════════════════════════════════════════════════════
//  Wire up all events after DOM loads (CSP-safe — no inline handlers)
// ══════════════════════════════════════════════════════════════════
document.addEventListener('DOMContentLoaded', () => {
    // Tabs
    $('tab-login').addEventListener('click', () => switchTab('login'));
    $('tab-register').addEventListener('click', () => switchTab('register'));

    // Forms
    $('login-form').addEventListener('submit', handleLogin);
    $('register-form').addEventListener('submit', handleRegister);

    // Show/hide passwords
    $('toggle-login-pw').addEventListener('click', () => {
        const inp = $('login-password');
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        $('toggle-login-pw').textContent = show ? 'Hide' : 'Show';
    });
    $('toggle-reg-pw').addEventListener('click', () => {
        const inp = $('reg-password');
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        $('toggle-reg-pw').textContent = show ? 'Hide' : 'Show';
    });

    // Live password policy
    $('reg-password').addEventListener('input', (e) => updatePwRules(e.target.value));

    // Dashboard tab buttons
    document.querySelectorAll('.dash-tab').forEach(btn => {
        btn.addEventListener('click', () => switchDashTab(btn.dataset.tab));
    });

    // OTP inputs
    wireOtpInputs();

    // MFA login screen
    $('mfa-validate-btn').addEventListener('click', handleMfaValidate);
    $('mfa-back-btn').addEventListener('click', () => { switchTab('login'); showScreen('auth'); });

    // Dashboard
    $('logout-btn').addEventListener('click', handleLogout);
    $('mfa-toggle-btn').addEventListener('click', toggleMfaSetup);
    $('mfa-activate-btn').addEventListener('click', handleMfaActivate);
    $('copy-secret-btn').addEventListener('click', () => {
        const secret = $('mfa-secret-text').textContent;
        navigator.clipboard.writeText(secret).then(() => {
            const btn = $('copy-secret-btn');
            btn.textContent = 'Copied!';
            setTimeout(() => { btn.textContent = 'Copy'; }, 1800);
        });
    });

    // Init
    switchTab('login');
    showScreen('auth');
});

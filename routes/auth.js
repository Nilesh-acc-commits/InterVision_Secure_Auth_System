/**
 * routes/auth.js
 * Authentication routes:
 *  POST /api/auth/register       — create account
 *  POST /api/auth/login          — login (returns tokens or MFA challenge)
 *  POST /api/auth/mfa/setup      — generate TOTP secret + QR code
 *  POST /api/auth/mfa/verify     — confirm TOTP code to activate MFA
 *  POST /api/auth/mfa/validate   — submit TOTP code during login
 *  POST /api/auth/refresh        — exchange refresh token for new access token
 *  POST /api/auth/logout         — revoke refresh token
 *  GET  /api/auth/me             — get current user info (protected)
 */
const express = require('express');
const { v4: uuidv4 } = require('uuid');
const router = express.Router();

const { validatePasswordPolicy, hashPassword, verifyPassword } = require('../utils/password');
const { signAccessToken, signRefreshToken, verifyRefreshToken, hashToken } = require('../utils/jwt');
const { generateSecret, generateQRCode, verifyToken } = require('../utils/mfa');
const { audit } = require('../utils/audit');
const userModel = require('../models/user');
const tokenModel = require('../models/refreshToken');
const { authenticate } = require('../middleware/authenticate');
const { loginLimiter, registerLimiter, mfaLimiter } = require('../middleware/rateLimiter');

// Maximum failed attempts before account lock
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes

// ──────────────────────────────────────────
// POST /api/auth/register
// ──────────────────────────────────────────
router.post('/register', registerLimiter, async (req, res) => {
    try {
        const { email, username, password } = req.body;

        if (!email || !username || !password) {
            return res.status(400).json({ error: 'email, username, and password are required.' });
        }

        // Email format validation
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({ error: 'Invalid email format.' });
        }

        // Username validation
        if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
            return res.status(400).json({
                error: 'Username must be 3–30 characters (letters, digits, underscores).',
            });
        }

        // Password policy
        const { valid, errors } = validatePasswordPolicy(password);
        if (!valid) {
            return res.status(400).json({ error: 'Password does not meet policy.', details: errors });
        }

        // Check uniqueness
        if (userModel.findByEmail(email)) {
            return res.status(409).json({ error: 'Email already registered.' });
        }
        if (userModel.findByUsername(username)) {
            return res.status(409).json({ error: 'Username already taken.' });
        }

        // Hash password and create user
        const passwordHash = await hashPassword(password);
        const userId = uuidv4();
        const user = userModel.createUser({ id: userId, email, username, password: passwordHash });

        audit({ userId: user.id, event: 'REGISTER', ip: req.ip });

        return res.status(201).json({
            message: 'Account created successfully.',
            user: { id: user.id, email: user.email, username: user.username },
        });
    } catch (err) {
        console.error('[register]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/login
// ──────────────────────────────────────────
router.post('/login', loginLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: 'email and password are required.' });
        }

        const user = userModel.findByEmail(email);
        if (!user) {
            // Timing-safe: still hash to avoid timing attacks
            await hashPassword('dummy_timing_safe_string');
            audit({ event: 'LOGIN_FAILED_NO_USER', ip: req.ip, metadata: { email } });
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        // Check account lock (parseInt guards against sql.js returning numeric strings)
        const now = Math.floor(Date.now() / 1000);
        const lockedUntil = user.locked_until ? parseInt(user.locked_until, 10) : null;
        if (lockedUntil && now < lockedUntil) {
            const remaining = Math.ceil((lockedUntil - now) / 60);
            audit({ userId: user.id, event: 'LOGIN_LOCKED', ip: req.ip });
            return res.status(423).json({
                error: `Account temporarily locked. Try again in ${remaining} minute(s).`,
            });
        }

        // Verify password
        const valid = await verifyPassword(password, user.password);
        if (!valid) {
            userModel.incrementFailedLogins(user.id);
            const refreshed = userModel.findById(user.id);
            const failedCount = parseInt(refreshed.failed_logins, 10) || 0;
            if (failedCount >= MAX_FAILED_ATTEMPTS) {
                const lockUntil = Math.floor((Date.now() + LOCK_DURATION_MS) / 1000);
                userModel.lockAccount(user.id, lockUntil);
                audit({ userId: user.id, event: 'ACCOUNT_LOCKED', ip: req.ip });
                return res.status(423).json({
                    error: 'Account locked due to too many failed attempts. Try again in 15 minutes.',
                });
            }
            audit({ userId: user.id, event: 'LOGIN_FAILED_WRONG_PASSWORD', ip: req.ip });
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        // Reset failed counter on successful password check
        userModel.resetLoginAttempts(user.id);

        // If MFA is enabled, return a challenge — no tokens yet
        if (user.mfa_enabled) {
            // Issue a temporary, short-lived pre-auth token
            const preAuthToken = signAccessToken({
                userId: user.id,
                email: user.email,
                username: user.username,
                scope: 'mfa_pending',
            });
            audit({ userId: user.id, event: 'LOGIN_MFA_REQUIRED', ip: req.ip });
            return res.status(200).json({
                mfaRequired: true,
                preAuthToken,
                message: 'MFA verification required. Submit your TOTP code to /api/auth/mfa/validate.',
            });
        }

        // Issue tokens
        const { accessToken, refreshToken, expiresAt } = await issueTokens(user);
        audit({ userId: user.id, event: 'LOGIN_SUCCESS', ip: req.ip });

        return res.status(200).json({
            message: 'Login successful.',
            accessToken,
            refreshToken,
            expiresAt,
            user: { id: user.id, email: user.email, username: user.username, mfaEnabled: !!user.mfa_enabled },
        });
    } catch (err) {
        console.error('[login]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/mfa/setup    [protected]
// Generates a new TOTP secret and returns QR code
// ──────────────────────────────────────────
router.post('/mfa/setup', authenticate, async (req, res) => {
    try {
        const user = userModel.findById(req.user.userId);
        if (!user) return res.status(404).json({ error: 'User not found.' });
        if (user.mfa_enabled) {
            return res.status(400).json({ error: 'MFA is already enabled. Disable it first.' });
        }

        const { secret, otpauth_url } = generateSecret(user.email);
        const qrCode = await generateQRCode(otpauth_url);

        // Store secret but keep mfa_enabled = 0 until user verifies the code
        userModel.enableMFA(user.id, secret);
        userModel.setMfaEnabled(user.id, false);

        audit({ userId: user.id, event: 'MFA_SETUP_INITIATED', ip: req.ip });

        return res.status(200).json({
            message: 'Scan the QR code with your authenticator app, then verify with /api/auth/mfa/verify.',
            secret, // show only for manual entry fallback
            qrCode,  // data URL — embed as <img src="...">
        });
    } catch (err) {
        console.error('[mfa/setup]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/mfa/verify   [protected]
// Confirms a TOTP code to activate MFA on the account
// ──────────────────────────────────────────
router.post('/mfa/verify', [authenticate, mfaLimiter], async (req, res) => {
    try {
        const { token } = req.body;
        if (!token) return res.status(400).json({ error: 'token is required.' });

        const user = userModel.findById(req.user.userId);
        if (!user || !user.mfa_secret) {
            return res.status(400).json({ error: 'No MFA setup in progress. Call /mfa/setup first.' });
        }

        const valid = verifyToken(user.mfa_secret, token);
        if (!valid) {
            audit({ userId: user.id, event: 'MFA_VERIFY_FAILED', ip: req.ip });
            return res.status(401).json({ error: 'Invalid or expired TOTP token.' });
        }

        // Activate MFA
        userModel.setMfaEnabled(user.id, true);
        audit({ userId: user.id, event: 'MFA_ENABLED', ip: req.ip });

        return res.status(200).json({ message: 'MFA successfully enabled on your account.' });
    } catch (err) {
        console.error('[mfa/verify]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/mfa/validate
// Second factor during login — accepts pre-auth token + TOTP code
// Returns full access + refresh tokens on success
// ──────────────────────────────────────────
router.post('/mfa/validate', mfaLimiter, async (req, res) => {
    try {
        const { preAuthToken, token } = req.body;
        if (!preAuthToken || !token) {
            return res.status(400).json({ error: 'preAuthToken and token are required.' });
        }

        // Verify the pre-auth token (scope check)
        let payload;
        try {
            const { verifyAccessToken } = require('../utils/jwt');
            payload = verifyAccessToken(preAuthToken);
        } catch {
            return res.status(401).json({ error: 'Invalid or expired pre-auth token.' });
        }

        if (payload.scope !== 'mfa_pending') {
            return res.status(401).json({ error: 'Invalid pre-auth token scope.' });
        }

        const user = userModel.findById(payload.userId);
        if (!user || !user.mfa_enabled || !user.mfa_secret) {
            return res.status(400).json({ error: 'MFA not configured for this account.' });
        }

        const valid = verifyToken(user.mfa_secret, token);
        if (!valid) {
            audit({ userId: user.id, event: 'MFA_VALIDATE_FAILED', ip: req.ip });
            return res.status(401).json({ error: 'Invalid or expired TOTP token.' });
        }

        const { accessToken, refreshToken, expiresAt } = await issueTokens(user);
        audit({ userId: user.id, event: 'LOGIN_MFA_SUCCESS', ip: req.ip });

        return res.status(200).json({
            message: 'MFA validated. Login successful.',
            accessToken,
            refreshToken,
            expiresAt,
            user: { id: user.id, email: user.email, username: user.username, mfaEnabled: true },
        });
    } catch (err) {
        console.error('[mfa/validate]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/refresh
// Exchange a valid refresh token for a new access token
// ──────────────────────────────────────────
router.post('/refresh', async (req, res) => {
    try {
        const { refreshToken } = req.body;
        if (!refreshToken) return res.status(400).json({ error: 'refreshToken is required.' });

        let payload;
        try {
            payload = verifyRefreshToken(refreshToken);
        } catch {
            return res.status(401).json({ error: 'Invalid or expired refresh token.' });
        }

        // Check token exists in DB (not revoked)
        const hash = hashToken(refreshToken);
        const stored = tokenModel.findByHash(hash);
        if (!stored) {
            return res.status(401).json({ error: 'Refresh token revoked or not found.' });
        }

        // Check it hasn't expired in DB either
        const now = Math.floor(Date.now() / 1000);
        if (stored.expires_at < now) {
            tokenModel.deleteByHash(hash);
            return res.status(401).json({ error: 'Refresh token expired.' });
        }

        const user = userModel.findById(payload.userId);
        if (!user) return res.status(401).json({ error: 'User not found.' });

        // Rotate: delete old, issue new
        tokenModel.deleteByHash(hash);
        const { accessToken, refreshToken: newRefresh, expiresAt } = await issueTokens(user);

        audit({ userId: user.id, event: 'TOKEN_REFRESHED', ip: req.ip });

        return res.status(200).json({ accessToken, refreshToken: newRefresh, expiresAt });
    } catch (err) {
        console.error('[refresh]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// POST /api/auth/logout    [protected]
// Revoke the current refresh token
// ──────────────────────────────────────────
router.post('/logout', authenticate, async (req, res) => {
    try {
        const { refreshToken } = req.body;
        if (refreshToken) {
            const hash = hashToken(refreshToken);
            tokenModel.deleteByHash(hash);
        }
        audit({ userId: req.user.userId, event: 'LOGOUT', ip: req.ip });
        return res.status(200).json({ message: 'Logged out successfully.' });
    } catch (err) {
        console.error('[logout]', err);
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ──────────────────────────────────────────
// GET /api/auth/me         [protected]
// Return current user info
// ──────────────────────────────────────────
router.get('/me', authenticate, (req, res) => {
    const user = userModel.findById(req.user.userId);
    if (!user) return res.status(404).json({ error: 'User not found.' });
    return res.status(200).json({
        id: user.id,
        email: user.email,
        username: user.username,
        mfaEnabled: !!user.mfa_enabled,
        createdAt: new Date(user.created_at * 1000).toISOString(),
    });
});

// ──────────────────────────────────────────
// Helper: Issue access + refresh token pair
// ──────────────────────────────────────────
async function issueTokens(user) {
    const payload = { userId: user.id, email: user.email, username: user.username };
    const accessToken = signAccessToken(payload);
    const refreshTokenValue = signRefreshToken(payload);

    // Parse refresh expiry for DB storage
    const REFRESH_EXPIRES_IN = process.env.JWT_REFRESH_EXPIRES_IN || '7d';
    const days = parseInt(REFRESH_EXPIRES_IN) || 7;
    const expiresAt = Math.floor(Date.now() / 1000) + days * 24 * 60 * 60;

    tokenModel.storeToken({
        id: uuidv4(),
        userId: user.id,
        tokenHash: hashToken(refreshTokenValue),
        expiresAt,
    });

    return { accessToken, refreshToken: refreshTokenValue, expiresAt };
}

module.exports = router;

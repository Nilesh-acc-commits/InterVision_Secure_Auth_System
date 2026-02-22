/**
 * middleware/rateLimiter.js
 * Rate limiting middleware using express-rate-limit.
 * In test mode, all limiters are bypassed (pass-through) to prevent
 * IP-based limits from interfering with lockout and failure-scenario tests.
 */
const rateLimit = require('express-rate-limit');

// ── Test mode: bypass all rate limits ────────────────────────────────────────
const passThrough = (req, res, next) => next();
if (process.env.NODE_ENV === 'test') {
    module.exports = {
        loginLimiter: passThrough,
        registerLimiter: passThrough,
        mfaLimiter: passThrough,
        generalLimiter: passThrough,
    };
} else {
    // ── Production / development rate limiters ──────────────────────────────────

    /** Login: 10 attempts per 15 min per IP (only failed requests count) */
    const loginLimiter = rateLimit({
        windowMs: 15 * 60 * 1000,
        max: 10,
        message: {
            error: 'Too many login attempts from this IP. Please try again after 15 minutes.',
            retryAfter: '15 minutes',
        },
        standardHeaders: true,
        legacyHeaders: false,
        skipSuccessfulRequests: true,
    });

    /** Register: 5 per hour per IP */
    const registerLimiter = rateLimit({
        windowMs: 60 * 60 * 1000,
        max: 5,
        message: {
            error: 'Too many accounts created from this IP. Please try again after an hour.',
            retryAfter: '1 hour',
        },
        standardHeaders: true,
        legacyHeaders: false,
    });

    /** MFA: 5 attempts per 5 min per IP */
    const mfaLimiter = rateLimit({
        windowMs: 5 * 60 * 1000,
        max: 5,
        message: {
            error: 'Too many MFA verification attempts. Please try again after 5 minutes.',
            retryAfter: '5 minutes',
        },
        standardHeaders: true,
        legacyHeaders: false,
    });

    /** General: 100 per minute per IP */
    const generalLimiter = rateLimit({
        windowMs: 60 * 1000,
        max: 100,
        message: { error: 'Too many requests. Please slow down.' },
        standardHeaders: true,
        legacyHeaders: false,
    });

    module.exports = { loginLimiter, registerLimiter, mfaLimiter, generalLimiter };
}

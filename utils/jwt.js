/**
 * utils/jwt.js
 * JWT access + refresh token utilities.
 * Access tokens are short-lived (15m by default).
 * Refresh tokens are long-lived (7d) and stored as hashes in DB.
 */
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
require('dotenv').config();

const ACCESS_SECRET = process.env.JWT_SECRET || 'change_me';
const ACCESS_EXPIRES = process.env.JWT_EXPIRES_IN || '15m';
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || 'change_me_refresh';
const REFRESH_EXPIRES = process.env.JWT_REFRESH_EXPIRES_IN || '7d';

/**
 * Sign a short-lived access token.
 */
function signAccessToken(payload) {
    return jwt.sign(payload, ACCESS_SECRET, { expiresIn: ACCESS_EXPIRES, algorithm: 'HS256' });
}

/**
 * Verify and decode an access token.
 * Throws on expiry or invalid signature.
 */
function verifyAccessToken(token) {
    return jwt.verify(token, ACCESS_SECRET, { algorithms: ['HS256'] });
}

/**
 * Sign a refresh token.
 */
function signRefreshToken(payload) {
    return jwt.sign(payload, REFRESH_SECRET, { expiresIn: REFRESH_EXPIRES, algorithm: 'HS256' });
}

/**
 * Verify and decode a refresh token.
 */
function verifyRefreshToken(token) {
    return jwt.verify(token, REFRESH_SECRET, { algorithms: ['HS256'] });
}

/**
 * Create a SHA-256 hash of a token (for safe DB storage).
 */
function hashToken(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

module.exports = { signAccessToken, verifyAccessToken, signRefreshToken, verifyRefreshToken, hashToken };

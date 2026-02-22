/**
 * utils/mfa.js
 * TOTP-based Multi-Factor Authentication using speakeasy.
 * Compatible with Google Authenticator, Authy, and any TOTP app.
 */
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
require('dotenv').config();

const APP_NAME = process.env.MFA_APP_NAME || 'InterVision_Secure_Auth_System';

/**
 * Generate a new TOTP secret for a user.
 * Returns { secret (base32), otpauth_url }
 */
function generateSecret(userEmail) {
    const secret = speakeasy.generateSecret({
        name: `${APP_NAME} (${userEmail})`,
        issuer: APP_NAME,
        length: 20,
    });
    return {
        secret: secret.base32,
        otpauth_url: secret.otpauth_url,
    };
}

/**
 * Generate a QR code data URL from an otpauth URL.
 * The user scans this with their authenticator app.
 */
async function generateQRCode(otpauth_url) {
    return QRCode.toDataURL(otpauth_url);
}

/**
 * Verify a TOTP token against a stored secret.
 * Window of 1 = allows 30s clock drift in each direction.
 */
function verifyToken(secret, token) {
    if (!secret || !token) return false;
    return speakeasy.totp.verify({
        secret,
        encoding: 'base32',
        token: String(token).trim(),
        window: 1,
    });
}

module.exports = { generateSecret, generateQRCode, verifyToken };

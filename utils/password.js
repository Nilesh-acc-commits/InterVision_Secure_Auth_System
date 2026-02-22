/**
 * utils/password.js
 * Secure password hashing and verification using bcrypt
 * Enforces strong password policy before hashing
 */
const bcrypt = require('bcryptjs');

const SALT_ROUNDS = 10; // 10 rounds = OWASP minimum, ~1s in pure-JS bcryptjs

/**
 * Password policy rules.
 * Returns { valid: bool, errors: string[] }
 */
function validatePasswordPolicy(password) {
    const errors = [];
    if (!password || typeof password !== 'string') {
        return { valid: false, errors: ['Password is required.'] };
    }
    if (password.length < 10) errors.push('Must be at least 10 characters long.');
    if (!/[A-Z]/.test(password)) errors.push('Must contain at least one uppercase letter.');
    if (!/[a-z]/.test(password)) errors.push('Must contain at least one lowercase letter.');
    if (!/[0-9]/.test(password)) errors.push('Must contain at least one digit.');
    if (!/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password))
        errors.push('Must contain at least one special character.');
    if (/\s/.test(password)) errors.push('Must not contain spaces.');

    return { valid: errors.length === 0, errors };
}

/**
 * Hash a plaintext password.
 */
async function hashPassword(plaintext) {
    return bcrypt.hash(plaintext, SALT_ROUNDS);
}

/**
 * Compare plaintext against a stored hash.
 */
async function verifyPassword(plaintext, hash) {
    return bcrypt.compare(plaintext, hash);
}

module.exports = { validatePasswordPolicy, hashPassword, verifyPassword };

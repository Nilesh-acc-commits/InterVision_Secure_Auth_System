/**
 * models/user.js
 * User model — CRUD operations using sql.js helpers.
 */
const { sqlRun, sqlGet, sqlAll } = require('../db/database');

function findByEmail(email) {
    return sqlGet('SELECT * FROM users WHERE LOWER(email) = LOWER(?)', [email]);
}

function findByUsername(username) {
    return sqlGet('SELECT * FROM users WHERE LOWER(username) = LOWER(?)', [username]);
}

function findById(id) {
    return sqlGet('SELECT * FROM users WHERE id = ?', [id]);
}

function createUser({ id, email, username, password }) {
    const now = Math.floor(Date.now() / 1000);
    sqlRun(
        'INSERT INTO users (id, email, username, password, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
        [id, email.toLowerCase(), username, password, now, now]
    );
    return findById(id);
}

function enableMFA(userId, secret) {
    const now = Math.floor(Date.now() / 1000);
    sqlRun('UPDATE users SET mfa_secret = ?, mfa_enabled = 1, updated_at = ? WHERE id = ?', [secret, now, userId]);
}

function disableMFA(userId) {
    const now = Math.floor(Date.now() / 1000);
    sqlRun('UPDATE users SET mfa_secret = NULL, mfa_enabled = 0, updated_at = ? WHERE id = ?', [now, userId]);
}

function setMfaEnabled(userId, enabled) {
    sqlRun('UPDATE users SET mfa_enabled = ? WHERE id = ?', [enabled ? 1 : 0, userId]);
}

function incrementFailedLogins(userId) {
    sqlRun('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?', [userId]);
}

function lockAccount(userId, until) {
    sqlRun('UPDATE users SET locked_until = ? WHERE id = ?', [until, userId]);
}

function resetLoginAttempts(userId) {
    sqlRun('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?', [userId]);
}

module.exports = {
    findByEmail,
    findByUsername,
    findById,
    createUser,
    enableMFA,
    disableMFA,
    setMfaEnabled,
    incrementFailedLogins,
    lockAccount,
    resetLoginAttempts,
};

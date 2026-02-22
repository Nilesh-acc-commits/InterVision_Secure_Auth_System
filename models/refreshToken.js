/**
 * models/refreshToken.js
 * Refresh token model using sql.js helpers.
 */
const { sqlRun, sqlGet } = require('../db/database');

function storeToken({ id, userId, tokenHash, expiresAt }) {
    const now = Math.floor(Date.now() / 1000);
    sqlRun(
        'INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
        [id, userId, tokenHash, expiresAt, now]
    );
}

function findByHash(tokenHash) {
    return sqlGet('SELECT * FROM refresh_tokens WHERE token_hash = ?', [tokenHash]);
}

function deleteByHash(tokenHash) {
    sqlRun('DELETE FROM refresh_tokens WHERE token_hash = ?', [tokenHash]);
}

function deleteAllForUser(userId) {
    sqlRun('DELETE FROM refresh_tokens WHERE user_id = ?', [userId]);
}

function deleteExpired() {
    const now = Math.floor(Date.now() / 1000);
    sqlRun('DELETE FROM refresh_tokens WHERE expires_at < ?', [now]);
}

module.exports = { storeToken, findByHash, deleteByHash, deleteAllForUser, deleteExpired };

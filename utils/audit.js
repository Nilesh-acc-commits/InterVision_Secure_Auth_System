/**
 * utils/audit.js
 * Audit logging helper using sql.js helpers.
 */
const { sqlRun } = require('../db/database');

function audit({ userId = null, event, ip = null, metadata = null }) {
    try {
        const now = Math.floor(Date.now() / 1000);
        sqlRun(
            'INSERT INTO audit_log (user_id, event, ip, metadata, created_at) VALUES (?, ?, ?, ?, ?)',
            [userId, event, ip, metadata ? JSON.stringify(metadata) : null, now]
        );
    } catch (_) {
        // Never let audit logging crash the app
    }
}

module.exports = { audit };

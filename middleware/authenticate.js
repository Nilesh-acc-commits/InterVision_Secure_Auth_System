/**
 * middleware/authenticate.js
 * Middleware to protect routes. Reads JWT from Authorization header.
 * Format: Authorization: Bearer <token>
 */
const { verifyAccessToken } = require('../utils/jwt');

function authenticate(req, res, next) {
    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Missing or malformed Authorization header.' });
    }

    const token = authHeader.slice(7);
    try {
        const payload = verifyAccessToken(token);
        req.user = payload; // { userId, email, username, iat, exp }
        next();
    } catch (err) {
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ error: 'Access token expired. Use /api/auth/refresh.' });
        }
        return res.status(401).json({ error: 'Invalid access token.' });
    }
}

module.exports = { authenticate };

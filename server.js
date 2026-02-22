/**
 * server.js
 * InterVision_Secure_Auth_System
 * Entry point — Express app setup and route mounting.
 */
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const morgan = require('morgan');

const path = require('path');

const { initDb } = require('./db/database');
const { generalLimiter } = require('./middleware/rateLimiter');
const authRoutes = require('./routes/auth');

const app = express();

// ── Security headers (OWASP recommended) ──────────────────────────
app.use(
    helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                scriptSrc: ["'self'"],          // app.js served from /public
                styleSrc: ["'self'", 'https://fonts.googleapis.com'],
                fontSrc: ["'self'", 'https://fonts.gstatic.com'],
                imgSrc: ["'self'", 'data:'], // allow QR code data: URIs
                connectSrc: ["'self'"],
                objectSrc: ["'none'"],
                upgradeInsecureRequests: [],
            },
        },
        crossOriginEmbedderPolicy: false, // let fonts load cross-origin
    })
);

// ── Request logging ───────────────────────────────────────────────
if (process.env.NODE_ENV !== 'test') {
    app.use(morgan('combined'));
}

// ── Body parsing ──────────────────────────────────────────────────
app.use(express.json({ limit: '10kb' }));

// ── Trust proxy (for rate limiter IP detection behind load balancers)
app.set('trust proxy', 1);

// ── General rate limiter ──────────────────────────────────────────
app.use(generalLimiter);

// ── Static frontend ───────────────────────────────────────────────
app.use(express.static(path.join(__dirname, 'public')));

// ── Routes ────────────────────────────────────────────────────────
app.use('/api/auth', authRoutes);

// ── Health check ──────────────────────────────────────────────────
app.get('/health', (req, res) => {
    res.json({ status: 'ok', service: 'InterVision_Secure_Auth_System', timestamp: new Date().toISOString() });
});

// ── 404 handler ───────────────────────────────────────────────────
app.use((req, res) => {
    res.status(404).json({ error: 'Route not found.' });
});

// ── Global error handler ──────────────────────────────────────────
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
    console.error('[Unhandled Error]', err);
    res.status(500).json({ error: 'Internal server error.' });
});

// ── Async bootstrap ───────────────────────────────────────────────
async function bootstrap() {
    await initDb(); // sql.js WASM must be initialised before any DB operations
    const PORT = process.env.PORT || 3000;
    app.listen(PORT, () => {
        console.log(`
╔══════════════════════════════════════════════════╗
║  InterVision_Secure_Auth_System                  ║
║  Listening on http://localhost:${PORT}              ║
║  Environment: ${(process.env.NODE_ENV || 'development').padEnd(34)}║
╚══════════════════════════════════════════════════╝
    `);
    });
}

if (require.main === module) {
    bootstrap().catch(console.error);
}

// Tests use getApp() which waits for DB init before returning the express app
let _ready;
function getApp() {
    if (!_ready) _ready = initDb().then(() => app);
    return _ready;
}

module.exports = { app, getApp };

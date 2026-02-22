# InterVision_Secure_Auth_System

A production-ready Node.js authentication API implementing **OWASP best practices**, **JWT session management**, **bcrypt password hashing**, and **TOTP-based Multi-Factor Authentication** (compatible with Google Authenticator & Authy).

---

## Features

| Feature | Implementation |
|---|---|
| Password hashing | bcrypt (12 rounds) |
| Session management | JWT access tokens (15m) + rotating refresh tokens (7d) |
| Multi-Factor Auth | TOTP via speakeasy — Google Authenticator / Authy compatible |
| Rate limiting | Per-endpoint limiters (login: 10/15min, MFA: 5/5min, register: 5/hr) |
| Account lockout | Auto-lock after 5 failed attempts for 15 minutes |
| Security headers | Helmet.js (HSTS, XSS, CSP, etc.) |
| Password policy | Min 10 chars, upper, lower, digit, special char |
| Audit logging | All events logged to SQLite audit_log table |
| Token storage | Refresh tokens stored as SHA-256 hashes in DB |

---

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Copy environment file (already done with defaults for dev)
cp .env.example .env

# 3. Start the server
npm start          # production
npm run dev        # development with hot-reload (nodemon)

# 4. Run tests
npm test
```

Server runs at: `http://localhost:3000`

---

## API Endpoints

### Authentication

| Method | Endpoint | Description | Auth |
|---|---|---|---|
| `POST` | `/api/auth/register` | Create a new account | — |
| `POST` | `/api/auth/login` | Login with email + password | — |
| `POST` | `/api/auth/refresh` | Get new access token | refresh token |
| `POST` | `/api/auth/logout` | Revoke session | ✅ Bearer |
| `GET` | `/api/auth/me` | Get current user info | ✅ Bearer |

### MFA

| Method | Endpoint | Description | Auth |
|---|---|---|---|
| `POST` | `/api/auth/mfa/setup` | Generate TOTP secret + QR code | ✅ Bearer |
| `POST` | `/api/auth/mfa/verify` | Activate MFA with first TOTP code | ✅ Bearer |
| `POST` | `/api/auth/mfa/validate` | Complete MFA login with TOTP code | preAuthToken |

---

## Authentication Flow

### Standard Login (no MFA)
```
POST /register  →  POST /login  →  Use accessToken  →  POST /refresh  →  POST /logout
```

### MFA Login Flow
```
POST /login
  → { mfaRequired: true, preAuthToken }
POST /mfa/validate { preAuthToken, token: "123456" }
  → { accessToken, refreshToken }
```

### MFA Setup Flow
```
POST /mfa/setup    (Bearer accessToken)
  → { secret, qrCode }   ← scan QR with authenticator app
POST /mfa/verify   { token: "123456" }
  → MFA activated
```

---

## Request / Response Examples

### Register
```json
POST /api/auth/register
{ "email": "user@example.com", "username": "alice", "password": "SecurePass123!" }

201 → { "message": "Account created successfully.", "user": { "id": "...", "email": "...", "username": "..." } }
```

### Login
```json
POST /api/auth/login
{ "email": "user@example.com", "password": "SecurePass123!" }

200 → { "accessToken": "eyJ...", "refreshToken": "eyJ...", "user": {...} }
```

### Refresh Token
```json
POST /api/auth/refresh
{ "refreshToken": "eyJ..." }

200 → { "accessToken": "eyJ...", "refreshToken": "eyJ..." }  // old token is rotated
```

---

## Password Policy

Passwords must:
- Be at least **10 characters** long
- Contain at least one **uppercase** letter
- Contain at least one **lowercase** letter
- Contain at least one **digit**
- Contain at least one **special character** (`!@#$%^&*...`)
- Not contain **spaces**

---

## Security Considerations & Attack Mitigations

### 1. Brute Force
- **Rate limiting** on login (10 req/15min), MFA (5 req/5min), register (5 req/hr)
- **Account lockout** after 5 failed password attempts (15-minute lock)
- Failed login attempts tracked per user in the database

### 2. Credential Stuffing / Timing Attacks
- Password check always calls `bcrypt.compare()` even for non-existent users (timing-safe)
- Response messages do not differentiate between "email not found" and "wrong password"

### 3. Token Theft / Replay Attacks
- Access tokens are **short-lived** (15 minutes)
- Refresh tokens are **rotated** on every use — old tokens are immediately invalidated
- Refresh tokens stored as **SHA-256 hashes** in DB — raw tokens never stored
- Logout explicitly revokes the refresh token

### 4. MFA / TOTP Security
- TOTP window of ±1 step (30s drift tolerance) — tight enough to prevent replay
- TOTP brute force protected by dedicated rate limiter (5 attempts/5min)
- Pre-auth tokens (`scope: mfa_pending`) cannot be used to access protected resources

### 5. Injection & XSS
- **Helmet.js** sets `Content-Security-Policy`, `X-XSS-Protection`, `Strict-Transport-Security`, etc.
- Request body size limited to **10KB** to prevent large payload DoS attacks
- SQLite queries use **parameterized statements** — no raw string interpolation

### 6. Sensitive Data Exposure
- Passwords are **never returned** in API responses
- MFA secrets are not logged
- Audit log captures events without sensitive field values

---

## Project Structure

```
InterVision_Secure_Auth_System/
├── server.js              # Express app entry point
├── routes/
│   └── auth.js            # All auth API routes
├── models/
│   ├── user.js            # User CRUD operations
│   └── refreshToken.js    # Token storage operations
├── middleware/
│   ├── authenticate.js    # JWT Bearer auth middleware
│   └── rateLimiter.js     # Per-endpoint rate limiters
├── utils/
│   ├── password.js        # bcrypt hashing + policy
│   ├── jwt.js             # JWT sign/verify
│   ├── mfa.js             # TOTP generation + verification
│   └── audit.js           # Security event logging
├── db/
│   └── database.js        # SQLite init + schema
└── tests/
    └── auth.test.js       # Full integration test suite
```

---

## Tech Stack

- **Runtime**: Node.js
- **Framework**: Express.js
- **Database**: SQLite (better-sqlite3)
- **Password Hashing**: bcrypt (12 rounds)
- **Tokens**: jsonwebtoken (HS256)
- **MFA**: speakeasy (TOTP) + qrcode
- **Rate Limiting**: express-rate-limit
- **Security Headers**: Helmet.js
- **Testing**: Jest + Supertest

---

## References

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [JWT Best Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [TOTP RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)
- [OWASP Rate Limiting](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)

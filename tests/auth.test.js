/**
 * tests/auth.test.js
 * Integration tests: registration, login, MFA, token refresh, logout, account lockout.
 * Uses sql.js in-memory DB via getApp().
 */
process.env.DB_PATH = ':memory:';
process.env.NODE_ENV = 'test';

const request = require('supertest');
const { getApp } = require('../server');

const BASE = '/api/auth';

let appInstance;
let accessToken;
let refreshToken;
let preAuthToken;
let mfaSecret;

const testUser = {
    email: 'test@intervision.dev',
    username: 'testuser',
    password: 'SecurePass123!',
};

beforeAll(async () => {
    appInstance = await getApp();
});

// ────────────────────────────────────────────────────────────────
// Registration
// ────────────────────────────────────────────────────────────────
describe('POST /register', () => {
    it('should register a new user successfully', async () => {
        const res = await request(appInstance).post(`${BASE}/register`).send(testUser);
        expect(res.status).toBe(201);
        expect(res.body.user.email).toBe(testUser.email);
        expect(res.body.user).not.toHaveProperty('password');
    });

    it('should reject duplicate email', async () => {
        const res = await request(appInstance).post(`${BASE}/register`).send(testUser);
        expect(res.status).toBe(409);
        expect(res.body.error).toMatch(/email already registered/i);
    });

    it('should reject weak password', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/register`)
            .send({ email: 'new@test.com', username: 'newuser', password: 'weak' });
        expect(res.status).toBe(400);
        expect(Array.isArray(res.body.details)).toBe(true);
    });

    it('should reject missing fields', async () => {
        const res = await request(appInstance).post(`${BASE}/register`).send({ email: 'x@x.com' });
        expect(res.status).toBe(400);
    });

    it('should reject invalid email format', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/register`)
            .send({ email: 'not-an-email', username: 'user2', password: 'SecurePass123!' });
        expect(res.status).toBe(400);
        expect(res.body.error).toMatch(/invalid email/i);
    });
});

// ────────────────────────────────────────────────────────────────
// Login (no MFA)
// ────────────────────────────────────────────────────────────────
describe('POST /login', () => {
    it('should login successfully and return tokens', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: testUser.email, password: testUser.password });
        expect(res.status).toBe(200);
        expect(res.body.accessToken).toBeDefined();
        expect(res.body.refreshToken).toBeDefined();
        expect(res.body.mfaRequired).toBeFalsy();
        accessToken = res.body.accessToken;
        refreshToken = res.body.refreshToken;
    });

    it('should reject wrong password', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: testUser.email, password: 'WrongPass999!' });
        expect(res.status).toBe(401);
    });

    it('should reject non-existent user', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: 'nobody@nowhere.com', password: 'SomePass123!' });
        expect(res.status).toBe(401);
    });

    it('should reject missing credentials', async () => {
        const res = await request(appInstance).post(`${BASE}/login`).send({ email: testUser.email });
        expect(res.status).toBe(400);
    });
});

// ────────────────────────────────────────────────────────────────
// Protected route /me
// ────────────────────────────────────────────────────────────────
describe('GET /me', () => {
    it('should return user info with valid access token', async () => {
        const res = await request(appInstance)
            .get(`${BASE}/me`)
            .set('Authorization', `Bearer ${accessToken}`);
        expect(res.status).toBe(200);
        expect(res.body.email).toBe(testUser.email);
        expect(res.body).not.toHaveProperty('password');
    });

    it('should reject request without token', async () => {
        const res = await request(appInstance).get(`${BASE}/me`);
        expect(res.status).toBe(401);
    });

    it('should reject invalid token', async () => {
        const res = await request(appInstance)
            .get(`${BASE}/me`)
            .set('Authorization', 'Bearer invalidtoken123');
        expect(res.status).toBe(401);
    });
});

// ────────────────────────────────────────────────────────────────
// MFA Setup and Activation
// ────────────────────────────────────────────────────────────────
describe('MFA Setup Flow', () => {
    it('should initiate MFA setup and return QR code', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/mfa/setup`)
            .set('Authorization', `Bearer ${accessToken}`);
        expect(res.status).toBe(200);
        expect(res.body.secret).toBeDefined();
        expect(res.body.qrCode).toMatch(/^data:image\/png;base64,/);
        mfaSecret = res.body.secret;
    });

    it('should reject MFA verify with invalid TOTP code', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/mfa/verify`)
            .set('Authorization', `Bearer ${accessToken}`)
            .send({ token: '000000' });
        expect(res.status).toBe(401);
        expect(res.body.error).toMatch(/invalid or expired/i);
    });

    it('should verify and activate MFA with correct TOTP token', async () => {
        const speakeasy = require('speakeasy');
        const validToken = speakeasy.totp({ secret: mfaSecret, encoding: 'base32' });
        const res = await request(appInstance)
            .post(`${BASE}/mfa/verify`)
            .set('Authorization', `Bearer ${accessToken}`)
            .send({ token: validToken });
        expect(res.status).toBe(200);
        expect(res.body.message).toMatch(/successfully enabled/i);
    });
});

// ────────────────────────────────────────────────────────────────
// Login with MFA
// ────────────────────────────────────────────────────────────────
describe('Login with MFA', () => {
    it('should return mfaRequired and preAuthToken after password check', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: testUser.email, password: testUser.password });
        expect(res.status).toBe(200);
        expect(res.body.mfaRequired).toBe(true);
        expect(res.body.preAuthToken).toBeDefined();
        preAuthToken = res.body.preAuthToken;
    });

    it('should reject mfa/validate with wrong TOTP code', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/mfa/validate`)
            .send({ preAuthToken, token: '000000' });
        expect(res.status).toBe(401);
    });

    it('should complete MFA login with correct TOTP code and return tokens', async () => {
        const speakeasy = require('speakeasy');
        const validToken = speakeasy.totp({ secret: mfaSecret, encoding: 'base32' });
        const res = await request(appInstance)
            .post(`${BASE}/mfa/validate`)
            .send({ preAuthToken, token: validToken });
        expect(res.status).toBe(200);
        expect(res.body.accessToken).toBeDefined();
        expect(res.body.refreshToken).toBeDefined();
        accessToken = res.body.accessToken;
        refreshToken = res.body.refreshToken;
    });
});

// ────────────────────────────────────────────────────────────────
// Token Refresh & Logout
// ────────────────────────────────────────────────────────────────
describe('Token Refresh', () => {
    it('should return a new access token when given a valid refresh token', async () => {
        const res = await request(appInstance).post(`${BASE}/refresh`).send({ refreshToken });
        expect(res.status).toBe(200);
        expect(res.body.accessToken).toBeDefined();
        expect(res.body.refreshToken).toBeDefined();
        accessToken = res.body.accessToken;
        refreshToken = res.body.refreshToken;
    });

    it('should reject an invalid refresh token', async () => {
        const res = await request(appInstance).post(`${BASE}/refresh`).send({ refreshToken: 'invalid.token.here' });
        expect(res.status).toBe(401);
    });
});

describe('POST /logout', () => {
    it('should logout and revoke token', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/logout`)
            .set('Authorization', `Bearer ${accessToken}`)
            .send({ refreshToken });
        expect(res.status).toBe(200);
        expect(res.body.message).toMatch(/logged out/i);
    });

    it('should reject refresh token after logout', async () => {
        const res = await request(appInstance).post(`${BASE}/refresh`).send({ refreshToken });
        expect(res.status).toBe(401);
    });
});

// ────────────────────────────────────────────────────────────────
// Account Lockout
// ────────────────────────────────────────────────────────────────
describe('Security: Account Lockout', () => {
    const secUser = {
        email: 'locktest@intervision.dev',
        username: 'locktest',
        password: 'SecurePass123!',
    };

    beforeAll(async () => {
        await request(appInstance).post(`${BASE}/register`).send(secUser);
    });

    it('should lock account after 5 consecutive failed logins', async () => {
        for (let i = 0; i < 5; i++) {
            await request(appInstance)
                .post(`${BASE}/login`)
                .send({ email: secUser.email, password: 'WrongPass999!' });
        }
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: secUser.email, password: 'WrongPass999!' });
        expect(res.status).toBe(423);
        expect(res.body.error).toMatch(/locked/i);
    });

    it('should also reject correct password when account is locked', async () => {
        const res = await request(appInstance)
            .post(`${BASE}/login`)
            .send({ email: secUser.email, password: secUser.password });
        expect(res.status).toBe(423);
    });
});

/**
 * db/database.js
 * SQLite database initialization and schema setup using sql.js (pure WebAssembly).
 * No native build tools (Visual Studio / node-gyp) required.
 *
 * sql.js API mirrors the better-sqlite3 API (prepare/run/get/all) closely.
 * Data is persisted to disk using Node.js fs after each write in non-test mode.
 */
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const DB_PATH = process.env.DB_PATH || './db/intervision.db';
const IS_MEMORY = DB_PATH === ':memory:';

let db = null;
let SQL = null;

/**
 * Initialise sql.js synchronously (WASM loads once; subsequent calls reuse cached instance).
 * Must be called with `await` before anything else accesses the DB.
 */
async function initDb() {
  if (db) return db;

  const initSqlJs = require('sql.js');
  SQL = await initSqlJs();

  let fileBuffer = null;
  if (!IS_MEMORY) {
    const resolvedPath = path.resolve(DB_PATH);
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    if (fs.existsSync(resolvedPath)) {
      fileBuffer = fs.readFileSync(resolvedPath);
    }
  }

  db = fileBuffer ? new SQL.Database(fileBuffer) : new SQL.Database();
  initializeSchema();
  return db;
}

function getDb() {
  if (!db) {
    throw new Error('Database not initialised. Call await initDb() first (in server startup).');
  }
  return db;
}

/**
 * Persist in-memory DB to disk (call after every write in non-test / non-memory mode).
 */
function persist() {
  if (IS_MEMORY || !db) return;
  const resolvedPath = path.resolve(DB_PATH);
  const data = db.export();
  fs.writeFileSync(resolvedPath, Buffer.from(data));
}

function initializeSchema() {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id          TEXT PRIMARY KEY,
      email       TEXT UNIQUE NOT NULL,
      username    TEXT UNIQUE NOT NULL,
      password    TEXT NOT NULL,
      mfa_secret  TEXT DEFAULT NULL,
      mfa_enabled INTEGER DEFAULT 0,
      failed_logins INTEGER DEFAULT 0,
      locked_until INTEGER DEFAULT NULL,
      created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      updated_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id         TEXT PRIMARY KEY,
      user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    TEXT REFERENCES users(id) ON DELETE SET NULL,
      event      TEXT NOT NULL,
      ip         TEXT,
      metadata   TEXT,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );
  `);
}

/**
 * Thin synchronous query helpers that mimic better-sqlite3's API surface.
 * sql.js uses a different exec/prepare model; we wrap it here.
 */

function sqlRun(sql, params = []) {
  db.run(sql, params);
  persist();
}

function sqlGet(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  if (stmt.step()) {
    const row = stmt.getAsObject();
    stmt.free();
    return row;
  }
  stmt.free();
  return null;
}

function sqlAll(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

module.exports = { initDb, getDb, sqlRun, sqlGet, sqlAll };

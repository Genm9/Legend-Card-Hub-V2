'use strict';
const { DatabaseSync } = require('node:sqlite'); // built into Node >= 22.13, no native build needed

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash     TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  ip          TEXT,
  user_agent  TEXT
);
CREATE TABLE IF NOT EXISTS login_attempts (
  key          TEXT PRIMARY KEY,
  failures     INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cards (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  seller_id   INTEGER NOT NULL REFERENCES users(id),
  buyer_id    INTEGER REFERENCES users(id),
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price_cents INTEGER NOT NULL CHECK (price_cents BETWEEN 1 AND 100000000),
  image       TEXT NOT NULL DEFAULT 'pokemon-card.jpg',
  status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','sold','removed')),
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  card_id     INTEGER NOT NULL REFERENCES cards(id),
  buyer_id    INTEGER NOT NULL REFERENCES users(id),
  price_cents INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS payment_methods (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token      TEXT NOT NULL,
  brand      TEXT NOT NULL,
  last4      TEXT NOT NULL CHECK (length(last4) = 4),
  exp_month  INTEGER NOT NULL,
  exp_year   INTEGER NOT NULL,
  holder     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS payments (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  card_id     INTEGER NOT NULL REFERENCES cards(id),
  amount_cents INTEGER NOT NULL,
  brand       TEXT NOT NULL,
  last4       TEXT NOT NULL CHECK (length(last4) = 4),
  status      TEXT NOT NULL CHECK (status IN ('paid','declined')),
  reference   TEXT,
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auctions (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  seller_id         INTEGER NOT NULL REFERENCES users(id),
  card_name         TEXT NOT NULL,
  description       TEXT NOT NULL DEFAULT '',
  image             TEXT NOT NULL DEFAULT 'pokemon-card.jpg',
  start_cents       INTEGER NOT NULL CHECK (start_cents BETWEEN 1 AND 100000000),
  current_cents     INTEGER,
  highest_bidder_id INTEGER REFERENCES users(id),
  ends_at           INTEGER NOT NULL,
  created_at        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bids (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  auction_id   INTEGER NOT NULL REFERENCES auctions(id),
  user_id      INTEGER NOT NULL REFERENCES users(id),
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  created_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  ts       INTEGER NOT NULL,
  user_id  INTEGER,
  username TEXT,
  event    TEXT NOT NULL,
  detail   TEXT,
  ip       TEXT
);
CREATE INDEX IF NOT EXISTS idx_cards_status   ON cards(status);
CREATE INDEX IF NOT EXISTS idx_bids_auction   ON bids(auction_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user  ON sessions(user_id);
`;

/** Thin wrapper giving node:sqlite the small API the app uses (prepare/exec/transaction/close). */
function openDb(file) {
  const raw = new DatabaseSync(file);
  raw.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
  raw.exec(SCHEMA);
  return {
    exec: (sql) => raw.exec(sql),
    prepare: (sql) => raw.prepare(sql),
    close: () => raw.close(),
    transaction: (fn) => (...args) => {
      raw.exec('BEGIN IMMEDIATE');
      try { const r = fn(...args); raw.exec('COMMIT'); return r; }
      catch (e) { raw.exec('ROLLBACK'); throw e; }
    }
  };
}

module.exports = { openDb };

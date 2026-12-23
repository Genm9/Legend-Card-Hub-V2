'use strict';
const crypto = require('crypto');
const { promisify } = require('util');
const { CONTROL_CHARS } = require('./validate');

const scrypt = promisify(crypto.scrypt);
const PARAMS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

/* ---------- Password hashing (scrypt, per-user random salt) ---------- */
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(pw, salt, 64, PARAMS);
  return ['scrypt', PARAMS.N, PARAMS.r, PARAMS.p, salt.toString('base64'), hash.toString('base64')].join('$');
}

async function verifyPassword(pw, stored) {
  try {
    const [alg, N, r, p, s, h] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const expected = Buffer.from(h, 'base64');
    const got = await scrypt(pw, Buffer.from(s, 'base64'), expected.length,
      { N: +N, r: +r, p: +p, maxmem: PARAMS.maxmem });
    return got.length === expected.length && crypto.timingSafeEqual(got, expected);
  } catch {
    return false;
  }
}

// Used for unknown usernames so "user not found" costs the same time as "wrong password".
let dummyHash;
async function dummyVerify(pw) {
  dummyHash = dummyHash || (await hashPassword(crypto.randomBytes(16).toString('hex')));
  await verifyPassword(pw, dummyHash);
  return false;
}

/* ---------- Sessions (opaque random token, only its SHA-256 is stored) ---------- */
const IDLE_MS = 30 * 60 * 1000;      // 30 min inactivity
const ABSOLUTE_MS = 8 * 60 * 60 * 1000; // 8 h maximum lifetime
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function createSessions(db, config) {
  const cookieName = config.cookieSecure ? '__Host-sid' : 'sid';
  const cookieOpts = {
    httpOnly: true,
    sameSite: 'strict',
    secure: config.cookieSecure,
    path: '/',
    maxAge: ABSOLUTE_MS
  };

  function create(res, req, userId) {
    const token = crypto.randomBytes(32).toString('base64url');
    const csrf = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    db.prepare(`INSERT INTO sessions (id_hash,user_id,csrf_token,created_at,last_seen,expires_at,ip,user_agent)
                VALUES (?,?,?,?,?,?,?,?)`)
      .run(sha256(token), userId, csrf, now, now, now + ABSOLUTE_MS, req.ip || '', String(req.get('user-agent') || '').slice(0, 200));
    res.cookie(cookieName, token, cookieOpts);
    return { csrf };
  }

  function destroy(req, res) {
    const token = parseCookies(req.headers.cookie)[cookieName];
    if (token) db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(sha256(token));
    if (res) res.clearCookie(cookieName, { ...cookieOpts, maxAge: undefined });
  }

  /** Express middleware: attaches req.user / req.session when the cookie is valid. */
  function load(req, _res, next) {
    req.user = null;
    req.session = null;
    const token = parseCookies(req.headers.cookie)[cookieName];
    if (!token || token.length > 100) return next();
    const row = db.prepare(`SELECT s.id_hash, s.csrf_token, s.last_seen, s.expires_at, s.created_at AS session_created,
                                   u.id, u.username, u.email, u.role, u.created_at
                            FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?`).get(sha256(token));
    if (!row) return next();
    const now = Date.now();
    if (row.expires_at <= now || now - row.last_seen > IDLE_MS) {
      db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(row.id_hash);
      return next();
    }
    if (now - row.last_seen > 60 * 1000) {
      db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?').run(now, row.id_hash);
    }
    req.user = { id: row.id, username: row.username, email: row.email, role: row.role, createdAt: row.created_at };
    req.session = { idHash: row.id_hash, csrf: row.csrf_token, createdAt: row.session_created };
    next();
  }

  function destroyAllForUser(userId, exceptIdHash) {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?').run(userId, exceptIdHash || '');
  }

  function purgeExpired() {
    const now = Date.now();
    db.prepare('DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?').run(now, now - IDLE_MS);
  }

  return { create, destroy, load, destroyAllForUser, purgeExpired, cookieName };
}

/* ---------- Guards ---------- */
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Please log in first.' });
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Please log in first.' });
    if (req.user.role !== role) return res.status(403).json({ error: 'You do not have permission to do that.' });
    next();
  };
}

/**
 * CSRF defence in depth for state-changing API calls:
 *  1. SameSite=Strict session cookie
 *  2. Origin header (when sent by the browser) must match this host
 *  3. Body must be application/json (cross-site forms cannot send it without a CORS pre-flight)
 *  4. Logged-in users must echo the per-session CSRF token in X-CSRF-Token
 */
function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  if (origin && origin !== `${req.protocol}://${req.get('host')}`) {
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  if (!req.is('application/json')) {
    return res.status(415).json({ error: 'Content-Type must be application/json.' });
  }
  if (req.session) {
    const sent = req.get('x-csrf-token');
    if (!sent || !safeEqual(sent, req.session.csrf)) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    }
  }
  next();
}

/* ---------- Audit log (security events; control chars stripped to stop log forging) ---------- */
function makeAudit(db) {
  const stmt = db.prepare('INSERT INTO audit_log (ts,user_id,username,event,detail,ip) VALUES (?,?,?,?,?,?)');
  return function audit(req, event, detail = '', user = null) {
    const u = user || (req && req.user) || null;
    stmt.run(Date.now(), u ? u.id : null, u ? u.username : null, event,
      String(detail).replace(CONTROL_CHARS, ' ').slice(0, 200), (req && req.ip) || '');
  };
}

module.exports = {
  hashPassword, verifyPassword, dummyVerify, createSessions,
  requireAuth, requireRole, csrfProtection, makeAudit, safeEqual
};

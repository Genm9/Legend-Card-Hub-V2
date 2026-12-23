'use strict';
// Server-side input validation (allow-list approach). Every value coming from
// the client is treated as untrusted and checked here before it touches the DB.

const USERNAME_RE = /^[A-Za-z0-9_]{3,20}$/;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/g;

const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'password123', '123456', '12345678', '123456789', '1234567890',
  'qwerty', 'qwerty123', 'abc123', 'letmein', 'iloveyou', 'admin', 'welcome', 'monkey',
  'dragon', 'pokemon', 'pikachu', 'charizard', 'trainer', 'passw0rd', '11111111', 'football'
]);

function cleanText(v, min, max) {
  if (typeof v !== 'string') return null;
  const s = v.replace(CONTROL_CHARS, ' ').trim();
  if (s.length < min || s.length > max) return null;
  return s;
}

function validUsername(v) {
  return typeof v === 'string' && USERNAME_RE.test(v) ? v : null;
}

function validEmail(v) {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  return s.length <= 254 && EMAIL_RE.test(s) ? s : null;
}

/** Returns an error string, or null when the password is acceptable. */
function passwordProblem(pw, username) {
  if (typeof pw !== 'string') return 'Password is required.';
  if (pw.length < 10) return 'Password must be at least 10 characters.';
  if (pw.length > 128) return 'Password must be at most 128 characters.';
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  if (classes < 3) return 'Use at least 3 of: lowercase, uppercase, digits, symbols.';
  const lower = pw.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) return 'That password is too common.';
  if (username && lower.includes(String(username).toLowerCase())) return 'Password must not contain your username.';
  return null;
}

/** "12.34" -> 1234 (integer cents). Accepts strings/numbers with max 2 decimals. */
function parseMoney(v, { min = 1, max = 100000000 } = {}) {
  if (typeof v !== 'number' && typeof v !== 'string') return null;
  const s = String(v).trim();
  if (!/^\d{1,7}(\.\d{1,2})?$/.test(s)) return null;
  const [i, f = ''] = s.split('.');
  const cents = parseInt(i, 10) * 100 + parseInt((f + '00').slice(0, 2), 10);
  return cents >= min && cents <= max ? cents : null;
}

function parseId(v) {
  const s = String(v);
  if (!/^\d{1,10}$/.test(s)) return null;
  const n = parseInt(s, 10);
  return n > 0 ? n : null;
}

/** Escape LIKE wildcards so user text is matched literally. */
function likeEscape(s) {
  return s.replace(/[\\%_]/g, (c) => '\\' + c);
}

module.exports = { cleanText, validUsername, validEmail, passwordProblem, parseMoney, parseId, likeEscape, CONTROL_CHARS };

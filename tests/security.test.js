'use strict';
/* Automated security tests for Legend Card Hub.  Run with:  npm test
 * Each test name starts with an ID (T01...) that is referenced in docs/security-design.md */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { createApp } = require('../src/app');

const ADMIN_PW = 'Admin-Pass-12345!';
const GOOD_PW = 'Str0ng-Passw0rd!';
let app, server, base, db;

/** Tiny HTTP client with a cookie jar and automatic CSRF header. */
function client() {
  const jar = {};
  const c = { csrf: null, jar };
  c.req = async (method, url, body, extra = {}) => {
    const headers = { ...(extra.headers || {}) };
    const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie) headers.cookie = cookie;
    if (method !== 'GET') {
      if (!('Content-Type' in headers) && extra.contentType !== null) headers['Content-Type'] = extra.contentType || 'application/json';
      if (c.csrf && !extra.noCsrf) headers['X-CSRF-Token'] = c.csrf;
    }
    const res = await fetch(base + url, { method, headers, body: method === 'GET' ? undefined : (extra.raw ?? JSON.stringify(body || {})) });
    for (const sc of res.headers.getSetCookie()) {
      const [kv] = sc.split(';'); const i = kv.indexOf('=');
      const k = kv.slice(0, i), v = kv.slice(i + 1);
      if (/max-age=0|expires=thu, 01 jan 1970/i.test(sc) || v === '') delete jar[k]; else jar[k] = v;
    }
    let json = null; const text = await res.text(); try { json = JSON.parse(text); } catch { /* not json */ }
    if (json && json.user && json.user.csrfToken) c.csrf = json.user.csrfToken;
    return { status: res.status, headers: res.headers, json, text };
  };
  c.get = (u, e) => c.req('GET', u, null, e);
  c.post = (u, b, e) => c.req('POST', u, b, e);
  c.del = (u, e) => c.req('DELETE', u, {}, e);
  return c;
}

const YEAR = new Date().getFullYear() + 2;
const goodCard = (over = {}) => ({ name: 'Ash Ketchum', number: '4242 4242 4242 4242', expMonth: 12, expYear: YEAR, cvv: '123', ...over });
const PAY = { card: goodCard() };
let uid = 0;
async function newUser(name) {
  const c = client();
  const username = `${name}${++uid}`;
  const r = await c.post('/api/auth/register', { username, email: `${username}@example.com`, password: GOOD_PW });
  assert.equal(r.status, 201, r.text);
  c.username = username;
  return c;
}
async function adminClient() {
  const c = client();
  const r = await c.post('/api/auth/login', { identifier: 'admin', password: ADMIN_PW });
  assert.equal(r.status, 200, r.text);
  return c;
}

test.before(async () => {
  app = await createApp({ dbPath: ':memory:', adminPassword: ADMIN_PW, authLimit: 1000, apiLimit: 100000, bidLimit: 1000, payLimit: 1000, quiet: true });
  db = app.locals.db;
  server = app.listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.close(); app.locals.close(); });

/* ------------------------------------------------------------------ */
test('T01 passwords are stored as salted scrypt hashes, never plain text', async () => {
  const u = await newUser('hashcheck');
  const row = db.prepare('SELECT password_hash FROM users WHERE username = ?').get(u.username);
  assert.match(row.password_hash, /^scrypt\$32768\$8\$1\$/);
  assert.ok(!row.password_hash.includes(GOOD_PW));
  const u2 = await newUser('hashcheck');          // same password, different salt => different hash
  const row2 = db.prepare('SELECT password_hash FROM users WHERE username = ?').get(u2.username);
  assert.notEqual(row.password_hash, row2.password_hash);
});

test('T02 weak / common / short passwords are rejected at registration', async () => {
  for (const pw of ['short1A!', 'alllowercaseletters', 'Password123', '1234567890', 'nodigitsORsymbolsAAA']) {
    const c = client();
    const r = await c.post('/api/auth/register', { username: 'weak' + ++uid, email: `w${uid}@example.com`, password: pw });
    assert.equal(r.status, 400, `accepted weak password ${pw}`);
  }
});

test('T03 registration input validation (bad usernames, emails, types)', async () => {
  const bad = [
    { username: "admin' --", email: 'a@example.com', password: GOOD_PW },
    { username: '<script>alert(1)</script>', email: 'b@example.com', password: GOOD_PW },
    { username: 'ab', email: 'c@example.com', password: GOOD_PW },
    { username: 'validname', email: 'not-an-email', password: GOOD_PW },
    { username: { $ne: 1 }, email: 'd@example.com', password: GOOD_PW },
    { username: 'validname2', email: 'e@example.com', password: ['array'] }
  ];
  for (const b of bad) assert.equal((await client().post('/api/auth/register', b)).status, 400, JSON.stringify(b));
  const u = await newUser('dup');
  const r = await client().post('/api/auth/register', { username: u.username.toUpperCase(), email: 'other@example.com', password: GOOD_PW });
  assert.equal(r.status, 409, 'usernames are case-insensitive unique');
});

test('T04 SQL injection in login does not bypass authentication', async () => {
  for (const ident of ["' OR '1'='1", "admin'--", "admin' OR 1=1 --", '" OR ""="']) {
    const r = await client().post('/api/auth/login', { identifier: ident, password: "' OR '1'='1" });
    assert.ok([400, 401].includes(r.status), `${ident} -> ${r.status}`);
    assert.ok(!r.json || !r.json.user);
  }
});

test('T05 SQL injection in market search is neutralised (parameterised queries)', async () => {
  const before = db.prepare('SELECT COUNT(*) n FROM cards').get().n;
  for (const q of ["x' OR '1'='1", "'; DROP TABLE cards;--", "' UNION SELECT id,password_hash,email,1,1,1,1 FROM users--"]) {
    const r = await client().get('/api/cards?q=' + encodeURIComponent(q));
    assert.equal(r.status, 200);
    assert.equal(r.json.cards.length, 0);
    assert.ok(!/scrypt\$/.test(r.text), 'no hashes leaked');
  }
  assert.equal(db.prepare('SELECT COUNT(*) n FROM cards').get().n, before);
  const wild = await client().get('/api/cards?q=' + encodeURIComponent('%'));   // wildcard treated literally
  assert.equal(wild.json.cards.length, 0);
});

test('T06 stored XSS payloads are kept as inert text; CSP blocks inline script', async () => {
  const u = await newUser('xss');
  const payload = '<img src=x onerror=alert(1)><script>alert(2)</script>';
  const r = await u.post('/api/cards', { name: payload, description: payload, price: '5.00' });
  assert.equal(r.status, 201);
  const list = await client().get('/api/cards?q=' + encodeURIComponent('<img'));
  assert.equal(list.headers.get('content-type').split(';')[0], 'application/json');
  assert.equal(list.json.cards[0].name, payload);
  const csp = list.headers.get('content-security-policy');
  assert.match(csp, /script-src 'self'/);
  assert.ok(!/unsafe-inline|unsafe-eval/.test(csp));
});

test('T07 front-end code has no dangerous sinks and no browser storage of secrets', () => {
  const dir = path.join(__dirname, '..', 'public', 'js');
  for (const f of fs.readdirSync(dir)) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    assert.ok(!/\beval\s*\(|document\.write|insertAdjacentHTML|new Function\(|localStorage|sessionStorage/.test(src), f);
    const inner = src.match(/\.innerHTML\s*=/g) || [];
    assert.ok(f === 'common.js' ? inner.length === 1 : inner.length === 0, `${f} innerHTML use`);
  }
  for (const f of fs.readdirSync(path.join(__dirname, '..', 'public')).filter((x) => x.endsWith('.html'))) {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/.test(html), `${f} has inline <script>`);
    assert.ok(!/\sstyle=|\son[a-z]+=/i.test(html), `${f} has inline style/handler`);
    assert.ok(!/https?:\/\/(?!www\.w3\.org)/.test(html), `${f} references an external origin`);
  }
});

test('T08 brute force: account locks after 5 failures, uniformly for real and fake users', async () => {
  const u = await newUser('victim');
  const c = client();
  for (let i = 0; i < 5; i++) assert.equal((await c.post('/api/auth/login', { identifier: u.username, password: 'wrong-' + i })).status, 401);
  const blocked = await c.post('/api/auth/login', { identifier: u.username, password: GOOD_PW });   // correct password, still locked
  assert.equal(blocked.status, 429);
  // non-existent account behaves identically (no user enumeration)
  const ghost = 'ghost' + Date.now();
  const msgs = [];
  for (let i = 0; i < 6; i++) { const r = await c.post('/api/auth/login', { identifier: ghost, password: 'nope' + i }); msgs.push(r.status); }
  assert.deepEqual(msgs, [401, 401, 401, 401, 401, 429]);
  const wrongPw = await client().post('/api/auth/login', { identifier: 'admin', password: 'x' });
  const noUser = await client().post('/api/auth/login', { identifier: 'nosuchuser999', password: 'x' });
  assert.equal(wrongPw.json.error, noUser.json.error, 'identical error text');
});

test('T09 endpoints require authentication', async () => {
  const c = client();
  assert.equal((await c.post('/api/cards', { name: 'abc', price: '1.00' })).status, 401);
  assert.equal((await c.get('/api/me/bids')).status, 401);
  assert.equal((await c.get('/api/me/listings')).status, 401);
  assert.equal((await c.post('/api/auctions/1/bid', { amount: '99' })).status, 401);
  assert.equal((await c.post('/api/cards/1/buy', PAY)).status, 401);
  assert.equal((await c.get('/api/me/payment-methods')).status, 401);
  assert.equal((await c.get('/api/me/payments')).status, 401);
  assert.equal((await c.post('/api/me/password', {})).status, 401);
});

test('T10 CSRF: missing/wrong token, foreign Origin and non-JSON bodies are refused', async () => {
  const u = await newUser('csrf');
  const body = { name: 'CSRF test', price: '2.00' };
  assert.equal((await u.post('/api/cards', body, { noCsrf: true })).status, 403);
  assert.equal((await u.post('/api/cards', body, { headers: { 'X-CSRF-Token': 'forged' }, noCsrf: true })).status, 403);
  assert.equal((await u.post('/api/cards', body, { headers: { Origin: 'http://evil.example' } })).status, 403);
  assert.equal((await u.post('/api/cards', null, { contentType: 'application/x-www-form-urlencoded', raw: 'name=a&price=1' })).status, 415);
  assert.equal((await u.post('/api/cards', body)).status, 201, 'legitimate request still works');
});

test('T11 IDOR: users cannot remove other users\' listings; admins can', async () => {
  const a = await newUser('owner'), b = await newUser('intruder');
  const id = (await a.post('/api/cards', { name: 'Owner card', price: '9.99' })).json.id;
  assert.equal((await b.del('/api/cards/' + id)).status, 403);
  assert.equal(db.prepare('SELECT status FROM cards WHERE id = ?').get(id).status, 'active');
  assert.equal((await a.del('/api/cards/' + id)).status, 200);
  const id2 = (await a.post('/api/cards', { name: 'Owner card 2', price: '9.99' })).json.id;
  assert.equal((await (await adminClient()).del('/api/cards/' + id2)).status, 200);
  assert.equal((await a.del('/api/cards/abc')).status, 400);
});

test('T12 RBAC: normal users cannot reach admin endpoints', async () => {
  const u = await newUser('plain');
  assert.equal((await u.get('/api/admin/audit')).status, 403);
  assert.equal((await u.post('/api/admin/auctions', { name: 'Evil', startPrice: '1', durationHours: 1 })).status, 403);
  assert.equal((await client().get('/api/admin/audit')).status, 401);
  const ad = await adminClient();
  assert.equal((await ad.get('/api/admin/audit')).status, 200);
});

test('T13 market logic: no self-purchase, no double purchase, listing limits', async () => {
  const s = await newUser('seller'), b1 = await newUser('buyer'), b2 = await newUser('buyer');
  const id = (await s.post('/api/cards', { name: 'Race card', price: '10.00' })).json.id;
  assert.equal((await s.post(`/api/cards/${id}/buy`, PAY)).status, 400);
  const results = await Promise.all([b1.post(`/api/cards/${id}/buy`, PAY), b2.post(`/api/cards/${id}/buy`, PAY)]);
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 409]);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM orders WHERE card_id = ?').get(id).n, 1);
  for (const price of ['-5', '0', '1e9', 'abc', '10.999', '99999999', '']) {
    assert.equal((await s.post('/api/cards', { name: 'Bad price', price })).status, 400, `price ${price}`);
  }
  assert.equal((await s.post('/api/cards', { name: 'x', price: '1' })).status, 400, 'name too short');
});

test('T14 auction logic is enforced on the server', async () => {
  const a = await newUser('bidA'), b = await newUser('bidB');
  const auc = (await a.get('/api/auctions')).json.auctions[0];
  const min = auc.currentCents == null ? auc.startCents : auc.currentCents + 100;
  for (const amount of ['-1', '0', 'NaN', '1e9', 'abc', '5.555', '99999999999', '', null, { x: 1 }, [5]]) {
    assert.equal((await a.post(`/api/auctions/${auc.id}/bid`, { amount })).status, 400, `amount ${JSON.stringify(amount)}`);
  }
  assert.equal((await a.post(`/api/auctions/${auc.id}/bid`, { amount: ((min - 1) / 100).toFixed(2) })).status, 400, 'below minimum');
  assert.equal((await a.post(`/api/auctions/${auc.id}/bid`, { amount: (min / 100).toFixed(2) })).status, 200);
  assert.equal((await a.post(`/api/auctions/${auc.id}/bid`, { amount: ((min + 500) / 100).toFixed(2) })).status, 400, 'cannot outbid yourself');
  assert.equal((await b.post(`/api/auctions/${auc.id}/bid`, { amount: (min / 100).toFixed(2) })).status, 400, 'must beat current bid');
  assert.equal((await b.post(`/api/auctions/${auc.id}/bid`, { amount: ((min + 100) / 100).toFixed(2) })).status, 200);
  db.prepare('UPDATE auctions SET ends_at = ? WHERE id = ?').run(Date.now() - 1000, auc.id);
  assert.equal((await a.post(`/api/auctions/${auc.id}/bid`, { amount: '99999' })).status, 400, 'ended auction');
  assert.equal((await a.post('/api/auctions/99999/bid', { amount: '10' })).status, 404);
  const mine = await b.get('/api/me/bids');
  assert.equal(mine.json.bids.length, 1);
});

test('T15 sessions: HttpOnly+SameSite cookie, rotation on login, invalidated on logout', async () => {
  const u = await newUser('sess');
  const login1 = await u.post('/api/auth/login', { identifier: u.username, password: GOOD_PW });
  const sc = login1.headers.getSetCookie().join(' ');
  assert.match(sc, /HttpOnly/i); assert.match(sc, /SameSite=Strict/i); assert.match(sc, /Path=\//);
  const first = u.jar.sid;
  const stolen = `sid=${first}`;
  await u.post('/api/auth/login', { identifier: u.username, password: GOOD_PW });
  assert.notEqual(u.jar.sid, first, 'new session id after login');
  const old = await fetch(base + '/api/me', { headers: { cookie: stolen } });
  assert.equal((await old.json()).user, null, 'old session id no longer valid');
  const cur = `sid=${u.jar.sid}`;
  assert.equal((await u.post('/api/auth/logout', {})).status, 200);
  const after = await fetch(base + '/api/me', { headers: { cookie: cur } });
  assert.equal((await after.json()).user, null, 'session destroyed server-side on logout');
  // token is stored only as a hash
  assert.ok(!db.prepare('SELECT id_hash FROM sessions').all().some((r) => r.id_hash === first));
});

test('T16 sessions expire after inactivity and at the absolute limit', async () => {
  const u = await newUser('expire');
  const me = () => fetch(base + '/api/me', { headers: { cookie: `sid=${u.jar.sid}` } }).then((r) => r.json());
  assert.ok((await me()).user);
  db.prepare('UPDATE sessions SET last_seen = ?').run(Date.now() - 31 * 60 * 1000);
  assert.equal((await me()).user, null, 'idle timeout');
  const u2 = await newUser('expire');
  db.prepare('UPDATE sessions SET expires_at = ? WHERE user_id = (SELECT id FROM users WHERE username = ?)').run(Date.now() - 1, u2.username);
  const r = await fetch(base + '/api/me', { headers: { cookie: `sid=${u2.jar.sid}` } });
  assert.equal((await r.json()).user, null, 'absolute timeout');
});

test('T17 changing the password needs the old one and logs out other devices', async () => {
  const u = await newUser('pwchg');
  const other = client();
  await other.post('/api/auth/login', { identifier: u.username, password: GOOD_PW });
  assert.equal((await u.post('/api/me/password', { currentPassword: 'wrong', newPassword: 'New-Passw0rd!!' })).status, 400);
  assert.equal((await u.post('/api/me/password', { currentPassword: GOOD_PW, newPassword: 'weak' })).status, 400);
  assert.equal((await u.post('/api/me/password', { currentPassword: GOOD_PW, newPassword: 'New-Passw0rd!!' })).status, 200);
  assert.equal((await other.get('/api/me')).json.user, null, 'other session revoked');
  assert.ok((await u.get('/api/me')).json.user, 'current session kept');
  assert.equal((await client().post('/api/auth/login', { identifier: u.username, password: GOOD_PW })).status, 401);
  assert.equal((await client().post('/api/auth/login', { identifier: u.username, password: 'New-Passw0rd!!' })).status, 200);
});

test('T18 security headers are present and server fingerprint is hidden', async () => {
  const r = await client().get('/');
  assert.equal(r.status, 200);
  const h = (n) => r.headers.get(n);
  assert.match(h('content-security-policy'), /default-src 'none'/);
  assert.match(h('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(h('x-content-type-options'), 'nosniff');
  assert.equal(h('referrer-policy'), 'no-referrer');
  assert.ok(h('permissions-policy'));
  assert.equal(h('x-powered-by'), null);
  assert.equal(h('cross-origin-resource-policy'), 'same-origin');
  const api = await client().get('/api/me');
  assert.equal(api.headers.get('cache-control'), 'no-store');
});

test('T19 errors do not leak internals; oversized / malformed bodies are rejected', async () => {
  const c = client();
  const bad = await c.post('/api/auth/login', null, { raw: '{"identifier": ' });
  assert.equal(bad.status, 400); assert.ok(!/at .*\.js|node_modules|SyntaxError/.test(bad.text));
  const big = await c.post('/api/auth/login', null, { raw: JSON.stringify({ identifier: 'a', password: 'x'.repeat(20000) }) });
  assert.equal(big.status, 413);
  const nf = await c.get('/api/does-not-exist');
  assert.equal(nf.status, 404); assert.equal(nf.json.error, 'Not found.');
  const longPw = await c.post('/api/auth/login', { identifier: 'admin', password: 'x'.repeat(5000) });
  assert.ok([400, 413].includes(longPw.status));
});

test('T20 static server does not expose source, config or the database', async () => {
  for (const p of ['/../server.js', '/%2e%2e/package.json', '/..%2fsrc/app.js', '/.env', '/data/legendhub.db', '/src/app.js', '/package.json', '/node_modules/express/package.json']) {
    const r = await fetch(base + p);
    assert.ok([400, 403, 404].includes(r.status), `${p} -> ${r.status}`);
    assert.ok(!/scrypt|createApp|"dependencies"|SQLite format/.test(await r.text()), `${p} leaked content`);
  }
});

test('T21 no sensitive data in API responses; deleted/hidden accounts cannot log in', async () => {
  const u = await newUser('leak');
  const me = await u.get('/api/me');
  assert.ok(!/password|hash|salt/i.test(me.text));
  const cards = await client().get('/api/cards');
  assert.ok(!/email|password|hash/i.test(cards.text), 'market list leaks no account data');
  const sys = await client().post('/api/auth/login', { identifier: 'hub_official', password: '!' });
  assert.equal(sys.status, 401, 'system account cannot be logged into');
});

test('T22 audit log records security events and strips log-forging characters', async () => {
  const pp = await newUser('auditpay');
  const cid = (await (await adminClient()).get('/api/cards')).json.cards[0].id;
  await pp.post(`/api/cards/${cid}/buy`, { card: goodCard({ number: '4000000000000002' }) });
  const c = client();
  await c.post('/api/auth/login', { identifier: 'fake\nUSER admin LOGIN_OK', password: 'x' });
  const ad = await adminClient();
  const ev = (await ad.get('/api/admin/audit')).json.events;
  const names = new Set(ev.map((e) => e.event));
  for (const n of ['LOGIN_FAIL', 'LOGIN_OK', 'REGISTER', 'ACCESS_DENIED', 'BID', 'PURCHASE', 'PAYMENT_OK', 'PAYMENT_DECLINED']) assert.ok(names.has(n), `missing ${n}`);
  assert.ok(!ev.some((e) => /[\r\n]/.test(e.detail || '')));
});

test('T23 rate limiting throttles repeated auth requests (separate instance, limit=5)', async () => {
  const a2 = await createApp({ dbPath: ':memory:', adminPassword: ADMIN_PW, authLimit: 5, quiet: true });
  const s2 = a2.listen(0);
  try {
    const url = `http://127.0.0.1:${s2.address().port}/api/auth/login`;
    const codes = [];
    for (let i = 0; i < 8; i++) {
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ identifier: 'u' + i, password: 'x' }) });
      codes.push(r.status);
    }
    assert.deepEqual(codes.slice(0, 5), [401, 401, 401, 401, 401]);
    assert.ok(codes.slice(5).every((c) => c === 429), codes.join());
  } finally { s2.close(); a2.locals.close(); }
});

test('T24 per-user bid rate limit slows bid flooding (separate instance, default limit 10/min)', async () => {
  const a2 = await createApp({ dbPath: ':memory:', adminPassword: ADMIN_PW, quiet: true });
  const s2 = a2.listen(0);
  const saved = base; base = `http://127.0.0.1:${s2.address().port}`;
  try {
    const u = await newUser('flood');
    const id = (await u.get('/api/auctions')).json.auctions[1].id;
    const codes = [];
    for (let i = 0; i < 14; i++) codes.push((await u.post(`/api/auctions/${id}/bid`, { amount: '10' })).status);
    assert.ok(codes.slice(0, 10).every((c) => c !== 429), codes.join());
    assert.ok(codes.slice(10).every((c) => c === 429), codes.join());
  } finally { base = saved; s2.close(); a2.locals.close(); }
});


/* ---------------- Payment tests ---------------- */
const firstCard = async (c) => (await c.get('/api/cards')).json.cards[0];
const dumpDb = () => {
  const out = [];
  for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all()) {
    out.push(JSON.stringify(db.prepare(`SELECT * FROM "${name}"`).all()));
  }
  return out.join('\n');
};

test('T25 card validation: bad number (Luhn), expired, wrong CVV, bad name are refused and nothing is reserved', async () => {
  const u = await newUser('payval');
  const card = await firstCard(u);
  const bad = [
    goodCard({ number: '4242 4242 4242 4241' }),          // fails Luhn
    goodCard({ number: '1234' }), goodCard({ number: 'abcd efgh ijkl mnop' }),
    goodCard({ expMonth: 1, expYear: new Date().getFullYear() - 1 }), // expired
    goodCard({ expMonth: 13 }), goodCard({ cvv: '12' }), goodCard({ cvv: '12a' }), goodCard({ cvv: '12345' }),
    goodCard({ name: '<script>' }), goodCard({ name: '' }), { number: 4242424242424242 }, 'string', [], null
  ];
  for (const c of bad) assert.equal((await u.post(`/api/cards/${card.id}/buy`, { card: c })).status, 400, JSON.stringify(c));
  assert.equal((await u.post(`/api/cards/${card.id}/buy`, {})).status, 400, 'no payment method');
  assert.equal(db.prepare('SELECT status, buyer_id FROM cards WHERE id = ?').get(card.id).buyer_id, null, 'card not reserved');
});

test('T26 declined card: HTTP 402, item released for others, decline recorded with last4 only', async () => {
  const u = await newUser('paydecl'), other = await newUser('payother');
  const id = (await (await newUser('paysell')).post('/api/cards', { name: 'Decline test', price: '12.00' })).json.id;
  const r = await u.post(`/api/cards/${id}/buy`, { card: goodCard({ number: '4000 0000 0000 0002' }) });
  assert.equal(r.status, 402);
  assert.deepEqual(db.prepare('SELECT status, buyer_id FROM cards WHERE id = ?').get(id) && { ...db.prepare('SELECT status, buyer_id FROM cards WHERE id = ?').get(id) }, { status: 'active', buyer_id: null });
  assert.equal(db.prepare("SELECT COUNT(*) n FROM payments WHERE card_id = ? AND status = 'declined'").get(id).n, 1);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM orders WHERE card_id = ?').get(id).n, 0);
  assert.equal((await other.post(`/api/cards/${id}/buy`, PAY)).status, 200, 'someone else can still buy it');
});

test('T27 successful payment creates order + payment; PAN and CVV are stored NOWHERE (db, audit, responses)', async () => {
  const u = await newUser('paygood');
  const id = (await (await newUser('paysell')).post('/api/cards', { name: 'Paid card', price: '20.00' })).json.id;
  const r = await u.post(`/api/cards/${id}/buy`, { card: goodCard({ cvv: '987', number: '5555 5555 5555 4444' }), save: true });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.json.payment.last4, '4444'); assert.equal(r.json.payment.brand, 'Mastercard');
  assert.equal(db.prepare('SELECT status FROM cards WHERE id = ?').get(id).status, 'sold');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM orders WHERE card_id = ?').get(id).n, 1);
  const dump = dumpDb();
  assert.ok(!dump.includes('5555555555554444') && !dump.includes('5555 5555 5555 4444'), 'PAN found in database');
  assert.ok(!dump.includes('"987"') && !/cvv/i.test(dump), 'CVV found in database');
  assert.ok(!/4242424242424242/.test(dump));
  assert.ok(!r.text.includes('5555555555554444'));
  const hist = await u.get('/api/me/payments');
  assert.ok(!/5555555555554444|987/.test(hist.text)); assert.equal(hist.json.payments[0].last4, '4444');
  const adminEv = JSON.stringify((await (await adminClient()).get('/api/admin/audit')).json);
  assert.ok(adminEv.includes('****4444') && !adminEv.includes('5555555555554444'));
});

test('T28 saved cards: token only, reuse needs CVV, other users cannot use or delete them (IDOR)', async () => {
  const a = await newUser('saver'), b = await newUser('thief');
  const seller = await newUser('paysell');
  const ids = [];
  for (const n of ['Save A', 'Save B', 'Save C']) ids.push((await seller.post('/api/cards', { name: n, price: '3.00' })).json.id);
  assert.equal((await a.post(`/api/cards/${ids[0]}/buy`, { ...PAY, save: true })).status, 200);
  const methods = (await a.get('/api/me/payment-methods')).json.methods;
  assert.equal(methods.length, 1);
  assert.deepEqual(Object.keys(methods[0]).sort(), ['brand', 'expMonth', 'expYear', 'holder', 'id', 'last4']);   // no token / number exposed
  assert.equal(db.prepare('SELECT token FROM payment_methods').get().token.startsWith('tok_'), true);
  const mid = methods[0].id;
  assert.equal((await a.post(`/api/cards/${ids[1]}/buy`, { paymentMethodId: mid })).status, 400, 'CVV required');
  assert.equal((await a.post(`/api/cards/${ids[1]}/buy`, { paymentMethodId: mid, cvv: '12' })).status, 400);
  assert.equal((await b.post(`/api/cards/${ids[1]}/buy`, { paymentMethodId: mid, cvv: '123' })).status, 404, 'cannot use another user\'s card');
  assert.equal((await b.del('/api/me/payment-methods/' + mid)).status, 404, 'cannot delete another user\'s card');
  assert.equal((await a.post(`/api/cards/${ids[1]}/buy`, { paymentMethodId: mid, cvv: '123' })).status, 200);
  assert.equal((await a.del('/api/me/payment-methods/' + mid)).status, 200);
  assert.equal((await a.get('/api/me/payment-methods')).json.methods.length, 0);
});

test('T29 payment CSRF + double-pay: two simultaneous payments for one card charge only once', async () => {
  const u = await newUser('paycsrf');
  const id = (await (await newUser('paysell')).post('/api/cards', { name: 'Race pay', price: '7.00' })).json.id;
  assert.equal((await u.post(`/api/cards/${id}/buy`, PAY, { noCsrf: true })).status, 403);
  assert.equal((await u.post(`/api/cards/${id}/buy`, PAY, { headers: { Origin: 'http://evil.example' } })).status, 403);
  const [x, y] = await Promise.all([u.post(`/api/cards/${id}/buy`, PAY), u.post(`/api/cards/${id}/buy`, PAY)]);
  assert.deepEqual([x.status, y.status].sort(), [200, 409]);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM payments WHERE card_id = ? AND status = 'paid'").get(id).n, 1);
});

test('T30 card-testing defence: payment attempts are rate-limited per user (separate instance, limit 3)', async () => {
  const a2 = await createApp({ dbPath: ':memory:', adminPassword: ADMIN_PW, payLimit: 3, quiet: true });
  const s2 = a2.listen(0);
  const saved = base; base = `http://127.0.0.1:${s2.address().port}`;
  try {
    const u = await newUser('tester');
    const id = (await u.get('/api/cards')).json.cards[0].id;
    const codes = [];
    for (let i = 0; i < 5; i++) codes.push((await u.post(`/api/cards/${id}/buy`, { card: goodCard({ number: '4000 0000 0000 0002' }) })).status);
    assert.deepEqual(codes, [402, 402, 402, 429, 429]);
  } finally { base = saved; s2.close(); a2.locals.close(); }
});

test('T31 amounts come from the server, never from the client', async () => {
  const u = await newUser('payprice');
  const id = (await (await newUser('paysell')).post('/api/cards', { name: 'Price integrity', price: '50.00' })).json.id;
  const r = await u.post(`/api/cards/${id}/buy`, { ...PAY, amount: 1, price: 1, amountCents: 1 });
  assert.equal(r.status, 200);
  assert.equal(r.json.payment.amountCents, 5000);
  assert.equal(db.prepare('SELECT amount_cents FROM payments WHERE card_id = ?').get(id).amount_cents, 5000);
});

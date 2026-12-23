'use strict';
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { openDb } = require('./db');
const sec = require('./security');
const v = require('./validate');
const { seedIfEmpty } = require('./seed');
const pay = require('./payments');

const LOCK_THRESHOLD = 5;
const LOCK_MS = 15 * 60 * 1000;
const MIN_INCREMENT_CENTS = 100;
const MAX_ACTIVE_LISTINGS = 20;
const MAX_SAVED_CARDS = 5;
const GENERIC_LOGIN_ERROR = 'Invalid username or password.';

async function createApp(opts = {}) {
  const config = {
    dbPath: opts.dbPath || process.env.DB_PATH || path.join(__dirname, '..', 'data', 'legendhub.db'),
    production: (opts.nodeEnv || process.env.NODE_ENV) === 'production',
    trustProxy: (opts.trustProxy ?? process.env.TRUST_PROXY) == 1,
    adminUsername: opts.adminUsername || process.env.ADMIN_USERNAME || 'admin',
    adminPassword: opts.adminPassword || process.env.ADMIN_PASSWORD || '',
    authLimit: opts.authLimit || Number(process.env.RATE_LIMIT_AUTH_MAX) || 20,
    apiLimit: opts.apiLimit || Number(process.env.RATE_LIMIT_API_MAX) || 300,
    bidLimit: opts.bidLimit || 10,
    payLimit: opts.payLimit || 10,
    quiet: !!opts.quiet
  };
  config.cookieSecure = opts.cookieSecure ?? config.production;

  const db = openDb(config.dbPath);
  await seedIfEmpty(db, config);
  const sessions = sec.createSessions(db, config);
  const audit = sec.makeAudit(db);
  const purge = setInterval(() => sessions.purgeExpired(), 10 * 60 * 1000);
  purge.unref();

  const app = express();
  app.set('trust proxy', config.trustProxy ? 1 : false);
  app.locals.db = db;
  app.locals.config = config;
  app.locals.close = () => { clearInterval(purge); db.close(); };

  /* ---- Security headers: strict CSP (no inline scripts/styles, no 3rd-party origins) ---- */
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'none'"],
        'script-src': ["'self'"],
        'style-src': ["'self'"],
        'img-src': ["'self'", 'data:'],
        'connect-src': ["'self'"],
        'font-src': ["'self'"],
        'form-action': ["'self'"],
        'base-uri': ["'none'"],
        'frame-ancestors': ["'none'"],
        'object-src': ["'none'"]
      }
    },
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginResourcePolicy: { policy: 'same-origin' },
    strictTransportSecurity: config.production ? { maxAge: 31536000, includeSubDomains: true } : false
  }));
  app.use((_req, res, next) => { res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); next(); });

  app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'ignore', index: 'index.html', maxAge: '5m' }));

  /* ---- API ---- */
  const limiterBase = { standardHeaders: 'draft-7', legacyHeaders: false };
  const api = express.Router();
  api.use(rateLimit({ ...limiterBase, windowMs: 15 * 60 * 1000, limit: config.apiLimit, message: { error: 'Too many requests. Please slow down.' } }));
  api.use(express.json({ limit: '10kb', strict: true }));
  api.use(sessions.load);
  api.use(sec.csrfProtection);
  api.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

  const authLimiter = rateLimit({ ...limiterBase, windowMs: 15 * 60 * 1000, limit: config.authLimit, message: { error: 'Too many attempts. Try again later.' } });
  const bidLimiter = rateLimit({
    ...limiterBase, windowMs: 60 * 1000, limit: config.bidLimit,
    keyGenerator: (req) => `u${req.user ? req.user.id : 0}`,
    message: { error: 'You are bidding too fast. Wait a moment.' }
  });
  // Card-testing defence: limit payment attempts per user
  const payLimiter = rateLimit({
    ...limiterBase, windowMs: 15 * 60 * 1000, limit: config.payLimit,
    keyGenerator: (req) => `u${req.user ? req.user.id : 0}`,
    message: { error: 'Too many payment attempts. Try again later.' }
  });
  const body = (req) => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {});
  const publicUser = (u, csrf) => ({ id: u.id, username: u.username, email: u.email, role: u.role, createdAt: u.createdAt, csrfToken: csrf });

  /* ----- Auth ----- */
  api.get('/me', (req, res) => {
    res.json({ user: req.user ? publicUser(req.user, req.session.csrf) : null });
  });

  api.post('/auth/register', authLimiter, async (req, res) => {
    const b = body(req);
    const username = v.validUsername(b.username);
    const email = v.validEmail(b.email);
    if (!username) return res.status(400).json({ error: 'Username must be 3-20 characters: letters, digits or underscore.' });
    if (!email) return res.status(400).json({ error: 'Please enter a valid email address.' });
    const problem = v.passwordProblem(b.password, username);
    if (problem) return res.status(400).json({ error: problem });
    if (db.prepare('SELECT 1 FROM users WHERE username = ? OR email = ?').get(username, email)) {
      audit(req, 'REGISTER_DUPLICATE', username);
      return res.status(409).json({ error: 'Username or email is already registered.' });
    }
    const hash = await sec.hashPassword(b.password);
    let info;
    try {
      info = db.prepare('INSERT INTO users (username,email,password_hash,role,created_at) VALUES (?,?,?,?,?)')
        .run(username, email, hash, 'user', Date.now());
    } catch {
      return res.status(409).json({ error: 'Username or email is already registered.' });
    }
    const user = { id: Number(info.lastInsertRowid), username, email, role: 'user', createdAt: Date.now() };
    sessions.destroy(req, null);
    const { csrf } = sessions.create(res, req, user.id);
    audit(req, 'REGISTER', username, user);
    res.status(201).json({ user: publicUser(user, csrf) });
  });

  api.post('/auth/login', authLimiter, async (req, res) => {
    const b = body(req);
    const ident = typeof b.identifier === 'string' ? b.identifier.trim().slice(0, 254) : '';
    const pw = typeof b.password === 'string' && b.password.length <= 128 ? b.password : '';
    if (!ident || !pw) return res.status(400).json({ error: 'Enter your username/email and password.' });

    // Lock-out is tracked per identifier whether or not the account exists (no user enumeration).
    const key = ident.toLowerCase();
    const att = db.prepare('SELECT failures, locked_until FROM login_attempts WHERE key = ?').get(key);
    if (att && att.locked_until > Date.now()) {
      audit(req, 'LOGIN_BLOCKED', ident);
      return res.status(429).json({ error: 'Too many failed attempts. Try again in 15 minutes.' });
    }

    const row = db.prepare('SELECT id, username, email, role, created_at AS createdAt, password_hash FROM users WHERE username = ? OR email = ?').get(ident, ident);
    const ok = row ? await sec.verifyPassword(pw, row.password_hash) : await sec.dummyVerify(pw);
    if (!ok) {
      const failures = (att ? att.failures : 0) + 1;
      const lockedUntil = failures >= LOCK_THRESHOLD ? Date.now() + LOCK_MS : 0;
      db.prepare(`INSERT INTO login_attempts (key,failures,locked_until) VALUES (?,?,?)
                  ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until`)
        .run(key, lockedUntil ? 0 : failures, lockedUntil);
      audit(req, lockedUntil ? 'ACCOUNT_LOCKED' : 'LOGIN_FAIL', ident);
      return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
    }
    db.prepare('DELETE FROM login_attempts WHERE key = ?').run(key);
    sessions.destroy(req, null); // new session id on every login (prevents session fixation)
    const { csrf } = sessions.create(res, req, row.id);
    audit(req, 'LOGIN_OK', row.username, row);
    res.json({ user: publicUser(row, csrf) });
  });

  api.post('/auth/logout', (req, res) => {
    if (req.user) audit(req, 'LOGOUT', req.user.username);
    sessions.destroy(req, res);
    res.json({ ok: true });
  });

  api.post('/me/password', sec.requireAuth, async (req, res) => {
    const b = body(req);
    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    if (typeof b.currentPassword !== 'string' || !(await sec.verifyPassword(b.currentPassword, row.password_hash))) {
      audit(req, 'PASSWORD_CHANGE_FAIL', '');
      return res.status(400).json({ error: 'Current password is incorrect.' });
    }
    const problem = v.passwordProblem(b.newPassword, req.user.username);
    if (problem) return res.status(400).json({ error: problem });
    if (b.newPassword === b.currentPassword) return res.status(400).json({ error: 'New password must be different.' });
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await sec.hashPassword(b.newPassword), req.user.id);
    sessions.destroyAllForUser(req.user.id, req.session.idHash); // log out every other device
    audit(req, 'PASSWORD_CHANGED', '');
    res.json({ ok: true });
  });

  /* ----- Market ----- */
  api.get('/cards', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 50) : '';
    const filter = ['rare', 'first-edition'].includes(req.query.filter) ? req.query.filter : 'all';
    let sql = `SELECT c.id, c.name, c.description, c.price_cents AS priceCents, c.image, c.seller_id AS sellerId, u.username AS seller
               FROM cards c JOIN users u ON u.id = c.seller_id WHERE c.status = 'active'`;
    const params = [];
    if (q) { sql += " AND c.name LIKE ? ESCAPE '\\'"; params.push(`%${v.likeEscape(q)}%`); }
    if (filter === 'rare') sql += ' AND c.price_cents >= 10000';
    if (filter === 'first-edition') sql += " AND c.name LIKE '%1st edition%'";
    sql += ' ORDER BY c.created_at DESC, c.id DESC LIMIT 100';
    const me = req.user ? req.user.id : 0;
    res.json({ cards: db.prepare(sql).all(...params).map(({ sellerId, ...c }) => ({ ...c, mine: sellerId === me })) });
  });

  api.post('/cards', sec.requireAuth, (req, res) => {
    const b = body(req);
    const name = v.cleanText(b.name, 2, 80);
    const description = b.description === undefined || b.description === '' ? '' : v.cleanText(b.description, 0, 500);
    const price = v.parseMoney(b.price);
    if (!name) return res.status(400).json({ error: 'Card name must be 2-80 characters.' });
    if (description === null) return res.status(400).json({ error: 'Description must be at most 500 characters.' });
    if (!price) return res.status(400).json({ error: 'Price must be between 0.01 and 1,000,000.00.' });
    const active = db.prepare("SELECT COUNT(*) n FROM cards WHERE seller_id = ? AND status = 'active'").get(req.user.id).n;
    if (active >= MAX_ACTIVE_LISTINGS) return res.status(400).json({ error: `You can have at most ${MAX_ACTIVE_LISTINGS} active listings.` });
    const info = db.prepare('INSERT INTO cards (seller_id,name,description,price_cents,created_at) VALUES (?,?,?,?,?)')
      .run(req.user.id, name, description, price, Date.now());
    audit(req, 'LISTING_CREATED', `card ${info.lastInsertRowid}`);
    res.status(201).json({ id: Number(info.lastInsertRowid) });
  });

  api.delete('/cards/:id', sec.requireAuth, (req, res) => {
    const id = v.parseId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid id.' });
    const card = db.prepare("SELECT seller_id FROM cards WHERE id = ? AND status = 'active'").get(id);
    if (!card) return res.status(404).json({ error: 'Listing not found.' });
    // Ownership check (prevents IDOR): only the seller or an admin may remove a listing.
    if (card.seller_id !== req.user.id && req.user.role !== 'admin') {
      audit(req, 'ACCESS_DENIED', `delete card ${id}`);
      return res.status(403).json({ error: 'You can only remove your own listings.' });
    }
    db.prepare("UPDATE cards SET status = 'removed' WHERE id = ?").run(id);
    audit(req, 'LISTING_REMOVED', `card ${id}`);
    res.json({ ok: true });
  });

  // Step 1: atomically reserve the card for this buyer so nobody else can pay for it meanwhile.
  const reserve = db.transaction((cardId, userId) => {
    const card = db.prepare('SELECT id, seller_id, price_cents, status, buyer_id FROM cards WHERE id = ?').get(cardId);
    if (!card || card.status === 'removed') return { code: 404, error: 'Listing not found.' };
    if (card.status !== 'active' || card.buyer_id !== null) return { code: 409, error: 'This card has already been sold or is being purchased.' };
    if (card.seller_id === userId) return { code: 400, error: 'You cannot buy your own listing.' };
    const r = db.prepare("UPDATE cards SET buyer_id = ? WHERE id = ? AND status = 'active' AND buyer_id IS NULL").run(userId, cardId);
    if (r.changes !== 1) return { code: 409, error: 'This card has already been sold or is being purchased.' };
    return { code: 200, priceCents: card.price_cents };
  });
  const release = (cardId, userId) => db.prepare("UPDATE cards SET buyer_id = NULL WHERE id = ? AND buyer_id = ? AND status = 'active'").run(cardId, userId);

  const finalize = db.transaction((cardId, userId, price, src, reference, saveToken) => {
    db.prepare("UPDATE cards SET status = 'sold' WHERE id = ? AND buyer_id = ?").run(cardId, userId);
    db.prepare('INSERT INTO orders (card_id,buyer_id,price_cents,created_at) VALUES (?,?,?,?)').run(cardId, userId, price, Date.now());
    db.prepare("INSERT INTO payments (user_id,card_id,amount_cents,brand,last4,status,reference,created_at) VALUES (?,?,?,?,?,'paid',?,?)")
      .run(userId, cardId, price, src.brand, src.last4, reference, Date.now());
    if (saveToken) {
      const n = db.prepare('SELECT COUNT(*) n FROM payment_methods WHERE user_id = ?').get(userId).n;
      const dup = db.prepare('SELECT 1 FROM payment_methods WHERE user_id = ? AND last4 = ? AND brand = ? AND exp_month = ? AND exp_year = ?')
        .get(userId, src.last4, src.brand, src.month, src.year);
      if (n < MAX_SAVED_CARDS && !dup) {
        db.prepare('INSERT INTO payment_methods (user_id,token,brand,last4,exp_month,exp_year,holder,created_at) VALUES (?,?,?,?,?,?,?,?)')
          .run(userId, saveToken, src.brand, src.last4, src.month, src.year, src.name, Date.now());
      }
    }
  });

  // Checkout. Body: { paymentMethodId, cvv }  OR  { card: {name, number, expMonth, expYear, cvv}, save: bool }
  api.post('/cards/:id/buy', sec.requireAuth, payLimiter, async (req, res) => {
    const id = v.parseId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid id.' });
    const b = body(req);
    let src;
    if (b.paymentMethodId !== undefined) {
      const pmId = v.parseId(b.paymentMethodId);
      const pm = pmId && db.prepare('SELECT * FROM payment_methods WHERE id = ? AND user_id = ?').get(pmId, req.user.id);
      if (!pm) return res.status(404).json({ error: 'Saved card not found.' });
      if (!pay.validCvv(b.cvv, pm.brand)) return res.status(400).json({ error: pm.brand === 'Amex' ? 'CVV must be 4 digits.' : 'CVV must be 3 digits.' });
      if (!pay.validExpiry(pm.exp_month, pm.exp_year)) return res.status(400).json({ error: 'This saved card has expired.' });
      src = { brand: pm.brand, last4: pm.last4, token: pm.token };
    } else if (b.card !== undefined) {
      const c = pay.validateCard(b.card);
      if (c.error) return res.status(400).json({ error: c.error });
      src = c;
    } else {
      return res.status(400).json({ error: 'Choose a payment method.' });
    }

    const rsv = reserve(id, req.user.id);
    if (rsv.code !== 200) return res.status(rsv.code).json({ error: rsv.error });
    let result;
    try {
      result = await pay.charge({ number: src.number, token: src.token, amountCents: rsv.priceCents });
    } catch (e) {
      release(id, req.user.id);
      throw e;
    }
    if (!result.ok) {
      release(id, req.user.id);
      db.prepare("INSERT INTO payments (user_id,card_id,amount_cents,brand,last4,status,reference,created_at) VALUES (?,?,?,?,?,'declined',NULL,?)")
        .run(req.user.id, id, rsv.priceCents, src.brand, src.last4, Date.now());
      audit(req, 'PAYMENT_DECLINED', `card ${id} ${src.brand} ****${src.last4}`);
      return res.status(402).json({ error: result.message });
    }
    finalize(id, req.user.id, rsv.priceCents, src, result.reference, b.save === true && src.number ? result.token : null);
    audit(req, 'PAYMENT_OK', `card ${id} ${src.brand} ****${src.last4} ${result.reference}`);
    audit(req, 'PURCHASE', `card ${id}`);
    res.json({ ok: true, payment: { reference: result.reference, brand: src.brand, last4: src.last4, amountCents: rsv.priceCents } });
  });

  api.get('/me/payment-methods', sec.requireAuth, (req, res) => {
    res.json({ methods: db.prepare(`SELECT id, brand, last4, exp_month AS expMonth, exp_year AS expYear, holder
                                    FROM payment_methods WHERE user_id = ? ORDER BY id DESC`).all(req.user.id) });
  });

  api.delete('/me/payment-methods/:id', sec.requireAuth, (req, res) => {
    const id = v.parseId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid id.' });
    const r = db.prepare('DELETE FROM payment_methods WHERE id = ? AND user_id = ?').run(id, req.user.id); // owner only
    if (r.changes !== 1) return res.status(404).json({ error: 'Saved card not found.' });
    audit(req, 'CARD_REMOVED', `method ${id}`);
    res.json({ ok: true });
  });

  api.get('/me/payments', sec.requireAuth, (req, res) => {
    res.json({ payments: db.prepare(`SELECT p.id, c.name AS item, p.amount_cents AS amountCents, p.brand, p.last4, p.status, p.reference, p.created_at AS createdAt
                                     FROM payments p JOIN cards c ON c.id = p.card_id WHERE p.user_id = ? ORDER BY p.id DESC LIMIT 50`).all(req.user.id) });
  });

  /* ----- Auctions ----- */
  api.get('/auctions', (_req, res) => {
    const now = Date.now();
    const rows = db.prepare(`SELECT a.id, a.card_name AS name, a.description, a.image, a.start_cents AS startCents,
                                    a.current_cents AS currentCents, a.ends_at AS endsAt,
                                    (SELECT COUNT(*) FROM bids b WHERE b.auction_id = a.id) AS bidCount
                             FROM auctions a WHERE a.ends_at > ? ORDER BY a.ends_at ASC`).all(now);
    res.json({ serverTime: now, minIncrementCents: MIN_INCREMENT_CENTS, auctions: rows });
  });

  const placeBid = db.transaction((auctionId, userId, cents) => {
    const a = db.prepare('SELECT id, seller_id, start_cents, current_cents, highest_bidder_id, ends_at FROM auctions WHERE id = ?').get(auctionId);
    if (!a) return { code: 404, error: 'Auction not found.' };
    if (a.ends_at <= Date.now()) return { code: 400, error: 'This auction has ended.' };
    if (a.seller_id === userId) return { code: 400, error: 'You cannot bid on your own auction.' };
    if (a.highest_bidder_id === userId) return { code: 400, error: 'You already hold the highest bid.' };
    const min = a.current_cents === null ? a.start_cents : a.current_cents + MIN_INCREMENT_CENTS;
    if (cents < min) return { code: 400, error: `Your bid must be at least $${(min / 100).toFixed(2)}.` };
    db.prepare('INSERT INTO bids (auction_id,user_id,amount_cents,created_at) VALUES (?,?,?,?)').run(auctionId, userId, cents, Date.now());
    db.prepare('UPDATE auctions SET current_cents = ?, highest_bidder_id = ? WHERE id = ?').run(cents, userId, auctionId);
    return { code: 200 };
  });

  api.post('/auctions/:id/bid', sec.requireAuth, bidLimiter, (req, res) => {
    const id = v.parseId(req.params.id);
    const cents = v.parseMoney(body(req).amount);
    if (!id) return res.status(400).json({ error: 'Invalid id.' });
    if (!cents) return res.status(400).json({ error: 'Enter a valid bid amount (max 2 decimals).' });
    const r = placeBid(id, req.user.id, cents);
    if (r.code !== 200) return res.status(r.code).json({ error: r.error });
    audit(req, 'BID', `auction ${id} amount ${cents}`);
    res.json({ ok: true });
  });

  /* ----- Profile data ----- */
  api.get('/me/listings', sec.requireAuth, (req, res) => {
    res.json({ listings: db.prepare(`SELECT id, name, description, price_cents AS priceCents, image, status
                                     FROM cards WHERE seller_id = ? AND status IN ('active','sold') ORDER BY created_at DESC, id DESC`).all(req.user.id) });
  });

  api.get('/me/bids', sec.requireAuth, (req, res) => {
    const rows = db.prepare(`SELECT a.id AS auctionId, a.card_name AS name, a.ends_at AS endsAt, a.current_cents AS currentCents,
                                    MAX(b.amount_cents) AS myBidCents, (a.highest_bidder_id = ?) AS winning
                             FROM bids b JOIN auctions a ON a.id = b.auction_id
                             WHERE b.user_id = ? GROUP BY a.id ORDER BY a.ends_at ASC`).all(req.user.id, req.user.id);
    res.json({ serverTime: Date.now(), bids: rows.map((r) => ({ ...r, winning: !!r.winning })) });
  });

  /* ----- Admin (RBAC) ----- */
  api.post('/admin/auctions', sec.requireRole('admin'), (req, res) => {
    const b = body(req);
    const name = v.cleanText(b.name, 2, 80);
    const description = b.description === undefined || b.description === '' ? '' : v.cleanText(b.description, 0, 500);
    const start = v.parseMoney(b.startPrice);
    const hours = Number(b.durationHours);
    if (!name || description === null || !start) return res.status(400).json({ error: 'Check name, description and start price.' });
    if (!Number.isInteger(hours) || hours < 1 || hours > 720) return res.status(400).json({ error: 'Duration must be 1-720 hours.' });
    const official = db.prepare("SELECT id FROM users WHERE username = 'hub_official'").get().id;
    const info = db.prepare('INSERT INTO auctions (seller_id,card_name,description,start_cents,ends_at,created_at) VALUES (?,?,?,?,?,?)')
      .run(official, name, description, start, Date.now() + hours * 3600 * 1000, Date.now());
    audit(req, 'AUCTION_CREATED', `auction ${info.lastInsertRowid}`);
    res.status(201).json({ id: Number(info.lastInsertRowid) });
  });

  api.get('/admin/audit', sec.requireRole('admin'), (_req, res) => {
    res.json({ events: db.prepare('SELECT id, ts, username, event, detail, ip FROM audit_log ORDER BY id DESC LIMIT 100').all() });
  });

  api.use((_req, res) => res.status(404).json({ error: 'Not found.' }));
  app.use('/api', api);

  // Non-API 404: fixed text, never echoes the requested path
  app.use((_req, res) => res.status(404).type('text/plain').send('Not found'));

  /* ---- Error handling: never leak stack traces ---- */
  app.use((err, _req, res, _next) => {
    if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body too large.' });
    if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) return res.status(400).json({ error: 'Malformed JSON.' });
    if (!config.quiet) console.error('[error]', err && err.message);
    res.status(500).json({ error: 'Something went wrong.' });
  });

  return app;
}

module.exports = { createApp };

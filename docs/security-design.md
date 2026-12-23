# Security Design – Legend Card Hub (secure version)

## 1. What was wrong with the original project

The original Legend Card Hub was a front-end-only demo (HTML/CSS/JS, everything in `localStorage`).

| # | Weakness in original | Risk (OWASP Top 10 2021) |
|---|----------------------|--------------------------|
| 1 | Passwords saved **in plain text** in `localStorage` (`legendCardHub_all_users`) | A02 Cryptographic Failures |
| 2 | Hard-coded demo login (`ash` / `pikachu`) | A07 Identification & Authentication Failures |
| 3 | Credit-card number, expiry and billing address saved in `localStorage` | A02 / PCI-DSS violation |
| 4 | "Logged-in" state = a JSON blob in `localStorage` anyone can edit in DevTools | A01 Broken Access Control |
| 5 | Bids and purchases validated only in browser JS (current bid kept in a JS array) | A04 Insecure Design |
| 6 | `innerHTML` used with stored values (listings, usernames, payment methods) | A03 Injection (XSS) |
| 7 | Third-party scripts (Tawk.to chat, Google Fonts `@import`) with no CSP | A08 Software & Data Integrity |
| 8 | Weak password rule (6 chars), no lock-out, no rate limit, no audit trail | A07 / A09 Logging Failures |
| 9 | Profile-picture upload accepted any `image/*` file client-side | A04 / A05 |

## 2. Scope changes (pages removed / kept)

| Kept (core) | Removed (not needed for the security objective) |
|-------------|--------------------------------------------------|
| Home, Card Market (browse / search / buy / list), Auction Hall (ongoing + bidding), Profile (account, listings, bids, password change), Login/Sign-up | About Us, Support, Card Archaeology, Upcoming Auctions, Past Auctions, Market pages 2 & 3 (merged into one list), Watchlist, Dark-mode, profile-picture upload, the insecure payment-card form (replaced by the server-side checkout in §4a), Tawk.to chat widget, fake "forgot password" |

## 3. Architecture

```
Browser (static HTML/CSS/JS, strict CSP)  ──HTTPS──►  Express 5 server  ──►  SQLite (built-in node:sqlite)
   • no inline script/style                            • helmet headers          • parameterised queries
   • DOM built with textContent                        • rate limiting           • integer cents for money
   • CSRF token in header                              • session + CSRF + RBAC   • CHECK constraints
                                                       • validation + audit log
```

Roles: `user` (default) and `admin` (create auctions, view audit log, remove any listing).

## 4. Security risks → controls → tests

| Risk / threat | Control implemented | Code | Test |
|---------------|--------------------|------|------|
| Password theft from DB | scrypt (N=32768, r=8, p=1) with 16-byte random salt, constant-time compare | `src/security.js` | T01 |
| Weak passwords | ≥10 chars, 3 of 4 character classes, common-password and username check, max 128 (DoS guard) | `src/validate.js` | T02 |
| Brute force / credential stuffing | 5 failures ⇒ 15-min lock (tracked per identifier, also for non-existent users); IP rate limit on auth routes | `src/app.js` | T08, T23 |
| User enumeration | One generic login error; dummy hash verification for unknown users so timing matches | `src/app.js`, `security.js` | T08 |
| SQL injection | 100 % prepared statements; LIKE wildcards escaped; strict allow-list validation | `src/app.js`, `validate.js` | T03, T04, T05 |
| Stored / reflected XSS | API returns JSON only; UI uses `textContent` (never `innerHTML` with data); CSP `script-src 'self'`, no `unsafe-inline` | `public/js/*`, `app.js` | T06, T07, T18 |
| Session hijacking / fixation | 256-bit random token, only SHA-256 stored; `HttpOnly`, `SameSite=Strict`, `Secure` + `__Host-` prefix in production; new id on every login; 30-min idle & 8-h absolute expiry; server-side logout | `src/security.js` | T15, T16 |
| CSRF | SameSite=Strict + Origin check + JSON-only bodies + per-session `X-CSRF-Token` | `security.js` | T10 |
| Broken access control / IDOR | `requireAuth`, `requireRole('admin')`, ownership check on listing removal, numeric-id validation | `security.js`, `app.js` | T09, T11, T12 |
| Business-logic abuse | Server-side bid rules (minimum raise, not own item, not already highest, not ended), transactional purchase (no double-sell), listing caps, per-user bid rate limit, money as integer cents | `src/app.js` | T13, T14, T24 |
| Sensitive data exposure | Responses never contain hashes/emails of others; payment data handled as in §4a | `src/app.js` | T21 |
| Clickjacking, MIME sniffing, referrer leaks | `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, Permissions-Policy, HSTS in production, no `X-Powered-By` | `src/app.js` | T18 |
| Info leakage via errors / static files | Generic error JSON, fixed 404 text, `dotfiles: ignore`, only `public/` is served | `src/app.js` | T19, T20 |
| Third-party / supply-chain risk | All external scripts and fonts removed; 4 small, well-known dependencies | `package.json` | T07 |
| No accountability | `audit_log` for login success/failure, lock-outs, purchases, bids, access denied, password changes; control characters stripped (log forging); admin-only viewer | `src/app.js` | T22 |
| Default credentials | No default password: admin password comes from `ADMIN_PASSWORD` or is randomly generated once | `src/seed.js` | – |

### 4a. Payment module (checkout)

Payments use a **simulated gateway** (`src/payments.js`) behind a real checkout flow. Demo cards: `4242 4242 4242 4242` approved,
`4000 0000 0000 0002` declined.

| Risk / threat | Control | Test |
|---------------|---------|------|
| Card data theft from DB / logs (PCI-DSS) | Card number (PAN) and CVV live only in memory for one request; never written to DB, audit log, console or API responses. Stored: brand, last 4, expiry, holder, opaque `tok_…` token | T27 |
| Invalid / fake card input | Server-side Luhn check, brand detection, expiry check, CVV length (3, or 4 for Amex), cardholder-name allow-list; client checks are only for convenience | T25 |
| Price tampering | Amount is read from the database, any amount sent by the client is ignored | T31 |
| Double charge / overselling | Item is atomically reserved (`UPDATE … WHERE buyer_id IS NULL`) before charging; released on decline; finalised with order + payment in one DB transaction | T13, T26, T29 |
| Card testing (stolen-card probing) | Per-user limit of 10 payment attempts per 15 min, plus global API limits | T30 |
| Saved-card abuse / IDOR | Saved cards are tokens owned by one user; using or deleting another user's card returns 404; CVV must be re-entered for every payment; max 5 saved cards | T28 |
| CSRF on payment | Session CSRF token + Origin + JSON-only checks | T29 |
| Payment audit trail | `PAYMENT_OK` / `PAYMENT_DECLINED` events log brand and `****last4` only; every attempt stored in `payments` | T22, T27 |
| Declined payments leaving items locked | Reservation is released in all failure paths (decline, exception) | T26 |

## 5. Test results

31 automated tests (`npm test`) – **31 passed, 0 failed**. Full output: `docs/test-results.txt`.
A manual browser run (Playwright/Chromium) registered a user, bought a card, placed a bid and
opened the profile with **zero CSP/console errors**.

## 6. Limitations and possible improvements (for report section 7)

* **Account-lock DoS:** an attacker can lock a known username by failing logins. Improve with CAPTCHA, per-IP+user keys or progressive delays.
* **No e-mail verification / password reset / MFA:** needs an SMTP service; add TOTP-based 2FA for admins first.
* **Auctions never settle:** winners are not charged or notified after `ends_at`; add a scheduled job, order creation and e-mail.
* **Payments are simulated:** replace `src/payments.js` with a real provider (e.g. Stripe Elements / hosted checkout) so the card number never reaches our server at all; add 3-D Secure, refunds and webhooks. Seller payouts are not implemented.
* **SQLite is single-node:** move to PostgreSQL with least-privilege DB user for production; encrypt backups.
* **Sessions/limits are per-process:** use Redis for sessions and rate-limit counters when scaling to several instances.
* **Transport security depends on deployment:** run behind HTTPS (set `NODE_ENV=production`, `TRUST_PROXY=1`).
* **No automated dependency scanning:** add `npm audit` / Dependabot to CI.

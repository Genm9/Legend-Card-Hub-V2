# Legend Card Hub – Secure Edition
BTIS2073 Information Security and Assurance – Group Project (2026C)

A small working trading-card portal (market + auctions) rebuilt with information security as the main focus.
The original front-end-only demo kept passwords and card numbers in `localStorage`; this version adds a Node.js/Express
back-end with SQLite and a full set of security controls. See **docs/security-design.md** for the risk analysis.

## Features
* Register / login / logout, change password, role-based access (user, admin)
* Card Market: search, filter, create and remove own listings, **secure checkout** (simulated gateway, test card `4242 4242 4242 4242`, declined `4000 0000 0000 0002`)
* Payments: saved cards (token + last 4 only), payment history
* Auction Hall: live countdown, server-validated bidding, "My Bids"
* Admin: create auctions, view security audit log

## Run it
Requires Node.js 22.13 or newer (uses the built-in SQLite, so no C++ build tools are needed).

```bash
npm install
cp .env.example .env      # optional; set ADMIN_PASSWORD here
npm start                 # http://localhost:3000
npm test                  # 31 automated security tests
```
On the first start the console prints the generated admin password **once** (username `admin`) unless `ADMIN_PASSWORD` is set.
The database file is created automatically in `data/`.

## Project layout
```
server.js              entry point
src/app.js             routes, headers, rate limits, error handling
src/security.js        password hashing, sessions, CSRF, RBAC guards, audit log
src/validate.js        input validation helpers
src/payments.js        card validation + simulated payment gateway
src/db.js, seed.js     schema and first-run data
public/                HTML, CSS, JS, images (strict CSP: no inline code, no external hosts)
tests/security.test.js 31 tests (T01–T31)
docs/                  security design + test results
```

## Mapping to the project requirements
| Report section | Where |
|---|---|
| 1 Introduction & objective | this README, "Features" |
| 2 Requirements & design | docs/security-design.md §2–3 |
| 3 System functions | market, auction, profile, admin pages |
| 4 Security risks & requirements | docs/security-design.md §1, §4 |
| 5 Security features | `src/security.js`, `src/app.js`, `src/validate.js` |
| 6 Testing & results | `tests/security.test.js`, docs/test-results.txt |
| 7 Limitations & improvements | docs/security-design.md §6 |

## Deploying
Set `NODE_ENV=production` (enables `Secure` `__Host-` cookies and HSTS) and serve over HTTPS. Behind a proxy also set `TRUST_PROXY=1`.

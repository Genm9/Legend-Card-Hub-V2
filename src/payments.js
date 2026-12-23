'use strict';
/* Simulated payment gateway + card validation.
 * PCI-DSS style rules followed here:
 *   - The card number (PAN) and CVV exist only in memory while one request is handled.
 *   - They are never written to the database, the audit log or the console.
 *   - Only brand, last 4 digits, expiry and an opaque token are stored (token = what a real
 *     gateway such as Stripe would return; here it is a random string).
 * Demo cards:  4242 4242 4242 4242 -> approved    4000 0000 0000 0002 -> declined
 */
const crypto = require('crypto');

const DECLINE_CARDS = new Set(['4000000000000002', '4000000000009995']);
const NAME_RE = /^[\p{L} .'-]{2,60}$/u;

function luhn(num) {
  let sum = 0, dbl = false;
  for (let i = num.length - 1; i >= 0; i--) {
    let d = num.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d; dbl = !dbl;
  }
  return sum % 10 === 0;
}

function detectBrand(n) {
  if (/^4/.test(n)) return 'Visa';
  if (/^(5[1-5]|2(2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720))/.test(n)) return 'Mastercard';
  if (/^3[47]/.test(n)) return 'Amex';
  return 'Card';
}

function validCvv(cvv, brand) {
  if (typeof cvv !== 'string' && typeof cvv !== 'number') return false;
  return new RegExp(brand === 'Amex' ? '^\\d{4}$' : '^\\d{3}$').test(String(cvv));
}

function validExpiry(month, year, now = new Date()) {
  const m = Number(month), y = Number(year);
  if (!Number.isInteger(m) || !Number.isInteger(y) || m < 1 || m > 12) return false;
  const cy = now.getFullYear(), cm = now.getMonth() + 1;
  if (y < cy || y > cy + 20) return false;
  return y > cy || m >= cm;
}

/** Returns { error } or { number, brand, last4, month, year, name }. */
function validateCard(c) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) return { error: 'Enter your card details.' };
  const name = typeof c.name === 'string' ? c.name.trim() : '';
  if (!NAME_RE.test(name)) return { error: 'Enter the cardholder name (letters only).' };
  if (typeof c.number !== 'string' && typeof c.number !== 'number') return { error: 'Enter a valid card number.' };
  const number = String(c.number).replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(number) || !luhn(number)) return { error: 'The card number is not valid.' };
  const brand = detectBrand(number);
  if (!validExpiry(c.expMonth, c.expYear)) return { error: 'The card has expired or the expiry date is invalid.' };
  if (!validCvv(c.cvv, brand)) return { error: brand === 'Amex' ? 'CVV must be 4 digits.' : 'CVV must be 3 digits.' };
  return { number, brand, last4: number.slice(-4), month: Number(c.expMonth), year: Number(c.expYear), name };
}

const newReference = () => 'pay_' + crypto.randomBytes(9).toString('base64url');
const newToken = () => 'tok_' + crypto.randomBytes(18).toString('base64url');

/** Pretend to call a payment provider. Saved cards are charged by token, new cards by number. */
async function charge({ number, token, amountCents }) {
  await new Promise((r) => setImmediate(r)); // simulate network hop
  if (!Number.isInteger(amountCents) || amountCents <= 0) return { ok: false, message: 'Invalid amount.' };
  if (number && DECLINE_CARDS.has(number)) return { ok: false, message: 'Your card was declined by the bank.' };
  if (!number && !(typeof token === 'string' && token.startsWith('tok_'))) return { ok: false, message: 'Payment method is not valid.' };
  return { ok: true, reference: newReference(), token: newToken() };
}

module.exports = { luhn, detectBrand, validCvv, validExpiry, validateCard, charge };

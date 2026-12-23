'use strict';
/* Shared client code: API helper, safe DOM builder, toast, login/register modal.
 * Security notes:
 *  - No data from the server is ever inserted with innerHTML (only textContent / setAttribute).
 *  - Nothing sensitive is kept in localStorage; the session lives in an HttpOnly cookie.
 *  - State-changing requests send the per-session CSRF token. */
(function () {
  const state = { user: null, csrf: null };
  const listeners = [];

  async function api(method, url, body) {
    const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
    if (method !== 'GET') {
      opts.headers['Content-Type'] = 'application/json';
      if (state.csrf) opts.headers['X-CSRF-Token'] = state.csrf;
      opts.body = JSON.stringify(body || {});
    }
    let res;
    try { res = await fetch(url, opts); } catch { throw new Error('Network error. Please try again.'); }
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON */ }
    if (!res.ok) {
      if (res.status === 401 && state.user) { setUser(null); toast('Your session has expired. Please log in again.', 'error'); }
      const err = new Error((data && data.error) || 'Request failed.');
      err.status = res.status;
      throw err;
    }
    return data;
  }

  /** Safe element builder: strings become text nodes, never HTML. */
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, val] of Object.entries(attrs || {})) {
      if (val === false || val == null) continue;
      if (k === 'class') n.className = val;
      else if (k === 'text') n.textContent = val;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), val);
      else n.setAttribute(k, val === true ? '' : val);
    }
    for (const kid of kids.flat()) if (kid != null) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return n;
  }

  const money = (cents) => '$' + (cents / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const imgSrc = (name) => '/img/' + encodeURIComponent(/^[a-z0-9._-]+$/i.test(name) ? name : 'pokemon-card.jpg');

  let toastTimer;
  function toast(msg, kind) {
    let t = document.getElementById('toast');
    if (!t) { t = el('div', { id: 'toast', role: 'status', 'aria-live': 'polite' }); document.body.append(t); }
    t.className = kind || '';
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 4500);
  }

  function setUser(u) {
    state.user = u;
    state.csrf = u ? u.csrfToken : null;
    renderAuthBar();
    listeners.forEach((fn) => fn(u));
  }
  const onAuthChange = (fn) => listeners.push(fn);

  function renderAuthBar() {
    const login = document.getElementById('login-btn');
    const logout = document.getElementById('logout-btn');
    const disp = document.getElementById('user-display');
    if (!login) return;
    login.hidden = !!state.user;
    logout.hidden = !state.user;
    disp.hidden = !state.user;
    disp.textContent = state.user ? 'Hi, ' + state.user.username : '';
  }

  /* ---------- Login / Register modal (static markup only) ---------- */
  const MODAL_HTML = `
    <div class="login-modal" role="dialog" aria-modal="true" aria-label="Login or sign up">
      <button class="login-close-btn" type="button" aria-label="Close">&times;</button>
      <div class="pokemon-header"><br><div class="pokemon-logo">Legend Card Hub</div></div>
      <div class="toggle-container">
        <button class="toggle-btn active" id="login-toggle" type="button">Login</button>
        <button class="toggle-btn" id="signup-toggle" type="button">Sign Up</button>
        <div class="toggle-slider"></div>
      </div>
      <div id="login-form-container">
        <h2 class="form-title">Welcome back!</h2>
        <div id="login-error" class="error-message" role="alert"></div>
        <form id="login-form" autocomplete="on">
          <div class="form-group"><input type="text" id="login-identifier" class="form-input" placeholder="Username or Email" maxlength="254" autocomplete="username" required></div>
          <div class="form-group password-container">
            <input type="password" id="login-password" class="form-input" placeholder="Password" maxlength="128" autocomplete="current-password" required>
            <button type="button" class="password-toggle" data-target="login-password" aria-label="Show password">&#128065;</button>
          </div>
          <button type="submit" class="submit-btn">Login</button>
        </form>
      </div>
      <div id="signup-form-container" hidden>
        <h2 class="form-title">Join Legend Card Hub</h2>
        <div id="signup-error" class="error-message" role="alert"></div>
        <form id="signup-form" autocomplete="on">
          <div class="form-group"><input type="text" id="signup-username" class="form-input" placeholder="Username (3-20: letters, digits, _)" maxlength="20" autocomplete="username" required></div>
          <div class="form-group"><input type="email" id="signup-email" class="form-input" placeholder="Email Address" maxlength="254" autocomplete="email" required></div>
          <div class="form-group password-container">
            <input type="password" id="signup-password" class="form-input" placeholder="Create Password" maxlength="128" autocomplete="new-password" required>
            <button type="button" class="password-toggle" data-target="signup-password" aria-label="Show password">&#128065;</button>
          </div>
          <div class="pw-hint">At least 10 characters, with 3 of: lowercase, uppercase, digits, symbols.</div>
          <div class="form-group password-container">
            <input type="password" id="signup-confirm" class="form-input" placeholder="Confirm Password" maxlength="128" autocomplete="new-password" required>
          </div>
          <button type="submit" class="submit-btn">Sign Up</button>
        </form>
      </div>
    </div>`;

  let modal;
  function buildModal() {
    modal = el('div', { id: 'login-modal-container', class: 'login-modal-container' });
    modal.innerHTML = MODAL_HTML; // static string, contains no user data
    modal.hidden = true;
    document.body.append(modal);

    const $ = (id) => document.getElementById(id);
    const showTab = (signup) => {
      $('login-toggle').classList.toggle('active', !signup);
      $('signup-toggle').classList.toggle('active', signup);
      modal.querySelector('.toggle-slider').classList.toggle('signup', signup);
      $('login-form-container').hidden = signup;
      $('signup-form-container').hidden = !signup;
    };
    $('login-toggle').addEventListener('click', () => showTab(false));
    $('signup-toggle').addEventListener('click', () => showTab(true));
    modal.querySelector('.login-close-btn').addEventListener('click', closeModal);
    modal.addEventListener('click', (e) => { if (e.target === modal) closeModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !modal.hidden) closeModal(); });
    modal.querySelectorAll('.password-toggle').forEach((b) => b.addEventListener('click', () => {
      const i = $(b.dataset.target);
      i.type = i.type === 'password' ? 'text' : 'password';
    }));

    const showErr = (id, msg) => { const e = $(id); e.textContent = msg; e.style.display = 'block'; };
    const hideErr = (id) => { $(id).style.display = 'none'; };

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault(); hideErr('login-error');
      try {
        const r = await api('POST', '/api/auth/login', { identifier: $('login-identifier').value, password: $('login-password').value });
        $('login-form').reset(); closeModal(); setUser(r.user); toast('Welcome back, ' + r.user.username + '!', 'ok');
      } catch (err) { showErr('login-error', err.message); }
    });

    $('signup-form').addEventListener('submit', async (e) => {
      e.preventDefault(); hideErr('signup-error');
      if ($('signup-password').value !== $('signup-confirm').value) return showErr('signup-error', 'Passwords do not match.');
      try {
        const r = await api('POST', '/api/auth/register', { username: $('signup-username').value, email: $('signup-email').value, password: $('signup-password').value });
        $('signup-form').reset(); closeModal(); setUser(r.user); toast('Account created. Welcome, ' + r.user.username + '!', 'ok');
      } catch (err) { showErr('signup-error', err.message); }
    });
  }
  function openModal() { if (!modal) buildModal(); modal.hidden = false; modal.style.display = 'flex'; const f = document.getElementById('login-identifier'); if (f) f.focus(); }
  function closeModal() { if (modal) { modal.hidden = true; modal.style.display = 'none'; } }

  async function init() {
    document.getElementById('login-btn')?.addEventListener('click', openModal);
    document.getElementById('logout-btn')?.addEventListener('click', async () => {
      try { await api('POST', '/api/auth/logout', {}); } catch { /* ignore */ }
      setUser(null); toast('You have been logged out.', 'ok');
      if (document.body.dataset.requiresAuth) location.href = '/';
    });
    try { const r = await api('GET', '/api/me'); setUser(r.user); } catch { setUser(null); }
  }

  window.LCH = { api, el, money, imgSrc, toast, state, onAuthChange, openLogin: openModal,
    ready: new Promise((res) => document.addEventListener('DOMContentLoaded', () => init().then(res))) };
})();

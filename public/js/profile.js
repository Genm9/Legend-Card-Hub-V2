'use strict';
(async function () {
  const { api, el, money, toast, state } = window.LCH;
  await window.LCH.ready;
  const $ = (id) => document.getElementById(id);
  const date = (ms) => new Date(ms).toLocaleString();

  function table(node, headers, rows) {
    node.replaceChildren(
      el('thead', {}, el('tr', {}, headers.map((h) => el('th', { text: h })))),
      el('tbody', {}, rows.length ? rows : el('tr', {}, el('td', { colspan: headers.length, text: 'Nothing here yet.' }))));
  }

  function showTab(name) {
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
    ['overview', 'listings', 'bids', 'payments', 'security', 'admin'].forEach((n) => { $('tab-' + n).hidden = n !== name; });
    if (name === 'overview') loadOverview();
    if (name === 'listings') loadListings();
    if (name === 'bids') loadBids();
    if (name === 'payments') loadPayments();
    if (name === 'admin') loadAudit();
  }
  document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));
  $('need-login-btn').addEventListener('click', () => window.LCH.openLogin());

  async function loadOverview() {
    const u = state.user;
    const [l, b] = await Promise.all([api('GET', '/api/me/listings'), api('GET', '/api/me/bids')]);
    $('tab-overview').replaceChildren(
      el('h2', { text: 'Overview' }),
      el('p', {}, el('strong', { text: 'Username: ' }), u.username, ' ', el('span', { class: 'badge' + (u.role === 'admin' ? ' admin' : ''), text: u.role })),
      el('p', {}, el('strong', { text: 'Email: ' }), u.email),
      el('p', {}, el('strong', { text: 'Member since: ' }), date(u.createdAt)),
      el('p', { text: `Active/sold listings: ${l.listings.length}. Auctions you have bid on: ${b.bids.length}.` }));
  }

  async function loadListings() {
    const { listings } = await api('GET', '/api/me/listings');
    table($('listings-table'), ['Card', 'Price', 'Status', ''], listings.map((c) => {
      const del = c.status === 'active' ? el('button', { type: 'button', class: 'btn danger', text: 'Remove' }) : null;
      if (del) del.addEventListener('click', async () => {
        if (!confirm('Remove this listing?')) return;
        try { await api('DELETE', '/api/cards/' + c.id); toast('Listing removed.', 'ok'); } catch (e) { toast(e.message, 'error'); }
        loadListings();
      });
      return el('tr', {}, el('td', { text: c.name }), el('td', { text: money(c.priceCents) }), el('td', { text: c.status }), el('td', {}, del));
    }));
  }

  async function loadBids() {
    const d = await api('GET', '/api/me/bids');
    table($('bids-table'), ['Card', 'My highest bid', 'Current bid', 'Result / ends'], d.bids.map((b) => {
      const ended = b.endsAt <= d.serverTime;
      const res = ended ? (b.winning ? 'Won' : 'Lost') : (b.winning ? 'Winning' : 'Outbid');
      return el('tr', {}, el('td', { text: b.name }), el('td', { text: money(b.myBidCents) }), el('td', { text: money(b.currentCents) }),
        el('td', { class: b.winning ? 'winning' : 'losing', text: res + (ended ? '' : ' (ends ' + date(b.endsAt) + ')') }));
    }));
  }

  async function loadPayments() {
    const [m, p] = await Promise.all([api('GET', '/api/me/payment-methods'), api('GET', '/api/me/payments')]);
    table($('methods-table'), ['Card', 'Expires', 'Holder', ''], m.methods.map((x) => {
      const del = el('button', { type: 'button', class: 'btn danger', text: 'Remove' });
      del.addEventListener('click', async () => {
        if (!confirm('Remove this saved card?')) return;
        try { await api('DELETE', '/api/me/payment-methods/' + x.id); toast('Card removed.', 'ok'); } catch (e) { toast(e.message, 'error'); }
        loadPayments();
      });
      return el('tr', {}, el('td', { text: `${x.brand} •••• ${x.last4}` }), el('td', { text: String(x.expMonth).padStart(2, '0') + '/' + x.expYear }), el('td', { text: x.holder }), el('td', {}, del));
    }));
    table($('payments-table'), ['Date', 'Item', 'Amount', 'Card', 'Status', 'Reference'],
      p.payments.map((x) => el('tr', {}, el('td', { text: date(x.createdAt) }), el('td', { text: x.item }), el('td', { text: money(x.amountCents) }),
        el('td', { text: `${x.brand} •••• ${x.last4}` }), el('td', { class: x.status === 'paid' ? 'winning' : 'losing', text: x.status }), el('td', { text: x.reference || '-' }))));
  }

  async function loadAudit() {
    try {
      const { events } = await api('GET', '/api/admin/audit');
      table($('audit-table'), ['Time', 'User', 'Event', 'Detail', 'IP'],
        events.map((e) => el('tr', {}, el('td', { text: date(e.ts) }), el('td', { text: e.username || '-' }), el('td', { text: e.event }), el('td', { text: e.detail || '' }), el('td', { text: e.ip || '' }))));
    } catch (e) { toast(e.message, 'error'); }
  }

  $('listing-form').addEventListener('submit', async (ev) => {
    ev.preventDefault(); $('listing-error').textContent = '';
    try {
      await api('POST', '/api/cards', { name: $('l-name').value, description: $('l-desc').value, price: $('l-price').value.trim() });
      $('listing-form').reset(); toast('Listing created.', 'ok'); loadListings();
    } catch (e) { $('listing-error').textContent = e.message; }
  });

  $('pw-form').addEventListener('submit', async (ev) => {
    ev.preventDefault(); $('pw-error').textContent = '';
    try {
      await api('POST', '/api/me/password', { currentPassword: $('pw-current').value, newPassword: $('pw-new').value });
      $('pw-form').reset(); toast('Password updated. Other devices were logged out.', 'ok');
    } catch (e) { $('pw-error').textContent = e.message; }
  });

  $('auction-form').addEventListener('submit', async (ev) => {
    ev.preventDefault(); $('admin-error').textContent = '';
    try {
      await api('POST', '/api/admin/auctions', { name: $('a-name').value, description: $('a-desc').value, startPrice: $('a-start').value.trim(), durationHours: Number($('a-hours').value) });
      $('auction-form').reset(); toast('Auction created.', 'ok'); loadAudit();
    } catch (e) { $('admin-error').textContent = e.message; }
  });

  function refresh() {
    const u = state.user;
    $('need-login').hidden = !!u;
    $('profile-area').hidden = !u;
    $('admin-tab').hidden = !(u && u.role === 'admin');
    if (u) showTab('overview');
  }
  window.LCH.onAuthChange(refresh);
  refresh();
})();

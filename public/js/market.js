'use strict';
(async function () {
  const { api, el, money, imgSrc, toast, state } = window.LCH;
  await window.LCH.ready;
  const list = document.getElementById('card-listings');
  const status = document.getElementById('market-status');
  const search = document.getElementById('search');
  const filter = document.getElementById('filter');

  async function load() {
    const q = new URLSearchParams({ q: search.value.trim(), filter: filter.value });
    try {
      const { cards } = await api('GET', '/api/cards?' + q);
      list.replaceChildren(...cards.map(render));
      status.textContent = cards.length ? '' : 'No cards found matching your criteria.';
    } catch (e) { status.textContent = e.message; }
  }

  function render(c) {
    const btn = el('button', { type: 'button', class: 'buy-now-btn', disabled: c.mine, text: c.mine ? 'Your listing' : 'Buy Now' });
    btn.addEventListener('click', () => buy(c, btn));
    return el('div', { class: 'card-item' },
      el('img', { src: imgSrc(c.image), alt: c.name, loading: 'lazy' }),
      el('h3', { text: c.name }),
      el('p', { text: 'Price: ' + money(c.priceCents) }),
      el('p', { class: 'seller-line', text: 'Seller: ' + c.seller }),
      c.description ? el('p', { class: 'seller-line', text: c.description }) : null,
      btn);
  }

  async function buy(c, btn) {
    if (!state.user) { toast('Please log in to buy.', 'error'); return window.LCH.openLogin(); }
    btn.disabled = true;
    const r = await window.LCH.checkout(c);   // payment is processed on the server
    if (r.ok) toast(`Payment of ${money(r.payment.amountCents)} approved (${r.payment.brand} ending ${r.payment.last4}).`, 'ok');
    else if (r.error) toast(r.error, 'error');
    load();
  }

  let t;
  search.addEventListener('input', () => { clearTimeout(t); t = setTimeout(load, 250); });
  filter.addEventListener('change', load);
  window.LCH.onAuthChange(load);
  load();
})();

'use strict';
(async function () {
  const { api, el, money, imgSrc, toast, state } = window.LCH;
  await window.LCH.ready;
  const list = document.getElementById('auction-listings');
  const status = document.getElementById('auction-status');
  let offset = 0;          // server clock - client clock
  let minInc = 100;
  let editing = false;     // don't re-render while the user is typing a bid
  const timers = [];

  const fmtLeft = (ms) => {
    if (ms <= 0) return 'Auction ended';
    const s = Math.floor(ms / 1000), d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return 'Time left: ' + (d ? d + 'd ' : '') + h + 'h ' + m + 'm ' + (s % 60) + 's';
  };
  const nextMin = (a) => (a.currentCents == null ? a.startCents : a.currentCents + minInc);

  async function load() {
    if (editing) return;
    try {
      const d = await api('GET', '/api/auctions');
      offset = d.serverTime - Date.now(); minInc = d.minIncrementCents;
      document.getElementById('min-inc').textContent = money(minInc);
      timers.splice(0).forEach(clearInterval);
      list.replaceChildren(...d.auctions.map(render));
      status.textContent = d.auctions.length ? '' : 'No ongoing auctions right now.';
    } catch (e) { status.textContent = e.message; }
  }

  function render(a) {
    const input = el('input', { type: 'text', inputmode: 'decimal', class: 'bid-amount-input', placeholder: 'Enter bid amount', 'aria-label': 'Bid amount for ' + a.name, maxlength: '10' });
    input.addEventListener('focus', () => { editing = true; });
    input.addEventListener('blur', () => { editing = false; });
    const btn = el('button', { type: 'button', class: 'place-bid-btn', text: 'Place Bid' });
    btn.addEventListener('click', async () => {
      if (!state.user) { toast('Please log in to bid.', 'error'); return window.LCH.openLogin(); }
      btn.disabled = true;
      try { await api('POST', `/api/auctions/${a.id}/bid`, { amount: input.value.trim() }); toast('Bid placed!', 'ok'); editing = false; }
      catch (e) { toast(e.message, 'error'); }
      btn.disabled = false; load();
    });
    const left = el('p', { class: 'time-info', text: '' });
    const tick = () => { left.textContent = fmtLeft(a.endsAt - (Date.now() + offset)); };
    tick(); timers.push(setInterval(tick, 1000));
    return el('div', { class: 'auction-item' },
      el('img', { src: imgSrc(a.image), alt: a.name, loading: 'lazy' }),
      el('h3', { text: a.name }),
      el('p', { text: (a.currentCents == null ? 'Starting bid: ' + money(a.startCents) : 'Current bid: ' + money(a.currentCents)) + ' (' + a.bidCount + ' bids)' }),
      left,
      el('div', { class: 'bid-container' }, el('span', { class: 'currency-symbol', text: '$' }), input),
      el('p', { class: 'bid-hint', text: 'Minimum bid: ' + money(nextMin(a)) }),
      btn);
  }

  const reload = () => load();
  window.LCH.onAuthChange(reload);
  await reload();
  setInterval(load, 15000);
})();

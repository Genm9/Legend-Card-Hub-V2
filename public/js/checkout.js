'use strict';
/* Checkout dialog. Card data goes straight to the server over the API call and is never kept
 * in localStorage/cookies; the form is cleared as soon as the dialog closes. */
(function () {
  const { api, el, money, toast } = window.LCH;

  function parseExpiry(text) {
    const m = /^\s*(\d{1,2})\s*\/\s*(\d{2}|\d{4})\s*$/.exec(text);
    if (!m) return null;
    return { expMonth: Number(m[1]), expYear: m[2].length === 2 ? 2000 + Number(m[2]) : Number(m[2]) };
  }

  async function checkout(card) {
    let methods = [];
    try { methods = (await api('GET', '/api/me/payment-methods')).methods; } catch { /* treat as none */ }

    return new Promise((resolve) => {
      const overlay = el('div', { class: 'login-modal-container', role: 'presentation' });
      const err = el('div', { class: 'inline-error', role: 'alert' });
      const select = methods.length
        ? el('select', { id: 'co-method', class: 'form-input', 'aria-label': 'Payment method' },
            ...methods.map((m) => el('option', { value: String(m.id), text: `${m.brand} •••• ${m.last4} (exp ${String(m.expMonth).padStart(2, '0')}/${String(m.expYear).slice(-2)})` })),
            el('option', { value: 'new', text: 'Use a new card' }))
        : null;

      const f = {
        cvvSaved: el('input', { type: 'password', class: 'form-input', inputmode: 'numeric', maxlength: '4', autocomplete: 'cc-csc', placeholder: 'CVV', 'aria-label': 'CVV' }),
        name: el('input', { type: 'text', class: 'form-input', maxlength: '60', autocomplete: 'cc-name', placeholder: 'Name on card' }),
        number: el('input', { type: 'text', class: 'form-input', inputmode: 'numeric', maxlength: '23', autocomplete: 'cc-number', placeholder: 'Card number' }),
        exp: el('input', { type: 'text', class: 'form-input', inputmode: 'numeric', maxlength: '7', autocomplete: 'cc-exp', placeholder: 'MM/YY' }),
        cvv: el('input', { type: 'password', class: 'form-input', inputmode: 'numeric', maxlength: '4', autocomplete: 'cc-csc', placeholder: 'CVV' }),
        save: el('input', { type: 'checkbox', id: 'co-save' })
      };
      f.number.addEventListener('input', () => {
        const d = f.number.value.replace(/\D/g, '').slice(0, 19);
        f.number.value = d.replace(/(.{4})/g, '$1 ').trim();
      });

      const savedBox = el('div', { class: 'form-group' }, f.cvvSaved);
      const newBox = el('div', {},
        el('div', { class: 'form-group' }, f.name),
        el('div', { class: 'form-group' }, f.number),
        el('div', { class: 'checkout-row' }, el('div', { class: 'form-group' }, f.exp), el('div', { class: 'form-group' }, f.cvv)),
        el('label', { class: 'checkout-save' }, f.save, ' Save this card for next time (we store only the last 4 digits)'));

      const usingSaved = () => select && select.value !== 'new';
      const sync = () => { savedBox.hidden = !usingSaved(); newBox.hidden = usingSaved(); };
      if (select) select.addEventListener('change', sync);
      sync();

      const payBtn = el('button', { type: 'submit', class: 'submit-btn', text: 'Pay ' + money(card.priceCents) });
      const cancel = el('button', { type: 'button', class: 'btn-link', text: 'Cancel' });
      const form = el('form', { autocomplete: 'on' },
        select ? el('div', { class: 'form-group' }, select) : null,
        savedBox, newBox, err, payBtn, cancel);

      const box = el('div', { class: 'login-modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Checkout' },
        el('h2', { class: 'form-title', text: 'Checkout' }),
        el('p', { class: 'checkout-item', text: `${card.name} — ${money(card.priceCents)}` }),
        form,
        el('p', { class: 'pw-hint', text: 'Demo gateway — approved: 4242 4242 4242 4242, declined: 4000 0000 0000 0002. Any future expiry, CVV 123. Real card numbers must not be used.' }));
      overlay.append(box);

      const close = (result) => {
        form.reset(); f.number.value = ''; f.cvv.value = ''; f.cvvSaved.value = '';
        document.removeEventListener('keydown', onKey);
        overlay.remove(); resolve(result);
      };
      const onKey = (e) => { if (e.key === 'Escape') close({ ok: false }); };
      document.addEventListener('keydown', onKey);
      cancel.addEventListener('click', () => close({ ok: false }));
      overlay.addEventListener('click', (e) => { if (e.target === overlay) close({ ok: false }); });

      form.addEventListener('submit', async (e) => {
        e.preventDefault(); err.textContent = '';
        let payload;
        if (usingSaved()) {
          payload = { paymentMethodId: Number(select.value), cvv: f.cvvSaved.value.trim() };
        } else {
          const ex = parseExpiry(f.exp.value);
          if (!ex) { err.textContent = 'Enter the expiry as MM/YY.'; return; }
          payload = { card: { name: f.name.value, number: f.number.value, ...ex, cvv: f.cvv.value.trim() }, save: f.save.checked };
        }
        payBtn.disabled = true; payBtn.textContent = 'Processing…';
        try {
          const r = await api('POST', `/api/cards/${card.id}/buy`, payload);
          close({ ok: true, payment: r.payment });
        } catch (ex) {
          err.textContent = ex.message; payBtn.disabled = false; payBtn.textContent = 'Pay ' + money(card.priceCents);
          f.cvv.value = ''; f.cvvSaved.value = '';
          if (ex.status === 409 || ex.status === 404 || ex.status === 401) close({ ok: false, error: ex.message });
        }
      });

      document.body.append(overlay);
      overlay.style.display = 'flex';
      (select || f.name).focus();
    });
  }
  window.LCH.checkout = checkout;
})();

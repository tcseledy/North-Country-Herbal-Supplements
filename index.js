// ─── STRIPE SETUP ─────────────────────────────────────
    let stripe = null;
    let elements = null;
    let cardElement = null;

    const stripeReady = fetch('/api/stripe-config')
      .then(r => r.json())
      .then(cfg => {
        if (!cfg.publishableKey || typeof Stripe !== 'function') throw new Error(cfg.message || 'Card payments are not configured.');
        stripe = Stripe(cfg.publishableKey);
        elements = stripe.elements();
        cardElement = elements.create('card', {
          style: {
            base: { fontSize: '14px', color: '#333', '::placeholder': { color: '#aaa' } },
            invalid: { color: '#dc3545' }
          }
        });
        cardElement.mount('#stripe-card-element');
        cardElement.on('change', e => {
          const errEl = document.getElementById('stripe-card-errors');
          if (e.error) { errEl.textContent = e.error.message; errEl.style.display = 'block'; }
          else { errEl.style.display = 'none'; }
        });
      }).catch(err => { showError(err.message || 'Unable to load card payments.'); return false; });

    // SECURITY: Escape all user-controlled strings before inserting into innerHTML
    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    }

    let cart = [];
    let currentTaxRate = 0.00;
    let _allowLeave = false;

    try { cart = JSON.parse(localStorage.getItem("user_cart")) || []; } catch(e) {}

    // SECURITY: Sanitize cart items loaded from localStorage
    if (!Array.isArray(cart)) cart = [];
    cart = cart.filter(item =>
      item && typeof item.name === 'string' && item.name.trim() &&
      typeof item.price === 'number' && item.price > 0 && item.price < 10000
    );

    // ─── ERROR BANNER ─────────────────────────────────────
    function showError(msg) {
      const el = document.getElementById('err-banner');
      el.innerHTML = `<i class="fa-solid fa-triangle-exclamation me-2"></i>${escapeHtml(msg)}`;
      el.setAttribute('style',
        'display:block!important;background:#fff5f5;border:1.5px solid #f5c2c7;' +
        'border-radius:8px;padding:12px 16px;font-size:13px;color:#842029;margin-bottom:16px;'
      );
      el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    function hideError() {
      document.getElementById('err-banner').setAttribute('style', 'display:none!important');
    }

    // ─── PLACE ORDER API ──────────────────────────────────
    function placeOrder(paymentIntentId) {
      return fetch('/api/place-order', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paymentIntentId })
      })
      .then(async res => {
        const data = await res.json();
        if (!res.ok || !data.success) {
          throw new Error(data.error || 'Order failed');
        }
        return data.orderId;
      });
    }

    // ─── NAVBAR ──────────────────────────────────────────
    function renderNavbarState() {
      const nav = document.getElementById("navbar-controls");
      if (!nav) return;
      let u = null;
      try { u = JSON.parse(localStorage.getItem("active_user")); } catch {}
      // SECURITY: escapeHtml on u.name prevents XSS if name contains HTML
      nav.innerHTML = u
        ? `<span class="user-greeting">Hi, ${escapeHtml(u.name)}</span>
           <a href="index.html" class="login nav-active-page">Checkout</a>
           <a href="#" class="login logout-link">Log-out</a>`
        : `<a href="index.html" class="login nav-active-page">Checkout</a>
           <a href="login.html" class="login">Log-in</a>
           <a href="signup.html" class="signup">Sign-up</a>`;
    }

    // ─── TAX LOOKUP + ADDRESS VALIDATION ─────────────────
    async function checkTax() {
      const zip    = document.getElementById('cust-zip').value.trim();
      const street = document.getElementById('cust-street').value.trim();
      const statusBanner = document.getElementById("geo-status");
      const zipField    = document.getElementById('cust-zip');
      const streetField = document.getElementById('cust-street');

      if (!street) {
        streetField.classList.add('is-invalid');
        return;
      }
      streetField.classList.remove('is-invalid');

      if (!zip || !/^\d{5}(-\d{4})?$/.test(zip)) {
        zipField.classList.add('is-invalid');
        return;
      }
      zipField.classList.remove('is-invalid');

      statusBanner.className = "alert alert-info d-block mb-4";
      statusBanner.innerHTML = `<i class="fa-solid fa-spinner fa-spin me-2"></i> Validating address...`;
      statusBanner.style.display = '';

      try {
        // Step 1: Validate address via US Census Geocoder
        const addrRes = await fetch('/api/validate-address', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ street, zip })
        });
        const addrData = await addrRes.json();

        if (!addrData.success) {
          statusBanner.className = "alert alert-danger d-block mb-4";
          statusBanner.innerHTML = `<i class="fa-solid fa-triangle-exclamation me-2"></i> ${escapeHtml(addrData.error)}`;
          streetField.classList.add('is-invalid');
          return;
        }

        streetField.classList.remove('is-invalid');
        document.getElementById('cust-city').removeAttribute('readonly');
        document.getElementById('cust-state').removeAttribute('readonly');
        if (addrData.city)  document.getElementById('cust-city').value  = addrData.city;
        if (addrData.state) document.getElementById('cust-state').value = addrData.state;

        // Step 2: Tax lookup using verified ZIP
        const taxRes = await fetch('/api/calculate-tax', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          // Use the customer's original ZIP for tax calculation.
          body: JSON.stringify({ address: zip, zipCode: zip })
        });
        const taxData = await taxRes.json();

        if (taxData.success) {
          currentTaxRate = taxData.taxDetails.combinedRate;
          statusBanner.className = "alert alert-success d-block mb-4";
          statusBanner.innerHTML = `<i class="fa-solid fa-circle-check me-2"></i> Address verified: <strong>${escapeHtml(addrData.matchedAddress)}</strong> — ${(currentTaxRate * 100).toFixed(2)}% tax applied.`;
        } else {
          currentTaxRate = 0;
          statusBanner.className = "alert alert-warning d-block mb-4";
          statusBanner.textContent = "No tax data for this ZIP. Payment cannot proceed with this ZIP.";
        }
        renderOrderSummary();
      } catch (err) {
        statusBanner.className = "alert alert-warning d-block mb-4";
        statusBanner.innerHTML = `<i class="fa-solid fa-triangle-exclamation me-2"></i> Validation service offline — please verify your address manually.`;
        currentTaxRate = 0;
        document.getElementById('cust-city').removeAttribute('readonly');
        document.getElementById('cust-state').removeAttribute('readonly');
        renderOrderSummary();
      }
    }

    // ─── ORDER SUMMARY ────────────────────────────────────
    function renderOrderSummary() {
      const container = document.getElementById("cart-items-container");
      if (!container) return;
      container.innerHTML = "";
      let subtotal = 0;

      if (!cart.length) {
        container.innerHTML = `<div class="text-muted fst-italic py-2 small">Your cart is empty.</div>`;
      } else {
        cart.forEach((item, index) => {
          subtotal += item.price;
          const el = document.createElement("div");
          el.className = "d-flex justify-content-between align-items-center mb-2 pb-2 border-bottom border-light text-secondary small";
          // SECURITY: escapeHtml on item.name (came from localStorage, user-controlled)
          el.innerHTML = `
            <div>
              <div class="fw-bold text-dark">${escapeHtml(item.name)}</div>
              <button type="button" data-remove="${index}" class="btn btn-link btn-sm p-0 text-danger text-decoration-none" style="font-size:11px;">✕ Remove</button>
            </div>
            <span class="fw-semibold text-dark">$${item.price.toFixed(2)}</span>`;
          container.appendChild(el);
        });
      }

      const taxCost = subtotal * currentTaxRate;
      const grandTotal = subtotal + taxCost;
      document.getElementById('cart-count').textContent = cart.length;
      document.getElementById('summary-subtotal').textContent = `$${subtotal.toFixed(2)}`;
      document.getElementById('summary-tax').textContent = `$${taxCost.toFixed(2)} (${(currentTaxRate * 100).toFixed(2)}%)`;
      document.getElementById('summary-total').textContent = `$${grandTotal.toFixed(2)}`;
      const payBtn = document.querySelector(".pay-btn");
      if (payBtn) payBtn.innerHTML = `<i class="fa-solid fa-lock me-2"></i> Pay $${grandTotal.toFixed(2)}`;
    }

    function removeFromCart(i) {
      if (paymentBusy || confirmedPaymentId) return;
      cart.splice(i, 1);
      localStorage.setItem("user_cart", JSON.stringify(cart));
      renderOrderSummary();
    }

    // ─── VALIDATION ───────────────────────────────────────
    function validateField(el) {
      const empty = !el.value.trim();
      const badEmail = el.type === 'email' && !empty && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(el.value.trim());
      const invalid = empty || badEmail;
      el.classList.toggle('is-invalid', invalid);
      el.classList.toggle('is-valid', !invalid);
      const fb = el.nextElementSibling;
      if (fb && fb.classList.contains('invalid-feedback')) {
        fb.style.display = invalid ? 'block' : 'none';
      }
      return !invalid;
    }

    function validateContactFields(fullAddress = true) {
      const fields = fullAddress
        ? ['cust-name', 'cust-email', 'cust-street', 'cust-zip', 'cust-city', 'cust-state']
        : ['cust-name', 'cust-email'];
      let ok = true;
      fields.forEach(id => { if (!validateField(document.getElementById(id))) ok = false; });
      return ok;
    }

    // ─── FORM SUBMIT ──────────────────────────────────────
    let paymentBusy = false;
    let confirmedPaymentId = null;
    let paymentQuote = null;
    async function handleFormSubmit(event) {
      event.preventDefault();
      if (paymentBusy) return;
      hideError();
      if (!cart.length) return showError('Your cart is empty.');
      if (!confirmedPaymentId && (!validateContactFields(true) || !validateField(document.getElementById('card-name')))) {
        return showError('Please fill in all highlighted fields.');
      }
      paymentBusy = true;
      const payBtn = document.querySelector('.pay-btn');
      payBtn.disabled = true;
      try {
        await stripeReady;
        await catalogReady;
        if (!stripe || !cardElement) throw new Error('Card payments are unavailable. Please reload and try again.');
        if (!confirmedPaymentId) {
          payBtn.textContent = 'Processing…';
          const response = await fetch('/api/create-payment-intent', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(await checkoutPayload())
          });
          const data = await response.json();
          if (!response.ok || !data.clientSecret) throw new Error(data.error || 'Unable to start payment.');
          paymentQuote = data;
          document.getElementById('summary-subtotal').textContent = `$${data.subtotal.toFixed(2)}`;
          document.getElementById('summary-tax').textContent = `$${data.tax.toFixed(2)}`;
          document.getElementById('summary-total').textContent = `$${data.total.toFixed(2)}`;
          if (!window.confirm(`Confirm payment of $${data.total.toFixed(2)} including $${data.tax.toFixed(2)} tax?`)) return;
          const result = await stripe.confirmCardPayment(data.clientSecret, {
            payment_method: { card: cardElement, billing_details: {
              name: document.getElementById('card-name').value.trim(),
              email: document.getElementById('cust-email').value.trim()
            } }
          });
          if (result.error) throw new Error(result.error.message);
          if (result.paymentIntent?.status !== 'succeeded') throw new Error('Payment is not complete.');
          confirmedPaymentId = result.paymentIntent.id;
        }
        const orderId = await placeOrder(confirmedPaymentId);
        clearFormDraft();
        _allowLeave = true;
        showOrderConfirmation(orderId);
      } catch (err) {
        showError(confirmedPaymentId
          ? `Payment succeeded, but saving the order failed. Click Retry saving order; do not pay again. Reference: ${confirmedPaymentId}. ${err.message}`
          : err.message || 'Payment failed.');
      } finally {
        paymentBusy = false;
        payBtn.disabled = false;
        payBtn.textContent = confirmedPaymentId ? 'Retry saving order' : 'Pay';
      }
    }

    // ─── ORDER CONFIRMATION ───────────────────────────────
    function showOrderConfirmation(orderId) {
      const subtotal = paymentQuote.subtotal;
      const taxCost = paymentQuote.tax;
      const total = paymentQuote.total;
      const snap     = [...cart];

      document.getElementById("checkout-layout").style.display = "none";
      document.getElementById("order-confirmation").style.display = "block";
      window.scrollTo({ top: 0, behavior: 'smooth' });

      // SECURITY: escapeHtml on item.name
      document.getElementById("confirm-items-list").innerHTML = snap.map(i =>
        `<div class="confirm-row"><span class="text-dark fw-semibold">${escapeHtml(i.name)}</span><span class="text-dark">$${i.price.toFixed(2)}</span></div>`
      ).join('');
      document.getElementById("confirm-subtotal").textContent = `$${subtotal.toFixed(2)}`;
      document.getElementById("confirm-tax").textContent      = `$${taxCost.toFixed(2)} `;
      document.getElementById("confirm-total").textContent    = `$${total.toFixed(2)}`;
      if (orderId) {
        document.getElementById("confirm-order-id").textContent = `Order #${orderId}`;
      }

      localStorage.setItem("user_cart", JSON.stringify([]));
      cart = [];
    }

    // ─── FORM PERSISTENCE ─────────────────────────────────
    const PERSIST_FIELDS = ['cust-name','cust-email','cust-street','cust-zip','cust-city','cust-state'];
    const PERSIST_KEY = 'checkout_form_draft';

    function saveFormDraft() {
      const draft = {};
      PERSIST_FIELDS.forEach(id => { draft[id] = document.getElementById(id)?.value || ''; });
      localStorage.setItem(PERSIST_KEY, JSON.stringify(draft));
    }
    function restoreFormDraft() {
      try {
        const draft = JSON.parse(localStorage.getItem(PERSIST_KEY));
        if (!draft) return;
        PERSIST_FIELDS.forEach(id => {
          const el = document.getElementById(id);
          if (el && draft[id]) el.value = draft[id];
        });
      } catch(e) {}
    }
    function clearFormDraft() {
      localStorage.removeItem(PERSIST_KEY);
    }

    // ─── INIT ─────────────────────────────────────────────
    document.addEventListener("DOMContentLoaded", () => {
      renderNavbarState();

      document.addEventListener('click', async event => {
        const logoutLink = event.target.closest('.logout-link');
        if (!logoutLink) return;
        event.preventDefault();
        try {
          const response = await fetch('/api/logout', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}' });
          if (!response.ok) throw new Error('Logout failed. Please try again.');
          localStorage.removeItem('active_user');
          window.location.href = 'home.html';
        } catch (error) { showError(error.message); }
      });

      renderOrderSummary();
      restoreFormDraft();

      PERSIST_FIELDS.forEach(id => {
        document.getElementById(id)?.addEventListener('input', saveFormDraft);
      });

      const ccWrapper   = document.getElementById('credit-card-fields-wrapper');
      const externalNote = document.getElementById('external-payment-note');
      const payWarning  = document.getElementById('payment-info-warning');


      function showPayWarning() {
        payWarning.style.setProperty('display', 'flex', 'important');
        payWarning.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        setTimeout(() => payWarning.style.setProperty('display', 'none', 'important'), 4000);
      }

      document.querySelectorAll('.payment-selector-radio').forEach(radio => {
        radio.addEventListener('change', e => {
          const isCard = e.target.value === 'card';
          if (!isCard) {
            const name  = document.getElementById('cust-name').value.trim();
            const email = document.getElementById('cust-email').value.trim();
            if (!name || !email) {
              document.getElementById('pay-card').checked = true;
              showPayWarning();
              if (!name)  document.getElementById('cust-name').classList.add('is-invalid');
              if (!email) document.getElementById('cust-email').classList.add('is-invalid');
              return;
            }
          }
          ccWrapper.style.display    = isCard ? 'flex'  : 'none';
          externalNote.style.display = isCard ? 'none'  : 'block';
          ccWrapper.querySelectorAll('input').forEach(i => {
            isCard ? i.setAttribute('required','') : i.removeAttribute('required');
            i.classList.remove('is-invalid','is-valid');
          });
        });
      });


      document.querySelectorAll('.form-control').forEach(field => {
        field.addEventListener('blur', () => {
          if (!field.value.trim()) return;
          validateField(field);
        });
      });

      const contactFieldIds = ['cust-name','cust-email','cust-street','cust-zip','cust-city','cust-state'];
      function hasPartialInput() {
        const filled  = contactFieldIds.filter(id => document.getElementById(id)?.value.trim());
        const missing = contactFieldIds.filter(id => !document.getElementById(id)?.value.trim());
        return filled.length > 0 && missing.length > 0;
      }
      function checkoutVisible() {
        return document.getElementById('checkout-layout').style.display !== 'none';
      }

      document.addEventListener('click', e => {
        const link = e.target.closest('a[href]');
        if (!link) return;
        const href = link.getAttribute('href');
        if (!href || href === '#' || href.startsWith('javascript:')) return;
        if (!checkoutVisible() || !hasPartialInput()) return;
        e.preventDefault();
        const dest = link.href;
        if (confirm("You have an unfinished checkout. Are you sure you want to leave?")) {
          _allowLeave = true;
          window.location.href = dest;
        }
      });

      window.addEventListener('beforeunload', e => {
        if (_allowLeave || !checkoutVisible() || !hasPartialInput()) return;
        e.preventDefault();
        e.returnValue = '';
      });
    });

document.querySelector('[data-handler="0"]').addEventListener('submit', event => { handleFormSubmit(event); });
document.querySelector('[data-handler="1"]').addEventListener('click', event => { checkTax(); });
document.addEventListener('click', event => {
    const button = event.target.closest('[data-remove]');
    if (button) removeFromCart(Number(button.dataset.remove));
  });

    async function checkoutPayload() {
      const payload = {items: cart.map(item => ({name: item.name})), zipCode: document.getElementById('cust-zip').value.trim(),
        customer: Object.fromEntries(['name', 'email', 'street', 'city', 'state'].map(key => [key, document.getElementById('cust-' + key).value.trim()]))};
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(payload)));
      const fingerprint = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      let saved; try { saved = JSON.parse(sessionStorage.getItem('checkout_attempt')); } catch {}
      if (saved?.fingerprint === fingerprint && Date.now() - saved.created > 20 * 3600000) {
        throw new Error('This checkout attempt has expired. Check your payment status before starting another purchase in a new tab.');
      }
      if (!saved || saved.fingerprint !== fingerprint) saved = {fingerprint, id: crypto.randomUUID(), created: Date.now()};
      sessionStorage.setItem('checkout_attempt', JSON.stringify(saved));
      return {...payload, checkoutAttempt: saved.id};
    }

    const catalogReady = fetch('/api/catalog').then(r => { if (!r.ok) throw new Error('Catalog unavailable.'); return r.json(); }).then(({products}) => {
      cart = cart.filter(item => Object.hasOwn(products, item.name)).map(item => ({name: item.name, price: products[item.name] / 100}));
      localStorage.setItem('user_cart', JSON.stringify(cart)); renderOrderSummary();
    });
    catalogReady.catch(error => showError(error.message));

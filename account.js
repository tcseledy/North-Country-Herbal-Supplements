'use strict';
(() => {
  let token = new URLSearchParams(window.location.hash.slice(1)).get('token') || '';
  // Remove the bearer token from the visible URL/history before the user navigates away.
  if (window.location.hash || window.location.search) history.replaceState(null, '', window.location.pathname);
  const status = document.getElementById('status');
  function message(value, error = false) { status.textContent = value; status.dataset.error = String(error); }
  async function submit(form, endpoint, body, onSuccess) {
    const button = form.querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    message('Working…');
    try {
      const response = await fetch(endpoint, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
      const result = await response.json();
      if (!response.ok || !result.success) throw new Error(result.message || result.error || 'Please try again.');
      message(result.message);
      if (onSuccess) onSuccess();
    } catch (error) { message(error.message || 'Unable to connect. Please try again.', true); }
    finally { button.disabled = false; }
  }
  const forgot = document.getElementById('forgot-form');
  forgot?.addEventListener('submit', event => {
    event.preventDefault();
    submit(forgot, '/api/forgot-password', {email:forgot.elements.email.value.trim()});
  });
  const resend = document.getElementById('resend-form');
  resend?.addEventListener('submit', event => {
    event.preventDefault();
    submit(resend, '/api/resend-verification', {email:resend.elements.email.value.trim()});
  });
  const verify = document.getElementById('verify-form');
  if (verify) {
    verify.hidden = !/^[a-f0-9]{64}$/.test(token);
    verify.addEventListener('submit', event => {
      event.preventDefault();
      submit(verify, '/api/verify-email', {token}, () => {token=''; verify.hidden=true; resend.hidden=true;});
    });
  }
  const reset = document.getElementById('reset-form');
  if (reset) {
    if (!/^[a-f0-9]{64}$/.test(token)) {reset.hidden=true; message('Open the link from your reset email, or request a new link below.',true);}
    reset.addEventListener('submit', event => {
      event.preventDefault();
      const password = reset.elements.password.value;
      if (password !== reset.elements.confirmPassword.value) return message('The passwords do not match.',true);
      submit(reset, '/api/reset-password', {token,password}, () => {
        token=''; reset.reset(); reset.hidden=true; localStorage.removeItem('active_user');
      });
    });
  }
})();

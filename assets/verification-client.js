/* Shared transport; no OTP/proof/session secrets in persistent browser storage. */
(function () {
  'use strict';
  const normalize = (email) => email.trim().toLowerCase();
  const clients = new Map();
  function createClient(endpoint, transport = window.fetch.bind(window)) {
    if (clients.has(endpoint)) return clients.get(endpoint);
    let csrf = '';
    let sessionPromise;
    async function post(action, body, wpNonce = '') {
      const headers = { 'Content-Type': 'application/json', 'X-Zeg-Csrf': csrf };
      if (wpNonce) headers['X-WP-Nonce'] = wpNonce;
      const response = await transport(endpoint + action, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers,
        body: JSON.stringify(body),
      });
      const data = await response.json();
      if (!response.ok) {
        const error = new Error(data.message || 'Verification unavailable. Please try again.');
        error.code = data.code;
        error.details = data.data;
        throw error;
      }
      return data.success === true ? data.data : data;
    }
    async function request(action, body, wpNonce = '') {
      if (!sessionPromise) sessionPromise = post('session', {}, wpNonce).then((data) => { csrf = data.csrf; }).catch((error) => { sessionPromise = undefined; throw error; });
      await sessionPromise;
      try { return await post(action, body, wpNonce); }
      catch (error) {
        if (error.code !== 'zeg_turnstile_required' || !window.ZionEmailGuardTurnstile) throw error;
        const token = await window.ZionEmailGuardTurnstile.solve(error.details.turnstile);
        return post(action, { ...body, turnstile_token: token }, wpNonce);
      }
    }
    const client = { request };
    clients.set(endpoint, client);
    return client;
  }
  window.ZionEmailGuard = { normalize, createClient };
})();

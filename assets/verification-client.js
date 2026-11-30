/* Shared transport; no OTP/proof/session secrets in persistent browser storage. */
(function () {
  'use strict';
  const normalize = (email) => email.trim().toLowerCase();
  const clients = new Map();
  function createClient(endpoint, transport = window.fetch.bind(window)) {
    if (clients.has(endpoint)) return clients.get(endpoint);
    let csrf = '';
    let sessionPromise;
    async function post(action, body) {
      const response = await transport(endpoint + action, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', 'X-Zeg-Csrf': csrf },
        body: JSON.stringify(body),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.message || 'Verification unavailable. Please try again.');
      return data;
    }
    async function request(action, body) {
      if (!sessionPromise) sessionPromise = post('session', {}).then((data) => { csrf = data.csrf; }).catch((error) => { sessionPromise = undefined; throw error; });
      await sessionPromise;
      return post(action, body);
    }
    const client = { request };
    clients.set(endpoint, client);
    return client;
  }
  window.ZionEmailGuard = { normalize, createClient };
})();

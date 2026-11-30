/* Pseudonymous, best-effort observations. Never sends the email value or authorizes orders. */
(function () {
  'use strict';
  const config = window.zionEmailGuardJourneys;
  if (!config || !window.ZionEmailGuard) return;
  const client = window.ZionEmailGuard.createClient(config.endpoint);
  let emailRecorded = false;
  let available = true;
  function observe(stage) {
    if (!available) return;
    client.request('journey', { stage }).catch(() => {
      available = false;
      document.dispatchEvent(new CustomEvent('zeg:journey-unavailable'));
    });
  }
  observe(config.stage);
  const emailEntered = (input) => {
    if (!emailRecorded && input instanceof HTMLInputElement && input.type === 'email' && input.value.trim()) {
      emailRecorded = true;
      observe('email_entered');
    }
  };
  document.addEventListener('input', (event) => emailEntered(event.target));
  document.querySelectorAll('input[type="email"]').forEach(emailEntered);
  // React fields can mount after this script and can be prefilled from the customer.
  const timer = setInterval(() => {
    if (document.hidden) return;
    document.querySelectorAll('input[type="email"]').forEach(emailEntered);
    observe('heartbeat');
  }, 120000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) observe('heartbeat'); });
  window.addEventListener('pagehide', () => clearInterval(timer), { once: true });
})();

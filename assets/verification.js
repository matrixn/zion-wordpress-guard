/* Zion Email Guard: secrets stay in memory, never in URLs or browser storage. */
document.querySelectorAll('.zeg-widget').forEach((widget) => {
  const email = widget.querySelector('.zeg-email');
  const otp = widget.querySelector('.zeg-otp');
  const status = widget.querySelector('.zeg-status');
  const send = widget.querySelector('.zeg-send');
  const verify = widget.querySelector('.zeg-verify');
  let csrf = '';
  let flow = '';
  const request = async (action, body = {}) => {
    const response = await fetch(widget.dataset.endpoint + action, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Zeg-Csrf': csrf },
      body: JSON.stringify(body),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.message || 'Verification unavailable. Please try again.');
    return data;
  };
  const busy = (value) => { send.disabled = value; verify.disabled = value; };
  email.addEventListener('input', () => { flow = ''; status.textContent = ''; });
  send.addEventListener('click', async () => {
    if (!email.value || !email.checkValidity()) { email.reportValidity(); return; }
    busy(true);
    flow = '';
    try {
      csrf = (await request('session')).csrf;
      flow = (await request('challenge', { email: email.value, purpose: widget.dataset.purpose })).flow;
      status.textContent = 'Code sent. Check your inbox. You can request another code after 60 seconds.';
    } catch (error) { status.textContent = error.message; }
    finally { busy(false); }
  });
  verify.addEventListener('click', async () => {
    if (!flow) { status.textContent = 'Request a code first.'; return; }
    busy(true);
    try {
      await request('verify', { flow, otp: otp.value });
      otp.value = '';
      flow = '';
      status.textContent = 'Email verified. Continue with the same email address within 15 minutes.';
    } catch (error) { status.textContent = error.message; }
    finally { busy(false); }
  });
});

/* Native WooCommerce SlotFill and validation-store integration, plus the pre-render gate. */
(function () {
  'use strict';
  const config = window.zionEmailGuardBlocks;
  if (!config) return;
  const { createElement: h, createRoot, useState, useEffect, useRef, useId } = window.wp.element;
  const { __ } = window.wp.i18n;
  const { normalize, createClient } = window.ZionEmailGuard;
  const client = createClient(config.endpoint);
  const validationId = 'zion-email-guard-email';
  const verificationMessage = __('Verify your billing email before placing an order.', 'zion-email-guard');
  const validation = () => window.wp.data.dispatch(window.wc.wcBlocksData.validationStore);
  function setValidity(valid) {
    if (!config.native) return;
    if (valid) validation().clearValidationError(validationId);
    else validation().setValidationErrors({ [validationId]: { message: verificationMessage, hidden: false } });
  }
  async function resume(email) {
    // This cart-only endpoint persists the customer's verified address without touching orders.
    const response = await fetch(config.customerEndpoint, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Nonce: config.storeNonce, 'X-WP-Nonce': config.restNonce },
      body: JSON.stringify({ billing_address: { email } }),
    });
    if (!response.ok) throw new Error(__('Could not resume checkout. Reload the page and try again.', 'zion-email-guard'));
    // A full reload obtains fresh server authorization before WooCommerce renders/hydrates Checkout.
    window.location.reload();
  }
  function VerificationForm({ billingEmail }) {
    const [enteredEmail, setEmail] = useState('');
    const email = normalize(billingEmail ?? enteredEmail);
    const [otp, setOtp] = useState('');
    const [flow, setFlow] = useState('');
    const [busy, setBusy] = useState(false);
    const [verified, setVerified] = useState(false);
    const [message, setMessage] = useState(verificationMessage);
    const [cooldown, setCooldown] = useState(0);
    const revision = useRef(0);
    const emailRef = useRef(email);
    // User-action feedback belongs to the current email; background proof polling must not replace it.
    const actionFeedback = useRef(false);
    // Update during render so in-flight responses cannot authorize a newly edited email.
    emailRef.current = email;
    const inputId = useId();
    useEffect(() => {
      const epoch = ++revision.current;
      let live = true;
      actionFeedback.current = false;
      setFlow(''); setOtp(''); setVerified(false); setValidity(false);
      setMessage(verificationMessage);
      const check = async () => {
        if (!email || !email.includes('@')) return;
        try {
          const result = await client.request('status', { email, purpose: 'checkout' });
          if (!live || epoch !== revision.current) return;
          setVerified(result.verified === true); setValidity(result.verified === true);
          if (!actionFeedback.current) setMessage(result.verified ? __('Billing email verified.', 'zion-email-guard') : verificationMessage);
        } catch (error) {
          if (!live || epoch !== revision.current) return;
          setVerified(false); setValidity(false);
          if (!actionFeedback.current) setMessage(error.message);
        }
      };
      const debounce = setTimeout(check, 300);
      const interval = setInterval(check, 30000);
      const onFocus = () => { if (!document.hidden) check(); };
      document.addEventListener('visibilitychange', onFocus);
      return () => { live = false; clearTimeout(debounce); clearInterval(interval); document.removeEventListener('visibilitychange', onFocus); };
    }, [email]);
    useEffect(() => {
      if (!cooldown) return;
      const timer = setTimeout(() => setCooldown(cooldown - 1), 1000);
      return () => clearTimeout(timer);
    }, [cooldown]);
    async function sendCode() {
      const requestedEmail = email;
      actionFeedback.current = true;
      setBusy(true); setFlow(''); setVerified(false); setValidity(false);
      try {
        const result = await client.request('challenge', { email: requestedEmail, purpose: 'checkout' });
        if (emailRef.current !== requestedEmail) return;
        setFlow(result.flow); setCooldown(60);
        setMessage(__('Code sent. Check your inbox. The code expires in 10 minutes.', 'zion-email-guard'));
      } catch (error) { if (emailRef.current === requestedEmail) setMessage(error.message); }
      finally { setBusy(false); }
    }
    async function verifyCode() {
      const requestedEmail = email;
      actionFeedback.current = true;
      setBusy(true);
      try {
        await client.request('verify', { flow, otp });
        setOtp(''); setFlow('');
        if (emailRef.current !== requestedEmail) return;
        const result = await client.request('status', { email: requestedEmail, purpose: 'checkout' });
        if (!result.verified || emailRef.current !== requestedEmail) return;
        setMessage(__('Email verified. Opening checkout…', 'zion-email-guard'));
        await resume(requestedEmail);
      } catch (error) { if (emailRef.current === requestedEmail) setMessage(error.message); }
      finally { setBusy(false); }
    }
    return h('section', { className: 'zeg-blocks-verification', 'aria-busy': busy },
      h('h2', null, __('Verify your email', 'zion-email-guard')),
      h('p', null, __('Verify first. Trust by design.', 'zion-email-guard')),
      billingEmail === undefined
        ? h('label', { htmlFor: inputId + '-email' }, __('Billing email', 'zion-email-guard'), h('input', { id: inputId + '-email', type: 'email', autoComplete: 'email', maxLength: 254, value: enteredEmail, disabled: busy, onChange: (event) => setEmail(event.target.value) }))
        : h('p', null, email || __('Enter your billing email in Contact information.', 'zion-email-guard')),
      !verified && h('button', { type: 'button', disabled: busy || cooldown > 0 || !email.includes('@'), onClick: sendCode }, cooldown ? __('Please wait before resending', 'zion-email-guard') + ' (' + cooldown + ')' : __('Send verification code', 'zion-email-guard')),
      flow && h('label', { htmlFor: inputId + '-otp' }, __('Verification code', 'zion-email-guard'), h('input', { id: inputId + '-otp', inputMode: 'numeric', autoComplete: 'one-time-code', maxLength: 6, value: otp, disabled: busy, onChange: (event) => setOtp(event.target.value.replace(/[^0-9]/g, '')) })),
      flow && h('button', { type: 'button', disabled: busy || otp.length !== 6, onClick: verifyCode }, __('Verify and continue', 'zion-email-guard')),
      h('p', { role: 'status', 'aria-live': 'polite' }, message)
    );
  }
  if (config.native) {
    const { ExperimentalOrderMeta } = window.wc.blocksCheckout;
    // Missing supported APIs keep the validation error in place; never silently permit checkout.
    setValidity(false);
    if (!ExperimentalOrderMeta) return;
    function NativeVerification() {
      const billingEmail = window.wp.data.useSelect((select) => select(window.wc.wcBlocksData.cartStore).getCustomerData().billingAddress.email, []);
      return h(ExperimentalOrderMeta, null, h(VerificationForm, { billingEmail }));
    }
    window.wp.plugins.registerPlugin('zion-email-guard', { render: NativeVerification, scope: 'woocommerce-checkout' });
  } else {
    document.querySelectorAll('.zeg-blocks-gate').forEach((node) => createRoot(node).render(h(VerificationForm)));
  }
})();

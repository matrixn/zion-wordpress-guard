import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

function control(operation, flow = '') {
  const script = path.resolve('tests/environment/control.sh');
  const args = process.platform === 'win32'
    ? ['-d', 'Ubuntu-22.04', '--', 'bash', script.replace(/^([A-Z]):/i, (_, drive) => '/mnt/' + drive.toLowerCase()).replaceAll('\\', '/'), operation, flow]
    : [script, operation, flow];
  const result = execFileSync(process.platform === 'win32' ? 'wsl' : 'bash', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 45000 });
  return result.trim().split('\n').at(-1);
}
test.beforeAll(() => { control('locale-en'); control('classic-off'); });
async function refreshProof(page) {
  const checked = page.waitForResponse((result) => result.url().endsWith('/zion-email-guard/v1/status'));
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  const response = await checked;
  expect(response.ok()).toBeTruthy();
  await response.finished();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
}
async function verify(page, email, initial = false) {
  if (initial) await page.getByLabel('Email address', { exact: true }).fill(email);
  const sent = page.waitForResponse((response) => response.url().endsWith('/zion-email-guard/v1/challenge'));
  await page.getByRole('button', { name: 'Confirm email address', exact: true }).click();
  const response = await sent;
  expect(response.ok()).toBeTruthy();
  const { data: { flow } } = await response.json();
  const modal = page.getByRole('dialog');
  await expect(modal).toBeVisible();
  await expect(modal.getByRole('status')).toContainText('We sent a code to the email address:');
  await expect(modal.locator('.zeg-otp-destination')).toHaveText(email);
  await refreshProof(page);
  await expect(modal.getByRole('status')).toContainText('We sent a code to the email address:');
  await expect(modal.getByRole('button', { name: /^Resend code in/ })).toBeDisabled();
  // Escape preserves the challenge but clears transient input; reopening must not send another email.
  await page.keyboard.press('Escape');
  await expect(modal).not.toBeVisible();
  await page.getByRole('button', { name: 'Confirm email address', exact: true }).click();
  await expect(modal).toBeVisible();
  control('seed', flow);
  await modal.getByLabel('Verification code', { exact: true }).fill('000000');
  await modal.getByRole('button', { name: 'Verify email', exact: true }).click();
  await expect(modal.getByRole('status')).toContainText('The code is invalid, expired or unavailable. Request a new code if needed.');
  await refreshProof(page);
  await expect(modal.getByRole('status')).toContainText('The code is invalid, expired or unavailable. Request a new code if needed.');
  if (initial) await expect(page.locator('.zeg-locked-order')).toBeDisabled();
  else await expect(page.locator('.wc-block-components-checkout-place-order-button')).toBeDisabled();
  await modal.getByLabel('Verification code', { exact: true }).fill('123456');
  // Enter inside the modal must never submit the containing WooCommerce order form.
  await modal.getByLabel('Verification code', { exact: true }).press('Enter');
  await expect(page.locator('[data-block-name="woocommerce/checkout"]')).toBeVisible();
  await expect(page.locator('.zeg-blocks-gate')).toHaveCount(0);
  await expect(page.locator('.zeg-email-feedback')).toHaveText('✓ Email accepted and verified. You can continue.');
  await expect(page.locator('#email')).toHaveClass(/zeg-email-verified/);
  await expect(page.locator('.wc-block-components-checkout-place-order-button')).toBeEnabled();
  await expect(page.getByRole('dialog')).not.toBeVisible();
}
for (const authenticated of [false, true]) {
  test(`${authenticated ? 'authenticated' : 'guest'}: inline modal, locked submit, changed email, expiry and no drafts`, async ({ page, context }) => {
    control('reset-limits');
    const info = JSON.parse(control('info'));
    const before = control('count');
    if (authenticated) {
      await page.goto('/wp-login.php');
      await page.locator('#user_login').fill('zeg-browser-customer');
      await page.locator('#user_pass').fill('local-browser-tests-only');
      await page.locator('#wp-submit').click();
    }
    await page.goto('/?add-to-cart=' + info.product);
    await page.goto('/cart/');
    await expect.poll(() => JSON.parse(control('journeys')).filter((row) => row.cart_at).length).toBeGreaterThan(0);
    const checkoutRequests = [];
    page.on('request', (request) => {
      if (/\/wc\/store\/v\d+\/checkout(?:[/?]|$)/.test(request.url())) {
        const effectiveMethod = request.headers()['x-http-method-override'] || request.method();
        checkoutRequests.push(effectiveMethod);
      }
    });
    await page.goto('/?page_id=' + info.checkout);
    const checkoutURL = page.url();
    await expect(page.locator('.zeg-blocks-gate')).toBeVisible();
    await expect(page.locator('.zeg-locked-order')).toBeDisabled();
    await expect(page.locator('.wc-block-checkout')).toHaveCount(0);
    expect(checkoutRequests).toHaveLength(0);
    expect(control('count')).toBe(before);
    const email = authenticated ? 'browser-auth@example.test' : 'browser-guest@example.test';
    await verify(page, email, true);
    expect(page.url()).toBe(checkoutURL);
    const cookie = (await context.cookies()).find((item) => item.name === '__Host-zeg_session');
    expect(cookie).toMatchObject({ secure: true, httpOnly: true, sameSite: 'Strict' });
    expect(control('count')).toBe(before);
    // The confirmation portal is directly below the native contact field, with no duplicate email input.
    expect(await page.locator('.zeg-contact-verification').evaluate((node) => node.previousElementSibling.contains(document.querySelector('#email')))).toBeTruthy();
    await expect(page.locator('input[type="email"]')).toHaveCount(1);
    const contact = page.locator('#email');
    const changed = 'changed-' + email;
    await contact.fill(changed);
    await expect(page.getByRole('button', { name: 'Confirm email address', exact: true })).toBeVisible();
    await expect(page.locator('.wc-block-components-checkout-place-order-button')).toBeDisabled();
    await expect(contact).not.toHaveClass(/zeg-email-verified/);
    expect(control('count')).toBe(before);
    const navigations = [];
    page.on('framenavigated', (frame) => { if (frame === page.mainFrame()) navigations.push(frame.url()); });
    await verify(page, changed);
    expect(navigations).toHaveLength(0);
    expect(control('count')).toBe(before);
    control('expire');
    await refreshProof(page);
    await expect(page.locator('.wc-block-components-checkout-place-order-button')).toBeDisabled();
    await expect(page.locator('.zeg-email-feedback')).not.toContainText('accepted and verified');
    await page.reload();
    await expect(page.locator('.zeg-blocks-gate')).toBeVisible();
    expect(control('count')).toBe(before);
    expect(checkoutRequests).not.toContain('POST');
    const journeys = JSON.parse(control('journeys'));
    expect(journeys.some((row) => row.checkout_at && row.email_at && row.code_at && row.verified_at && !row.submitted_at)).toBeTruthy();
  });
}

test('classic checkout uses the existing email field and modal, with server-backed submit locking', async ({ page }) => {
  control('reset-limits');
  control('classic-on');
  try {
    const info = JSON.parse(control('info'));
    const before = control('count');
    await page.goto('/?add-to-cart=' + info.product);
    await page.goto('/?page_id=' + info.classic);
    const email = 'classic-browser@example.test';
    const contact = page.locator('#billing_email');
    await contact.fill(email);
    await expect(page.locator('#place_order')).toBeDisabled();
    await expect(page.locator('input[type="email"]')).toHaveCount(1);
    const nonce = await page.locator('input[name="woocommerce-process-checkout-nonce"]').inputValue();
    const rejected = await page.request.post('/?wc-ajax=checkout', { form: {
      'woocommerce-process-checkout-nonce': nonce,
      billing_first_name: 'Zion', billing_last_name: 'Fixture', billing_country: 'RO',
      billing_address_1: 'Strada Exemplului 1', billing_city: 'Bucuresti', billing_state: 'B',
      billing_postcode: '010101', billing_phone: '0700000000', billing_email: email,
      payment_method: 'cod', terms: '1',
    } });
    const denied = await rejected.json();
    expect(denied.result).toBe('failure');
    expect(denied.messages).toContain('Verify your email with Zion Email Guard');
    expect(control('count')).toBe(before);
    const sent = page.waitForResponse((response) => response.url().endsWith('/zion-email-guard/v1/challenge'));
    await page.getByRole('button', { name: 'Confirm email address', exact: true }).click();
    const response = await sent;
    expect(response.ok()).toBeTruthy();
    const { data: { flow } } = await response.json();
    control('seed', flow);
    const modal = page.getByRole('dialog');
    await expect(modal.locator('.zeg-otp-destination')).toHaveText(email);
    await modal.getByLabel('Verification code', { exact: true }).fill('123456');
    await modal.getByRole('button', { name: 'Verify email', exact: true }).click();
    await expect(page.locator('.zeg-email-feedback')).toContainText('Email accepted and verified. You can continue.');
    await expect(page.locator('#place_order')).toBeEnabled();
    await contact.fill('changed-' + email);
    await expect(page.locator('#place_order')).toBeDisabled();
    expect(control('count')).toBe(before);
  } finally { control('classic-off'); }
});

test('session report requires administrator access', async ({ page }) => {
  await page.goto('/wp-login.php');
  await page.locator('#user_login').fill('zeg-browser-customer');
  await page.locator('#user_pass').fill('local-browser-tests-only');
  await page.locator('#wp-submit').click();
  await page.goto('/wp-admin/options-general.php?page=zion-email-guard-journeys');
  await expect(page.getByRole('heading', { name: 'Cart and checkout sessions', exact: true })).toHaveCount(0);
  await expect(page.locator('body')).toContainText('Sorry, you are not allowed to access this page.');
  await page.context().clearCookies();
  await page.goto('/wp-login.php');
  await page.locator('#user_login').fill('zeg-admin');
  await page.locator('#user_pass').fill('local-test-password-only');
  await page.locator('#wp-submit').click();
  await page.goto('/wp-admin/options-general.php?page=zion-email-guard-journeys');
  await expect(page.getByRole('heading', { name: 'Cart and checkout sessions', exact: true })).toBeVisible();
  await expect(page.locator('table.widefat')).toContainText('Email entered');
});

test('Romanian checkout shows the requested inline confirmation and modal destination', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  control('reset-limits');
  control('locale-ro');
  try {
    const info = JSON.parse(control('info'));
    await page.goto('/?add-to-cart=' + info.product);
    await page.goto('/?page_id=' + info.checkout);
    await page.getByLabel('Adresa de email', { exact: true }).fill('romanian-browser@example.test');
    await expect(page.getByRole('button', { name: 'Plasează comanda', exact: true })).toBeDisabled();
    await page.getByRole('button', { name: 'Confirmă adresa de email', exact: true }).click();
    const modal = page.getByRole('dialog');
    await expect(modal).toBeVisible();
    await expect(modal.getByRole('status')).toContainText('Ți-am trimis un cod la adresa de email specificată:');
    await expect(modal.locator('.zeg-otp-destination')).toHaveText('romanian-browser@example.test');
    await page.screenshot({ path: 'test-results/otp-modal-ro.png', fullPage: false });
  } finally { control('locale-en'); }
});

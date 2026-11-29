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

async function verify(page, email) {
  const widget = page.locator('.zeg-blocks-verification');
  if (email) await widget.getByLabel('Billing email', { exact: true }).fill(email);
  const sent = page.waitForResponse((response) => response.url().endsWith('/zion-email-guard/v1/challenge'));
  await widget.getByRole('button', { name: 'Send verification code', exact: true }).click();
  const response = await sent;
  expect(response.ok()).toBeTruthy();
  const { flow } = await response.json();
  control('seed', flow);
  await widget.getByLabel('Verification code', { exact: true }).fill('123456');
  await widget.getByRole('button', { name: 'Verify and continue', exact: true }).click();
  await expect(page.locator('[data-block-name="woocommerce/checkout"]')).toBeVisible();
  await expect(page.locator('.zeg-blocks-gate')).toHaveCount(0);
  await expect(page.locator('.zeg-blocks-verification').getByRole('status')).toHaveText('Billing email verified.');
}

for (const authenticated of [false, true]) {
  test(`${authenticated ? 'authenticated' : 'guest'} verifies before native Checkout mounts; edits and expiry close the gate`, async ({ page, context }) => {
    const info = JSON.parse(control('info'));
    const before = control('count');
    if (authenticated) {
      await page.goto('/wp-login.php');
      await page.locator('#user_login').fill('zeg-browser-customer');
      await page.locator('#user_pass').fill('local-browser-tests-only');
      await page.locator('#wp-submit').click();
    }
    await page.goto('/?add-to-cart=' + info.product);
    const checkoutRequests = [];
    page.on('request', (request) => { if (/\/wc\/store\/v\d+\/checkout(?:[/?]|$)/.test(request.url())) checkoutRequests.push(request.url()); });
    await page.goto('/?page_id=' + info.checkout);
    await expect(page.locator('.zeg-blocks-gate')).toBeVisible();
    await expect(page.locator('.wc-block-checkout')).toHaveCount(0);
    expect(checkoutRequests).toHaveLength(0);
    expect(control('count')).toBe(before);
    const email = authenticated ? 'browser-auth@example.test' : 'browser-guest@example.test';
    await verify(page, email);
    const cookie = (await context.cookies()).find((item) => item.name === '__Host-zeg_session');
    expect(cookie).toMatchObject({ secure: true, httpOnly: true, sameSite: 'Strict' });
    expect(control('count')).toBe(before);
    // Native WooCommerce contact field, not a plugin duplicate.
    const contact = page.locator('#email');
    await contact.fill('changed-' + email);
    await expect(page.locator('.zeg-blocks-verification').getByRole('button', { name: 'Send verification code', exact: true })).toBeVisible();
    expect(await page.evaluate(() => window.wp.data.select(window.wc.wcBlocksData.validationStore).hasValidationErrors())).toBeTruthy();
    expect(control('count')).toBe(before);
    // Restore the address but expire its server-side proof, then verify a reload cannot mount Checkout.
    await contact.fill(email);
    control('expire');
    await page.reload();
    await expect(page.locator('.zeg-blocks-gate')).toBeVisible();
    await expect(page.locator('.wc-block-checkout')).toHaveCount(0);
    expect(control('count')).toBe(before);
  });
}

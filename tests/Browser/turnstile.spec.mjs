import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
function control(operation) {
  const script = path.resolve('tests/environment/control.sh');
  const args = process.platform === 'win32' ? ['-d', 'Ubuntu-22.04', '--', 'bash', script.replace(/^([A-Z]):/i, (_, drive) => '/mnt/' + drive.toLowerCase()).replaceAll('\\', '/')] : [script];
  args.push(operation);
  return execFileSync(process.platform === 'win32' ? 'wsl' : 'bash', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 45000 }).trim().split('\n').at(-1);
}
for (const unavailable of [false, true]) {
  test(`optional Turnstile browser bridge: ${unavailable ? 'provider outage fails closed' : 'validated token still needs OTP'}`, async ({ page }) => {
    control('reset-limits'); control('locale-en'); control(unavailable ? 'turnstile-down' : 'turnstile-on');
    try {
      // No real CAPTCHA/provider network: the fixture supplies a fake SDK and mocks Siteverify in PHP.
      await page.route('https://challenges.cloudflare.com/turnstile/v0/api.js*', async (route) => {
        await route.fulfill({ contentType: 'application/javascript', body: 'window.turnstile = { render: function(node, options) { queueMicrotask(() => options.callback("synthetic-" + crypto.randomUUID())); return "fixture-widget"; }, remove: function() {} };' });
      });
      const info = JSON.parse(control('info'));
      await page.goto('/?add-to-cart=' + info.product);
      await page.goto('/?page_id=' + info.checkout);
      await page.getByLabel('Email address', { exact: true }).fill(unavailable ? 'provider-down@example.test' : 'provider-browser@example.test');
      await page.getByRole('button', { name: 'Confirm email address', exact: true }).click();
      await page.getByRole('dialog').getByRole('button', { name: 'Send verification code', exact: true }).click();
      const modal = page.getByRole('dialog');
      if (unavailable) await expect(modal.getByRole('status')).toContainText('The security check is temporarily unavailable. Please try again.');
      else {
        await expect(modal.getByRole('status')).toContainText('We sent a code to the email address:');
        await expect(modal.getByLabel('Verification code', { exact: true })).toBeVisible();
      }
      await expect(page.locator('.zeg-locked-order')).toBeDisabled();
      await expect(page.locator('.wc-block-checkout')).toHaveCount(0);
    } finally { control('turnstile-off'); }
  });
}

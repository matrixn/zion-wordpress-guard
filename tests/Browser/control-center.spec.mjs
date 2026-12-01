import { test, expect } from '@playwright/test';

const root = '/wp-admin/admin.php?page=zion-email-guard-control';
async function login(page, admin = true) {
  await page.goto('/wp-login.php');
  await page.locator('#user_login').fill(admin ? 'zeg-admin' : 'zeg-browser-customer');
  await page.locator('#user_pass').fill(admin ? 'local-test-password-only' : 'local-browser-tests-only');
  await page.locator('#wp-submit').click();
}

test('Control Center navigation, metrics, monitor, settings and onboarding', async ({ page }) => {
  await login(page);
  await page.goto(root);
  await expect(page.locator('#menu-settings a[href*="page=zion-email-guard"]')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Control Center', exact: true })).toHaveCount(1);
  await expect(page.getByRole('heading', { name: 'Transport acceptance rate' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Provider-confirmed delivery' })).toBeVisible();
  const wizard = page.getByRole('button', { name: 'Start setup checklist' });
  if (await wizard.isVisible()) {
    await wizard.click();
    const dialog = page.getByRole('dialog', { name: 'Control Center setup checklist' });
    await expect(dialog.getByRole('heading', { name: 'Review platform health' })).toBeVisible();
    await dialog.getByRole('button', { name: 'Next', exact: true }).click();
    await dialog.getByRole('button', { name: 'Next', exact: true }).click();
    await expect(dialog.getByRole('button', { name: 'Finish checklist' })).toBeVisible();
    await dialog.getByRole('button', { name: 'Close', exact: true }).click();
  }
  const nav = page.getByRole('navigation', { name: 'Control Center', exact: true });
  await nav.getByRole('link', { name: 'Live Verification Monitor' }).click();
  await expect(page.getByRole('columnheader', { name: 'Verification ID' })).toBeVisible();
  await expect(page.getByLabel('Verification status')).toContainText('expiring');
  await nav.getByRole('link', { name: 'Email Logs' }).click();
  await expect(page.getByRole('columnheader', { name: 'Subject configuration' })).toBeVisible();
  await nav.getByRole('link', { name: 'Security Events' }).click();
  await expect(page.getByLabel('Severity')).toContainText('critical');
  await nav.getByRole('link', { name: 'Settings' }).click();
  await page.getByRole('button', { name: 'Appearance', exact: true }).click();
  const preview = page.locator('.zeg-sample');
  await expect(preview).toBeVisible();
  await page.getByLabel('Confirmation message (optional)').fill('Local preview only');
  await expect(preview).toContainText('Local preview only');
  await preview.getByRole('button', { name: 'Send verification code' }).click();
  await expect(preview.getByRole('button', { name: 'Verify email' })).toBeVisible();
  await page.getByRole('button', { name: 'Email Templates', exact: true }).click();
  await page.getByRole('button', { name: 'Mobile preview', exact: true }).click();
  await expect(page.locator('iframe.zeg-mail-preview.mobile')).toBeVisible();
  await page.getByRole('button', { name: 'Advanced', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Explicit checkout exemptions' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Platform diagnostics' })).toBeVisible();
  for (const [legacy, tab, heading] of [
    ['zion-email-guard', 'general', 'General'],
    ['zion-email-guard-interface', 'appearance', 'Appearance'],
    ['zion-email-guard-security', 'abuse', 'Abuse Prevention'],
  ]) {
    await page.goto('/wp-admin/options-general.php?page=' + legacy);
    await expect(page).toHaveURL(root + '-settings&tab=' + tab);
    await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible();
  }
  await expect(page.getByLabel('Email syntax validation')).toBeVisible();
});

test('Control Center denies ordinary customers', async ({ page }) => {
  await login(page, false);
  await page.goto(root);
  await expect(page.getByRole('heading', { name: 'Control Center', exact: true })).toHaveCount(0);
  const res = await page.request.post('/wp-json/zion-email-guard-control/v1/overview', { data: {} });
  expect(res.status()).toBe(403);
});

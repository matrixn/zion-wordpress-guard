# Authorized live validation — 2026-11-30

Target: zion3d.ro, WordPress 7.1.5 / WooCommerce 11.3.1 / Zion Email Guard 0.2.0. The user explicitly authorized real OTP delivery to their Gmail mailbox, registration, Checkout Blocks testing without payment, and a distinct plus-alias for a new test account. Recipient addresses, OTPs, authentication/reset links, mail bodies and full headers are deliberately excluded from this report.

## Observed results

- The primary email already belonged to the administrator. That account and its credentials were preserved. A duplicate public WordPress registration returned the existing-email error without creating a user.
- An isolated browser session added one physical product to an initially empty cart. Unverified Checkout displayed the plugin gate. The production Orders screen was empty before verification and remained empty after it.
- The checkout OTP arrived in Gmail's Inbox. Entering the real code opened the native Checkout Blocks interface and displayed the verified billing-email status. No order submission or payment control was used.
- Changing the native contact email to the approved but checkout-unverified alias showed the re-verification requirement. The primary address was restored afterwards.
- The public WordPress registration form rejected the approved alias before verification. The administrator user list still contained exactly one user at that point.
- A registration OTP reached the approved alias in the same Inbox. A deliberately incorrect code was rejected. The correct code succeeded, and submitting the public registration form then created `zeg-live-test-20261130` with the **Customer** role. The user list changed from one administrator to one administrator plus one customer. The new test account was retained as authorized.
- The authenticated administrator checkout also required verification. Its real OTP was delivered; after a temporary Chrome/Gmail extension interruption, the user supplied the code. Entering it resumed native Checkout with the verified-email status. Changing to the checkout-unverified alias restored the requirement; the primary email was restored afterwards. The Orders screen remained empty.
- Both test carts were restored to their initially empty state. The explicitly approved customer account was retained; the administrator's credentials and role were preserved.

## Issue found and correction

During a real wait for mail, background status polling replaced the pending-code instructions with a generic verification-required message. Version 0.2.1 preserves action feedback for the current email while still updating proof validity and checkout validation on every status response. Email changes reset the feedback. Browser regressions exercise tab-visibility refresh after code issuance and after a wrong code.

The new regression was executed against the previous 0.2.0 script and failed on the lost pending-code message, reproducing the observed problem. With the correction restored, both guest and authenticated HTTPS browser suites passed, including preservation of explicit wrong-code errors and subsequent successful verification. The PHP 8.2/8.4/8.5 database suites each passed 88 assertions; PHPUnit, PHP lint, PHPCS, PHPStan, Composer validation and ESLint also passed.

Build verification also found an inherited npm lockfile metadata error: yocto-queue was recorded as nonexistent 0.2.0 while the cached archive and integrity belonged to published 0.1.0. The dependency range, version and archive URL were corrected to the registry/installed metadata. This affects reproducible development installs only; npm dependencies are excluded from the deployed plugin.

`npm ci --ignore-scripts` was then run with a new empty task-local cache, followed by ESLint and both HTTPS browser tests; all passed. No third-party dependency upgrade was introduced by this correction.

Order counters were strengthened to explicitly include internal `wc-checkout-draft` records. A disposable draft is created only in the isolated test site to prove the counter increments, then removed and the baseline rechecked. Live reporting is deliberately limited to the empty Orders screen and the fact that no order was submitted; no direct production-database audit was performed.

## Scope and remaining observations

No card data, address or payment submission was entered. No test order was placed, and no existing order, payment/shipping configuration, administrator credential or theme was changed. Only the explicitly approved customer account, verification records/mail and temporary test carts were created.

The current WooCommerce My Account page exposed login only; its registration settings were not changed. Successful live registration used the enabled native WordPress public form, and the site's configured default role produced a Customer. The authenticated live checkout used the existing administrator session, not a newly set password for the test Customer. Separate isolated browser tests cover an authenticated Customer.

Gmail's received authentication results reported SPF and DMARC passing, with DKIM reporting `permerror (no key for signature)` for the site's mail selector. Delivery succeeded, but this is a mail-domain configuration observation outside the plugin patch. No DNS or SMTP settings were changed.

This validates delivery and the observed pre-payment flows, not complete payment-gateway, refund, express checkout or external mail-provider certification. The earlier deployment log remains a historical installation record.

## Corrective deployment

After the regression passed, `zion-email-guard-0.2.1.zip` was uploaded through the authenticated WordPress plugin UI and replaced 0.2.0. WordPress reported update success and preserved activation. The plugin's admin page displayed version 0.2.1 and **OK** for PHP, HTTPS, schema, cron and all seven tables. A final Orders-screen check remained empty. The verified health dashboard was left open.

Uploaded archive SHA-256: `5c4f408591369f1bc7528e07383346857204875e6001a697558fa7bd940846bc`. The exact uploaded ZIP is retained locally under `build/` and excluded from Git. Live OTP/account/checkout validation occurred on 0.2.0; the small 0.2.1 feedback correction was qualified by the failing/passing regression, full local checks and the post-update live health check.

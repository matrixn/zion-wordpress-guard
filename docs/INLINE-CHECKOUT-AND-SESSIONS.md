# Inline checkout and session diagnostics — 0.3.0

Date: 2026-11-30.

## Customer experience

The checkout contact field has a **Confirm email address** link directly underneath it. Clicking sends a code and opens a native modal dialog with the destination address, six-digit code input, resend cooldown, close control and inline errors. Escape closes the modal; reopening reuses the existing challenge without sending another email. OTP values remain transient in memory and mail dispatch only.

After successful server verification the field gets a green border and positive feedback. Submission stays blocked while the email is unverified, being checked, changed or expired. Code entry cannot submit the containing WooCommerce form. The native `disableCheckoutFor` thunk holds the native order button while the plugin's validation error remains authoritative in the client; the existing backend gate remains authoritative for every protected request.

To preserve the no-draft invariant across qualified WooCommerce versions, **initial Checkout Blocks hydration still waits for proof**. The initial contact section is on the checkout URL itself. One reload of that same URL follows successful proof and cart-only customer persistence; no separate confirmation page or redirect is introduced. Native billing/shipping/payment fields initialize only then. When an already mounted native email is changed, confirmation lives immediately below that existing field, retains the form and verifies without navigation. Classic checkout uses its existing billing-email field and the same modal without a reload. There is no duplicate plugin email input in either mounted native or classic checkout.

WordPress translation APIs are used throughout the new checkout interface. `languages/zion-email-guard-ro_RO-zeg-checkout-blocks.json` supplies Romanian strings; its filename is the WordPress domain/locale/handle convention. Other locales fall back to source English.

## Administrator experience

**Zion Email Guard → Checkout sessions** lists the latest 100 verification sessions, most recently observed first, with UTC first-touch timestamps for:

- Cart reached and checkout reached.
- Email entered (a boolean milestone, without the address).
- Code sent (site mail accepted), email verified and order submitted (server hooks).
- Session creation, last observed activity and active/submitted/inactive state.

After 30 minutes without an observation, an unsubmitted session is labeled inactive / possible abandonment. If an email was entered, that state is explicit. Returning activity restores active status. Submission means an order entered processing, not payment success. Counts cover the displayed sample only, not all-time conversion rates or distinct people. No recovery email is sent.

Collection is enabled by default and can be disabled in **Zion Email Guard → Settings → Privacy and Data**. Disabling stops new browser collection and server milestone writes; existing data follows retention. Diagnostics use the existing hashed one-hour verification-session identifier, with no separate tracker cookie. Visible pages heartbeat every two minutes. Multiple tabs share milestones. Closing a tab sends no speculative abandonment beacon; time-based inference is computed in the report. Script blockers, network failure, expired cookies and different devices can fragment or omit observations. Cart contents and cart value are not collected. These limitations prevent treating observations as definitive abandonment or payment analytics.

## Storage and security

Schema v2 adds `{$wpdb->prefix}zeg_journeys`, the eighth InnoDB table. An atomic upsert preserves each milestone's first timestamp and updates activity without read-then-write races. The v1 security tables and data are preserved. The report orders an indexed timestamp and returns at most 100 rows. Hourly cleanup deletes at most 500 expired diagnostics per run, using the existing 1–90 day retention setting (30 by default); backlog can require repeated runs. Deactivation/uninstall preserve data.

`POST /zion-email-guard/v1/journey` requires HTTPS, same-origin checks, a valid verification-session CSRF token, a body ≤128 bytes and persistent per-session rate limits. It accepts only cart, checkout, email-entered or heartbeat, rejects unexpected fields (including email values), and never returns stored data. Verification/mail/submission milestones originate only in successful server hooks. Browser visits and email entry are untrusted diagnostics. Fake observations cannot create proofs, bypass checkout, send mail or read reports.

Reports require `manage_options` and never display session hashes, OTPs, proof values, email or IP addresses. No analytics service or additional library is required. The privacy-policy suggestion documents this collection. Site operators remain responsible for how diagnostics fit their site's privacy/consent configuration.

The shared verification client coalesces session bootstrap per endpoint, so analytics and confirmation cannot race to create different browser cookies. Analytics failures are reported generically and never alter an already submitted order or grant checkout permission.

## Qualification

Database coverage: 46 WordPress + 29 WooCommerce + 13 Blocks + 29 journey assertions on PHP 8.2.36, 8.4.28 and 8.5.13, WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13. Journey tests include v1→v2 preservation, inactivity/re-entry, idempotent milestones, forged privileged stages, origin/CSRF, unexpected email data, disabled collection, privacy, bounded reads, retention, administrator rendering and missing-table failure. Existing OTP/proof contention tests remain in place.

All five HTTPS Chromium browser tests passed: guest, authenticated Customer, classic checkout, administrator/customer report access and Romanian modal copy. They cover pending/wrong-code feedback across proof refresh, Escape/reopen without resending, resend cooldown, Enter isolation from the parent form, green feedback, native/classic submit locking, changed-email re-verification without navigation, expiry and unchanged order counts including internal drafts. The modal was visually inspected on desktop and at a 390×844 mobile viewport; the Romanian mobile check also passed separately after the clean install. Composer strict validation and aggregate checks passed under WSL PHP 8.4.27; Windows PHP 8.4.14 also passed PHP lint, PHPCS and PHPStan. PHPUnit passed 11 tests / 21 assertions on PHP 8.2.17, 8.4.14, 8.4.27 and 8.5.13. A clean-cache npm install, ESLint and npm audit passed (zero vulnerabilities). Native Windows Composer crashed under PHP 8.4.14; WSL provided the successful validation/check path. Remote CI was not asserted. Historical live Gmail/account tests remain in LIVE-VALIDATION-2026-11-30.md and do not qualify this new UI. No paid order or payment-gateway certification is claimed.

Implementation boundaries: native contact field `#email`, classic `#billing_email`, WooCommerce plugin scope and stores. Selectors and store APIs must be requalified after WooCommerce/template changes. The confirmed native submit-disable API is documented in [WooCommerce checkout flow and events](https://developer.woocommerce.com/docs/block-development/extensible-blocks/cart-and-checkout-blocks/checkout-payment-methods/checkout-flow-and-events/).

## Live update and smoke check

Using the previously authorized WordPress admin session, the exact 0.3.0 ZIP replaced 0.2.1 through the plugin upload UI. WordPress reported success; the plugin remained active and displayed 0.3.0. PHP, HTTPS, schema, cron and all eight InnoDB table checks were OK.

A separate anonymous browser added one temporary product, visited cart and the configured checkout page, and entered a synthetic non-deliverable test address without requesting mail. Live Romanian inline confirmation was visible and the order button stayed disabled. The administrator report showed one cart, one checkout and one email-entry milestone, with zero mail, verified or submitted milestones and no email value. The test cart was restored to empty and its tab closed; the session report was left open. No order or payment was submitted. Full OTP/modal completion was exercised in the isolated tests; no additional real OTP was requested in this smoke check. Inactivity classification was verified in database tests, without waiting 30 minutes on production.

Uploaded ZIP: build/zion-email-guard-0.3.0.zip; SHA-256: 7ca010f348e7bbeb350b987fb916da7151390c656e9aee23245ce842fd68b50d. This exact archive is retained locally and excluded from Git. These post-deployment notes were appended afterward; runtime source matches the uploaded package.

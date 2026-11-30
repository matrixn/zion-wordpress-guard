# Compatibility and qualification

The 0.7.0 Control Center was exercised on WordPress 7.1.5 with and without WooCommerce 11.3.1, PHP 8.2.36, 8.4.28 and 8.5.13, MariaDB 11.4.13, HPOS and legacy order storage. Its admin flows were exercised locally in Chromium. [Detailed matrix](IMPLEMENTATION-STATUS.md)

The 0.6.0 interface uses a native dialog with an inline fallback and a single semantic OTP input. Theme-level CSS and real-device autofill still require separate qualification. Checkout Blocks remains pinned to WooCommerce 11.3.1 with a classic fallback for other versions. See [frontend settings](FRONTEND.md) and [executed results](IMPLEMENTATION-STATUS.md).

Version 0.5.0 reviews WordPress 7.1.5 and WooCommerce 11.3.1. It gates native Blocks only on the qualified WooCommerce release and serves classic checkout on other versions. The test harness exercises HPOS and legacy order storage, Store API batch and both REST routing formats. See the current implementation status for the executed results. The older qualification notes below apply to their named stages.

## 0.4.0 mail/audit evidence

The fresh Linux PHP 8.2.36 / 8.4.28 / 8.5.13 matrix on WP 7.1.5, WC 11.3.1 and MariaDB 11.4.13 passed **295 assertions per version**, including 60 mail/audit assertions before WooCommerce installation. Windows PHP 8.2.17 / 8.4.14 and Linux 8.5.13 passed PHPUnit 15 tests / 37 assertions. All nine HTTPS Chromium tests passed, including administrative mail/audit access, nonce rejection, dummy preview/test, reveal and export. Mail/receipt/network outcomes are controlled fixtures; they do not certify real provider delivery or every SMTP plugin/mail client. The renderer supplies HTML/text through WordPress PHPMailer, with explicit limitations for plugins replacing wp_mail. See MAIL-AUDIT.md and the latest implementation-status section for deployment results. Earlier live inbox/checkout evidence below belongs to its exact older packages.

Evidence collected on 2026-11-29 and 2026-11-30 from this workspace. Only the concrete environments below have been exercised; neither a minimum historical WordPress/WooCommerce version nor a general supported release range is inferred from API availability. Plugin PHP requirement is 8.2+.

| Environment | Executed evidence |
| --- | --- |
| Windows PHP 8.2.17 | PHPUnit: 15 tests / 37 assertions passed |
| Windows PHP 8.4.14 | PHP lint, PHPCS WordPress, PHPStan level 5, PHPUnit: 15 tests / 37 assertions passed |
| WSL PHP 8.4.27 | Composer installation and aggregate developer checks |
| Linux PHP 8.5.13 | PHPUnit: 15 tests / 37 assertions passed |
| WordPress 7.1.5 without WooCommerce, Linux PHP 8.2.36 / 8.4.28 / 8.5.13, MariaDB 11.4.13 | Activation/schema, health, public registration, OTP state, rate limits, origin/CSRF, mail failure, storage failure, expiry, concurrency, data preservation |
| WordPress 7.1.5 + WooCommerce 11.3.1, same database/PHP lines | Customer-registration/classic checkout gates, Store API pre-callback filtering, actual rejected GET/POST/PUT checkout dispatch with non-empty cart, no persisted drafts/orders; authenticated rejection |
| zion3d.ro, WordPress 7.1.5 + WooCommerce 11.3.1 | Authorized real Gmail OTP delivery, wrong-code rejection, verified native public customer registration and guest/authenticated Checkout Blocks initialization; no order submission or payment. See LIVE-VALIDATION-2026-11-30.md. |

The test harness pins WP 7.1.5 and WooCommerce 11.3.1 by default, obtained successfully from their normal download endpoints during testing. PHP Docker tags and MariaDB 11.4 are moving tags; each release must record resolved patch versions and rerun acceptance. The implementation-status document records final run results. CI defines PHP 8.2, 8.4 and 8.5 jobs; no remote CI success is implied by configuration alone.

## Explicit limits

- Integration tests use WP-CLI and real InnoDB. Chromium HTTPS tests additionally cover guest/authenticated native Blocks verification, resumption, email changes, expiry, secure cookie flags and unchanged order counts. This is not complete payment-gateway certification. Mail is intercepted in tests; browser OTP fixtures are installed as hashes via CLI, never exposed by a product endpoint.
- Frontend HTTPS/cookie behavior was exercised with Chromium 159.0.8154.6 through a localhost-only Caddy proxy and test TLS certificate. Production CDN/proxy combinations remain unqualified. Origin checks use `home_url()`; TLS termination must expose correct WordPress HTTPS state without trusting arbitrary forwarded headers.
- Checkout Blocks has a native pre-render gate, inline contact-field portal and validation/checkout-store integration with cart-only initial resumption. Tested on WooCommerce 11.3.1. Its contact selector, plugin scope and data-store APIs must be requalified after changes.
- Classic checkout validation and verified customer creation were exercised. A complete paid order, payment callback, refund and guest/authenticated browser checkout matrix was not tested.
- Version 0.2.1's feedback regression fails with the 0.2.0 browser script and passes after the correction. Background status refresh still updates validation while preserving pending-code instructions and explicit errors.
- Acceptance counters explicitly include internal `wc-checkout-draft` orders; a disposable draft fixture verifies that they are counted and removed. Production validation records the observed Orders screen and no order submission; it does not claim a direct production-database audit.
- Store API batch/alternate route encodings, HPOS-specific scenarios, multisite, caching/proxy combinations, MySQL versus MariaDB, historical WP/WooCommerce versions, PHP 8.3 and other third-party registration/checkout integrations have no completed acceptance matrix.
- Multisite activation is explicitly rejected. Privileged admin/CLI provisioning and direct third-party `wp_insert_user()` are outside public registration adapters. Order-pay, express wallets and subscriptions are unsupported until individually integrated.

No WooCommerce dependency is declared: WordPress must activate without it. Do not add “Tested up to” marketing metadata for versions that have not been exercised.

## Public API/security qualification

Schema-v3/API stage: 235 real database assertions per PHP 8.2.36/8.4.28/8.5.13, including WordPress without WooCommerce, budget-preserving migration, public REST dispatch and four-worker quota/token contention. Windows/WSL PHPUnit and quality results are recorded above and in implementation status. Six HTTPS browser tests and two additional Turnstile fixture tests passed; actual HTTP tests include both pretty URLs and core rest_route URLs, error cache headers and cookie flags.

Turnstile provider responses and the browser SDK are controlled fixtures. No real Cloudflare account/hostname/CSP certification is claimed. DNS routing decisions are tested through an injected resolver; host resolver behavior under operational outages remains to be qualified. PHP intl enables raw IDN domains; without it, explicit rejection and ASCII/punycode behavior are tested. SMTPUTF8 local parts remain unsupported. The API envelope/public references changed from the earlier inline build; bundled clients and asset revision changed together. The API package has not been installed on production. See [PUBLIC-API.md](PUBLIC-API.md).

## 0.3.0 qualification

The schema-v2 journey suite adds 29 assertions to the existing 88 per PHP line: 117 total on PHP 8.2.36 / 8.4.28 / 8.5.13 with WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13. Detailed frontend and quality results appear in [inline checkout and sessions](INLINE-CHECKOUT-AND-SESSIONS.md). New production behavior is not inferred from the historical 0.2.0/0.2.1 live validation.

The 0.3.0 live update subsequently passed its eight-table health check and a no-mail/no-order anonymous cart/checkout/email-entry smoke check on zion3d.ro; the session report reflected the observed stages. The feature document separates that scope from isolated full-modal/OTP acceptance.

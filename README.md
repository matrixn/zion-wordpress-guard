# Zion Email Guard

**Verify first. Trust by design.**

Standalone WordPress and WooCommerce email ownership verification by [Zion3D](https://zion3d.ro).

| Property | Value |
| --- | --- |
| Version | 0.3.0 |
| Slug / text domain | `zion-email-guard` |
| Namespace | `Zion\EmailGuard` |
| License | GPL-2.0-or-later |
| PHP requirement | 8.2+ |
| Repository | [matrixn/zion-wordpress-guard](https://github.com/matrixn/zion-wordpress-guard) |

This is a working **foundation release for isolated/staging evaluation**, not a completed production security certification. Read [implementation status](docs/IMPLEMENTATION-STATUS.md) and [compatibility](docs/COMPATIBILITY.md) before activation. Activation enables mandatory verification on integrated paths; prepare the verification UI first to avoid interrupting registration or checkout.

## Implemented

- Modular PSR-4 bootstrap, constructor injection, lazy container, integration registry, activation/deactivation, schema migrations, centralized failure handling and health checks.
- Eight prefixed InnoDB tables: flows, challenge generations, proofs, mail attempts, audit events, rate counters, anonymous sessions and pseudonymous checkout diagnostics. Security decisions use database transactions and locks, never cache or transients.
- Six-digit CSPRNG OTPs, keyed HMAC storage, ten-minute challenges, five attempts, one-time challenge consumption, generation replacement, session/email/purpose binding and 15-minute verification proofs.
- Secure HttpOnly SameSite=Strict one-hour session cookie; HTTPS required. Same-origin REST requests and session-bound CSRF tokens. No OTP/email/IP plaintext stored in plugin tables.
- Per-IP, per-email and per-session mail limits plus 60-second resend cooldown. Site mail uses `wp_mail`; no paid service needed. Accepted mail does not mean delivered mail.
- Public WordPress registration gate, WooCommerce customer-registration gate, classic checkout validation and strict Store API pre-callback gate. Authenticated customers are subject to the same billing-email checks.
- Native Checkout Blocks integration: a server-side gate stops the Checkout block before its PHP render callback or browser initialization. Verification resumes Checkout through WooCommerce's cart-only customer endpoint and a fresh authorized page render. An inline React portal under the native email field, validation-store errors and the documented `disableCheckoutFor` action require re-verification when the contact email changes or its proof expires.
- Verification widget, shortcode, administrator-only health/audit screen, retention setting, Site Health, bounded cleanup, privacy-policy suggestion and WP-CLI health/cleanup commands.

## Cart and checkout session administration

Open **Settings → Zion — Checkout sessions** for the latest 100 sessions: cart reached, checkout reached, email entered, code sent, email verified, order submitted and last observed activity (UTC). Inactivity after 30 minutes is shown as possible abandonment, including a distinct status after email entry. These are session observations, not unique-person or paid-order totals. Email entry is a flag: the address itself is never stored in the report. Verification and submission milestones are server-only.

Collection is enabled by default and can be disabled under **Settings → Zion Email Guard**. Records follow the configured 1–90 day retention (30 by default). Visible-tab heartbeats run every two minutes; blocked scripts, expired one-hour session cookies and multiple tabs limit attribution. Review the supplied privacy-policy text and site consent configuration. See [inline checkout and diagnostics](docs/INLINE-CHECKOUT-AND-SESSIONS.md).

## Staging installation

1. Copy this project into `wp-content/plugins/zion-email-guard`, excluding development dependencies, tests and repository metadata. Composer is optional at runtime: the plugin includes a small PSR-4 loader.
2. Use HTTPS and a database user permitted to create InnoDB tables and acquire advisory locks. Activate on a single WordPress site. Multisite activation is rejected.
3. Check **Settings → Zion Email Guard** and **Tools → Site Health**. Arrange reliable WP-Cron execution for retention.
4. Standard WP and WooCommerce registration forms receive widgets automatically. Classic checkout uses its existing billing-email field with inline confirmation. A standalone page can contain `[zion_email_guard]` or `[zion_email_guard purpose="checkout"]`.
5. Verify the same address you submit in the registration/billing form. Verification is scoped to this browser session and purpose; changing email requires a new verification.
6. Checkout Blocks automatically displays the verification gate. No shortcode, page edit or theme change is required. The same checkout URL shows a contact field with a confirmation link and OTP modal. The order button remains disabled. Initial verification reloads this same URL once to safely initialize native Blocks; there is no separate confirmation page. Subsequent email changes use the modal directly below the native field without navigation. Existing completed-order thank-you pages are not gated.

Exclude checkout and verification routes from full-page/edge response caches. The plugin marks checkout as non-cacheable, but an upstream cache serving pages before WordPress runs must also be configured correctly. Checkout strings use WordPress translation APIs, with a bundled Romanian JSON translation. The older registration widget's JavaScript localization is pending. Do not enable mail-content/debug logging: mail delivery necessarily contains the transient plaintext code.

## Developer checks

```sh
composer install
composer validate --strict
composer check
npm ci
npm run lint
bash tests/environment/run.sh
bash tests/environment/browser.sh
npx playwright install chromium
npx playwright test
```

The Docker test project is named `zeg-foundation-tests` and uses isolated MariaDB/WordPress volumes. The base profile publishes no ports; the browser profile binds HTTPS only to localhost:9443. Test credentials are public disposable fixtures. Integration tests require `https://zeg.test`; browser fixtures require the explicitly configured local HTTPS test site. Run in a fresh environment; remove only its own data with `docker compose -f tests/environment/compose.yml --profile browser down -v` after testing. It never connects to production. See [contributing](CONTRIBUTING.md).

WP-CLI: `wp zion-email-guard health` and `wp zion-email-guard cleanup`.

Create an installable ZIP with `php tools/package.php`: `build/zion-email-guard-0.3.0.zip`. This package uses the built-in PSR-4 loader and excludes tests, fixtures, vendor, node_modules and Git metadata. The browser test environment binds HTTPS only on localhost:9443 with a test certificate; its known synthetic OTP is installed as a keyed hash by a CLI-only fixture, never returned by a product endpoint or persisted as plaintext.

## Scope and limits

Administrative user provisioning, direct third-party `wp_insert_user()` calls, custom registration APIs, social login, multisite, order-pay, express wallets and subscription renewals require explicit adapters and acceptance tests. No universal low-level pre-insert WordPress veto is claimed. Default privileged WordPress REST user creation retains WordPress capability checks. Checkout proofs are reusable for 15 minutes to support checkout retries; registration proofs are consumed once. There is no permanent verified flag on user accounts.

Turnstile is a documented optional extension boundary, not an implemented integration. Advanced audit search/export, privacy exporter/eraser, broader mail-provider qualification and a broad compatibility/payment matrix are future stages. The inline portal uses the native contact field selector and WooCommerce plugin scope/data stores; these boundaries must be requalified after WooCommerce changes. Deactivation stops cleanup and preserves records; uninstall deliberately preserves data until an explicit erasure workflow exists.

See [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), [roadmap](docs/ROADMAP.md), [security policy](SECURITY.md) and [changelog](CHANGELOG.md).

Authorized [live validation on 2026-11-30](docs/LIVE-VALIDATION-2026-11-30.md) confirmed real Gmail OTP delivery, verified public customer registration and guest/authenticated native Checkout initialization without order submission or payment. Version 0.2.1 also keeps pending-code instructions and verification errors visible during background status refresh.

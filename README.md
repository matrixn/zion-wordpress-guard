# Zion Email Guard

**Verify first. Trust by design.**

Standalone WordPress and WooCommerce email ownership verification by [Zion3D](https://zion3d.ro).

| Property | Value |
| --- | --- |
| Version | 0.1.0 |
| Slug / text domain | `zion-email-guard` |
| Namespace | `Zion\EmailGuard` |
| License | GPL-2.0-or-later |
| PHP requirement | 8.2+ |
| Repository | [matrixn/zion-wordpress-guard](https://github.com/matrixn/zion-wordpress-guard) |

This is a working **foundation release for isolated/staging evaluation**, not a completed production security certification. Read [implementation status](docs/IMPLEMENTATION-STATUS.md) and [compatibility](docs/COMPATIBILITY.md) before activation. Activation enables mandatory verification on integrated paths; prepare the verification UI first to avoid interrupting registration or checkout.

## Implemented

- Modular PSR-4 bootstrap, constructor injection, lazy container, integration registry, activation/deactivation, schema migrations, centralized failure handling and health checks.
- Seven prefixed InnoDB tables: flows, challenge generations, proofs, mail attempts, audit events, rate counters and anonymous sessions. Security decisions use database transactions and locks, never cache or transients.
- Six-digit CSPRNG OTPs, keyed HMAC storage, ten-minute challenges, five attempts, one-time challenge consumption, generation replacement, session/email/purpose binding and 15-minute verification proofs.
- Secure HttpOnly SameSite=Strict one-hour session cookie; HTTPS required. Same-origin REST requests and session-bound CSRF tokens. No OTP/email/IP plaintext stored in plugin tables.
- Per-IP, per-email and per-session mail limits plus 60-second resend cooldown. Site mail uses `wp_mail`; no paid service needed. Accepted mail does not mean delivered mail.
- Public WordPress registration gate, WooCommerce customer-registration gate, classic checkout validation and strict Store API pre-callback gate. Authenticated customers are subject to the same billing-email checks.
- Verification widget, shortcode, administrator-only health/audit screen, retention setting, Site Health, bounded cleanup, privacy-policy suggestion and WP-CLI health/cleanup commands.

## Staging installation

1. Copy this project into `wp-content/plugins/zion-email-guard`, excluding development dependencies, tests and repository metadata. Composer is optional at runtime: the plugin includes a small PSR-4 loader.
2. Use HTTPS and a database user permitted to create InnoDB tables and acquire advisory locks. Activate on a single WordPress site. Multisite activation is rejected.
3. Check **Settings → Zion Email Guard** and **Tools → Site Health**. Arrange reliable WP-Cron execution for retention.
4. Standard WP and WooCommerce registration forms and classic checkout receive widgets automatically. A standalone page can contain `[zion_email_guard]` or `[zion_email_guard purpose="checkout"]`.
5. Verify the same address you submit in the registration/billing form. Verification is scoped to this browser session and purpose; changing email requires a new verification.
6. For Checkout Blocks, place the checkout-purpose shortcode in a **Shortcode block before the Checkout block**, or on a preceding verification page. A native Blocks extension and automatic checkout resumption are not implemented. Strict gating can interrupt Blocks initialization until its customer billing email matches an active proof. This UX is a production blocker.

Do not place verification routes behind a response cache. PHP strings are translated; JavaScript status localization is pending. Do not enable mail-content/debug logging: mail delivery necessarily contains the transient plaintext code.

## Developer checks

```sh
composer install
composer validate --strict
composer check
npm ci
npm run lint
bash tests/environment/run.sh
```

The Docker test project is named `zeg-foundation-tests`, uses an isolated MariaDB database and no published ports. Test credentials are public disposable fixtures. Tests refuse to run unless the site URL is `https://zeg.test`. Run it in a fresh environment; remove its own data with `docker compose -f tests/environment/compose.yml down -v` after testing. It never connects to production. See [contributing](CONTRIBUTING.md).

WP-CLI: `wp zion-email-guard health` and `wp zion-email-guard cleanup`.

Create an installable ZIP with `php tools/package.php`: `build/zion-email-guard-0.1.0.zip`. This package uses the built-in PSR-4 loader and excludes tests, vendor, node_modules and Git metadata. Version 0.1.0 remains for staging evaluation.

## Scope and limits

Administrative user provisioning, direct third-party `wp_insert_user()` calls, custom registration APIs, social login, multisite, order-pay, express wallets and subscription renewals require explicit adapters and acceptance tests. No universal low-level pre-insert WordPress veto is claimed. Default privileged WordPress REST user creation retains WordPress capability checks. Checkout proofs are reusable for 15 minutes to support checkout retries; registration proofs are consumed once. There is no permanent verified flag on user accounts.

Turnstile is a documented optional extension boundary, not an implemented integration. Advanced audit search/export, privacy exporter/eraser, real mail delivery tests, native Blocks UI and a broad compatibility matrix are future stages. Deactivation stops cleanup and preserves records; uninstall deliberately preserves data until an explicit erasure workflow exists.

See [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT-MODEL.md), [roadmap](docs/ROADMAP.md), [security policy](SECURITY.md) and [changelog](CHANGELOG.md).

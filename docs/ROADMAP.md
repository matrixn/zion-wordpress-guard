# Roadmap

## 0.1.0 foundation

- [x] Standalone modular plugin, lifecycle/schema, configuration and health checks.
- [x] Persistent OTP/session/proof/rate-limit/mail/audit models.
- [x] Registration, classic checkout and early Store API gate adapters.
- [x] Verification widget, shortcode, admin health/audit, retention and CLI.
- [x] Development tooling, initial tests and CI configuration.

## Before production qualification

- [ ] Native Checkout Blocks extension: verify billing email before draft creation, initialize safely, resume checkout, respond to billing/email/cart changes.
- [ ] Exhaustive real browser tests of guest/authenticated classic/Blocks and actual account/order counts on supported versions.
- [ ] Multiple-worker races, deadlocks, database outage/recovery and retention backlog benchmarks.
- [ ] Explicit adapters or safe rejection for third-party registration, social auth, order-pay, express wallets, renewals and API paths.
- [ ] Release support matrix across concrete WordPress/WooCommerce/PHP/database versions, HPOS and multisite decision.
- [ ] Advanced audit search, pagination/export/redaction, alerting and privacy exporter/eraser.
- [ ] Full JS translation/accessibility review, POT catalog, localized email templates and mail delivery diagnostics without secrets.
- [ ] Optional Turnstile adapter and administrator configuration; email proof remains mandatory.
- [ ] Signed/reproducible release packaging, uninstall erasure workflow, upgrade recovery tests and independent security review.

Commercial distribution must not turn incomplete integration coverage into a security guarantee. No paid verification service will be required for core operation.

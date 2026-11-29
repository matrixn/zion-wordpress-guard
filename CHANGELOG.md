# Changelog

## 0.2.0 — 2026-11-30

- Gate native Checkout Blocks before its PHP render callback and browser initialization until a session/email/purpose-bound proof exists.
- Add native WooCommerce integration registration, OrderMeta SlotFill, validation-store checks, localized React verification UI, cooldown and cart-only checkout resumption.
- Recheck proofs on email changes, tab visibility and a 30-second interval; preserve strict backend enforcement on every checkout request.
- Add CSRF-protected, bounded proof-status requests, checkout no-cache headers and block-render lockdown on bootstrap failures.
- Add real HTTPS Chromium guest/authenticated tests, isolated CLI-only OTP fixtures and additional pre-render/expiry integration tests. Add WooCommerce analysis stubs and versioned 0.2.0 packaging.
- Browser deployment of 0.1.0 was performed inactive on zion3d.ro before the updated integration was prepared. Final deployment details are recorded in docs/IMPLEMENTATION-STATUS.md.

## 0.1.0 — 2026-11-29

- Initialized standalone Zion Email Guard project and permanent contributor instructions.
- Added modular bootstrap, dependency container, integration registry, configuration, migrations and lifecycle.
- Added transactional OTP verification, anonymous sessions, keyed hashing, persistent limits, proofs, mail tracking and redacted auditing.
- Added registration/classic checkout/Store API gates, verification widget, REST endpoints, admin dashboard, health checks, privacy retention and CLI commands.
- Added Composer/Node tooling, lockfiles, PHP/JS checks, automated tests and GitHub Actions.
- Foundation release; remaining production blockers and verified environments are tracked in documentation.

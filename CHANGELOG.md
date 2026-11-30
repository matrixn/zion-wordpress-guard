# Changelog

## 0.3.0 — 2026-11-30

- Replace the separate verification panel with an inline email confirmation link and accessible native dialog. Show the destination address, six-digit code entry, resend cooldown and positive verified-field feedback.
- Preserve strict pre-render gating: initial verification initializes Checkout on the same URL; subsequent native email re-verification and classic checkout use the modal without navigation. Native submission uses validation and WooCommerce's documented checkout-disable thunk; classic submission is disabled until server proof succeeds.
- Add pseudonymous session milestones and an administrator-only report for cart/checkout visits, email entry, mail acceptance, verification and order submission. Infer possible abandonment after 30 minutes of inactivity; never store the email value, IP, cart contents or payment data in diagnostics.
- Add schema v2 with an eighth InnoDB table, atomic milestone writes, bounded reports/retention, a collection switch, CSRF/origin/rate-limited observations and privacy-policy text. Browser observations cannot forge server-only milestones or authorize orders.
- Share session bootstrap across frontend modules to avoid parallel cookie creation. Bundle Romanian checkout strings and add integration/browser coverage.


## 0.2.1 — 2026-11-30

- Preserve pending-code instructions and explicit verification errors during background proof polling and tab visibility refresh. Proof validity and checkout blocking still update immediately from server results.
- Add browser regressions for background refresh after sending a code and after a wrong code, followed by successful verification.
- Correct the inherited yocto-queue lockfile entry to published 0.1.0 metadata so clean-cache installs do not request a nonexistent 0.2.0 archive. Runtime plugin files are unaffected.
- Include internal checkout-draft orders explicitly in acceptance counters and prove detection with an isolated disposable draft fixture.
- Record authorized production Gmail delivery, duplicate/unverified registration rejection, wrong-code rejection, verified customer creation and guest/authenticated Checkout Blocks resumption without orders or payments. Personal recipient addresses and OTPs are excluded from documentation.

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

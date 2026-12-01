# Changelog

## 0.7.1 — 2026-12-01

- Consolidate plugin administration under Zion Email Guard. Keep old read-only bookmarks working through capability-checked redirects.
- Integrate the Checkout sessions report into Control Center and preserve syntax validation settings and audited disclosure for dummy mail records.

## 0.7.0 — 2026-11-30

- Add Control Center with UTC metrics and comparisons, live verification monitor, timelines, email logs, security events and a guided setup checklist.
- Add dedicated administrative capabilities, nonce-protected routes, audited metadata exports and recipient disclosure, challenge cancellation, proof revocation and temporary account exemptions.
- Add nine settings tabs, server-enforced OTP and proof durations, interactive appearance and mail previews, and configuration import/export and reset.
- Add schema 6 tracking and retention, WordPress personal-data hooks and guarded opt-in uninstall erasure.

## 0.6.0 — 2026-11-30

- Use one accessible verification interface on native registration, classic checkout and Checkout Blocks.
- Open confirmation on valid email blur by default and require an explicit request to send an OTP. Add inline and full-page modes, themes, focus handling, reduced motion and configurable automatic verification.
- Add six- to eight-digit segmented entry, server-based expiration and retry timing, remaining attempts and resends, and configurable abandonment policies that revoke stale proofs.
- Exercise test-only card and express gateways on the native Store API payment hook with HPOS on and off. Keep native express blocks suppressed pending provider qualification.

## 0.5.0 — 2026-11-30

- Recheck exact normalized public account email immediately before user persistence and provide a public registration SDK. Audit privileged provisioning.
- Add explicit strict and standard Blocks modes, WooCommerce session binding, atomic final submission claims and classic fallback outside the tested Blocks version.
- Recheck actual billing email before new-order saves and payment on integrated paths. Add signed versioned customer identity records, optional trust period and account-email invalidation.

## 0.4.0 — 2026-11-30

- Reuse wp_mail through a transport abstraction, with concurrency-safe correlated send reservations, explicit acceptance/failure/uncertainty, network calls outside transactions and bounded recovery without persistent OTP bodies or automatic retries.
- Add responsive navy/emerald HTML and plain-text verification mail, English/Romanian copy, safe branding/subject/sender settings and protected dummy previews/test messages.
- Expand audit context and lifecycle events, HMAC-linked immutable entries, authenticated aggregate occurrence counters, integrity scanning, retention anchors and administrator provisioning/configuration/export/access events.
- Add AES-256-GCM encrypted recipients, keyed search, masked administrative lists, audited reveals, bounded JSON exports and key-ring rotation. Schema v4 upgrades legacy audit rows without inventing historical signatures.
- Warn about possible third-party body logging/queue conflicts. Provider receipt authentication is a trusted adapter extension contract; no real delivery webhook/provider is bundled.
- Deploy the previously completed 0.3.0 API stage through WordPress at the user's explicit request; see its separate deployment record. Qualification and deployment of 0.4.0 are recorded in implementation status.

## 0.3.0 — 2026-11-30

### Public API and abuse-prevention stage

- Add structured, strictly validated session/request/verify/resend/status/change-email/cancel endpoints with no-store success/error responses, HTTP 429/Retry-After, correct methods and plain-permalink routing. Preserve challenge and POST-status compatibility routes; update bundled clients for the new envelope.
- Add hashed public flow selectors bound to session/generation, explicit cancellation/revocation, fixation/expiry tests and session-bound CSRF independent of guest nonces. Preserve cumulative flow failures across resends and recheck stale operations under the session lock.
- Add atomic independent recipient hourly/daily, IP, session, distinct-recipient, purpose, site and email-change budgets. Add explicit trusted-proxy parsing, canonical IPv4/IPv6 identities and configurable shared-network limits.
- Implement optional, disabled-by-default Turnstile with encrypted/server-configured secrets, hostname/action/time validation, atomic local replay prevention, bounded official Siteverify calls and a conditional browser bridge. OTP proof remains mandatory.
- Add local allow/deny/disposable screening, IDN normalization and optional DNS MX/A/AAAA fallback, Null MX handling and retryable resolver errors without SMTP probing.
- Add schema v3 with budget-preserving legacy migration, actionable Site Health guidance, redacted policy auditing, privacy text and API documentation. Execute three-version database/concurrency tests, unit tests and HTTP/browser/provider-fixture regressions. Keep metadata 0.3.0 with a new asset revision and archive suffix; this stage does not deploy to production.

### Earlier inline-checkout stage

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

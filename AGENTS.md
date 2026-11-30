# Zion Email Guard — permanent project instructions

Read this file before every implementation stage. Standalone GPL-2.0-or-later WordPress plugin by Zion3D, https://zion3d.ro. Slug/text domain `zion-email-guard`, namespace `Zion\EmailGuard`, initial version 0.1.0. Tagline: Verify first. Trust by design.

## Architecture and conventions

- PHP >=8.2, strict types, typed properties, final focused services, constructor injection, PSR-4. Use WordPress APIs; no application framework. WordPress coding standards apply, except PSR-4 filenames/classes/namespaces.
- Modules: Core, Contracts, Database, Security, Verification, RateLimiting, Sessions, Mail, Audit, Settings, Admin, REST, Frontend, Integrations/WordPress, Integrations/WooCommerce, Integrations/Turnstile, Privacy, CLI. Assets, Templates, Languages, Tests and Documentation have dedicated directories.
- Container owns service wiring; integrations register through IntegrationRegistry and implement Integration. WooCommerce loads conditionally. Optional integrations must never break WordPress alone.
- Use prefixed custom InnoDB tables, UTC times, prepared SQL, bounded reads/deletions and versioned migrations. Check every security-relevant DB write. Never use transients/cache as security authority. Redis is optional only.
- Never overwrite unrelated work, modify WP/WooCommerce core, themes or production databases. No production deployment without explicit request.

## Security invariants

- No public account or protected checkout may proceed without an unexpired proof bound to normalized email, anonymous session and purpose. Authenticated users are not exempt. Strict mode gates Store API before callbacks, including GET/PUT/PATCH and batch subrequests.
- Native Checkout Blocks must be gated before PHP rendering and browser hydration. Apply the final pre-render decision after core filters, preserve native validation on email changes/expiry and keep the backend authoritative. Do not require theme edits or manually placed shortcodes for native Checkout.
- Never persist/log/return plaintext OTP. Plaintext exists transiently only for hashing and mail dispatch. CSPRNG OTP; keyed HMAC with server secret; constant-time comparison; five attempts, ten-minute challenge lifetime. Successful verification consumes challenge atomically.
- Challenge generations invalidate old challenges/proofs. Lock session row for flow transitions, enforce resend cooldown and persistent IP/email/session limits. Lock proof row when authorizing and consume account-registration proof once. Checkout proofs are scoped and short-lived for Store API retries.
- Secure, HttpOnly, SameSite=Strict opaque session cookie on HTTPS; hash session tokens. Ignore forwarded IP headers unless the immediate peer is explicitly configured as trusted; validate bounded chains right-to-left. Never infer trusted TLS termination from arbitrary headers. Production HTTPS required. CSRF token bound to session; reject foreign origins. No email-existence responses.
- Parameter validation, output escaping, capabilities and nonces on administration; never log raw email/IP, session tokens, proofs or OTPs. Fail closed for protected operations when storage/mail/crypto is unavailable. Do not silently swallow failures or disclose internal exceptions.
- Privileged administrative provisioning is outside public registration scope. Explicitly document unsupported third-party registration, multisite and accelerated checkout paths. Never claim comprehensive protection without tests.

## Acceptance and delivery

- Run Composer validation, PHP lint, PHPCS WordPress standards, PHPStan, PHPUnit and JS lint. Add meaningful negative/concurrency coverage for security changes. Record exact environments and actual results; CI configuration is not a passing CI run.
- Test PHP 8.2/8.4/8.5 where available, WP with and without WooCommerce, classic and Blocks checkout, guests/authenticated users, replay/rate limits/CSRF/database failure. Never claim untested compatibility.
- Update README.md, CHANGELOG.md and docs/IMPLEMENTATION-STATUS.md each stage. Keep docs/ARCHITECTURE.md, THREAT-MODEL.md, ROADMAP.md and COMPATIBILITY.md accurate. Clearly distinguish foundation from production readiness.
- No paid external service required. Turnstile optional; never treat it as email proof. Preserve data on deactivation/uninstall until an explicit erasure policy exists.
- Commit only intended source and lockfiles, never vendor/node_modules, secrets or runtime data. User authorized commit and push to origin main for this initial stage.
- Version bumps must change project-owned metadata only; never globally replace version strings in dependency lockfiles. Validate npm installation with an empty task-local cache when lock metadata changes.
- Order-creation acceptance counters must explicitly include `wc-checkout-draft`; validate the counter against a disposable internal draft fixture inside the isolated test environment. An empty production Orders screen alone is not proof of database-wide draft absence.
- Analytics/Journeys is diagnostic only: no raw email/IP, cart/payment data or security identifiers in reports; browser observations cannot mark code-sent, verified or order-submitted. Only server hooks may record those milestones. Never use observations to authorize checkout. Inactivity is an estimate of possible abandonment, not proof. Keep collection controllable, retention bounded and reports capability-protected.
- Keep checkout confirmation inline under the email field with an accessible OTP dialog, positive verified feedback and submit locking. Initial Blocks initialization must still follow server proof on the same checkout URL. Re-verification must retain native form state and avoid navigation. Preserve WooCommerce's own validation/calculation locks.
- Public flow selectors must differ from database IDs, be stored as keyed hashes and bind to session plus generation. Verify/resend/cancel must recheck generation under the session lock. Resend must not reset cumulative invalid-attempt counts. Migrations must preserve legacy abuse budgets and be resumable after interruption.
- Public API schemas reject unknown/coerced fields and oversized bodies. Cover both pretty and core rest_route routing. Send no-store headers on success and errors; use 429/Retry-After for limits. Independent quota reservations must commit, and distinct-recipient admission must be atomic. No public email/account existence lookup.
- Turnstile/DNS are optional and off by default. Required Turnstile must validate expected hostname/action/time and locally consume token hashes atomically, without granting email proof. Encrypt stored provider secrets, keep them out of HTML/REST/audit, and fail closed on required provider failure. DNS must support MX-less A/AAAA fallback, reject Null MX, treat resolver failure as retryable and never probe mailboxes.
- When the requested plugin version is unchanged between stages, change the asset revision for an incompatible client contract and retain prior exact release archives using a descriptive package suffix. Keep version metadata at the user's requested value.

# Implementation status — 0.1.0

Date: 2026-11-29. Status: working foundation; **not yet qualified for production**.

## Delivered files and behavior

- `zion-email-guard.php`, `src/Core/*`, `src/Contracts/*`: standalone PSR-4 bootstrap, DI container, registry, lifecycle, generic safe errors and health checks.
- `src/Database/*`: version-1 migrations, advisory migration lock, seven InnoDB tables, checked SQL and transaction wrapper.
- `src/Security/*`, `src/Verification/*`, `src/Sessions/*`, `src/RateLimiting/*`: keyed hashing, anonymous secure cookie sessions, origin policy, OTP generations/attempts, proofs and persistent limits.
- `src/Mail/*`, `src/Audit/*`: WordPress mail transport contract, acceptance/failure attempts, allowlisted redacted events.
- `src/Integrations/WordPress/*`, `src/Integrations/WooCommerce/*`: public native registration/customer creation gates, classic checkout validation, strict pre-callback Store API gate. WooCommerce is optional.
- `src/REST/*`, `src/Frontend/*`, `templates/*`, `assets/*`: HTTPS same-origin/CSRF verification API and accessible basic verification widget/shortcodes.
- `src/Admin/*`, `src/Settings/*`, `src/Privacy/*`, `src/CLI/*`: capability-protected health/audit, bounded retention setting/cleanup, privacy-policy content, Site Health and CLI.
- `AGENTS.md`, project policy/documents, `.gitignore`, `.gitattributes`, Composer/npm tooling and lockfiles, `.github/workflows/ci.yml`, unit and disposable database integration tests, release ZIP builder.
- Turnstile and translation catalog work are explicitly documented extension boundaries; no placeholder claims of implemented protection.

## Verification evidence

Developer checks: Composer validation, PHP syntax checks, WordPress PHPCS, PHPStan level 5, PHPUnit and ESLint. PHPUnit passes 11 tests / 21 assertions on PHP 8.2.17, 8.4.14 and 8.5.13. npm dependency audit reported zero vulnerabilities at installation; this is not a source security audit.

Final database suites: **46 WordPress assertions and 29 WooCommerce assertions per PHP version**, using Linux PHP 8.2.36, 8.4.28 and 8.5.13, WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13. `composer check` also passed under WSL PHP 8.4.27. PHPCS completed with zero errors/warnings; PHPStan reported no errors. ESLint uses the installed 10.x toolchain on Node 24.22.1. The versioned ZIP is generated locally under `build/` and excluded from Git.

Real isolated database tests exercise native WordPress registration denial/success, customer-creation denial/success, OTP failure/replay/exhaustion, email/purpose/session binding, generation replacement, proof expiry, persistent limits, origin/CSRF checks, mail failure, missing-table failure, lifecycle preservation and InnoDB schema idempotency. Two independent PHP workers contend on the same correct OTP and registration proof; exactly one succeeds in each case.

WooCommerce tests exercise classic and Store API gates with guests and authenticated users. Actual Store API GET/POST/PUT requests against a non-empty cart return the plugin's 403 before callbacks and leave order counts unchanged. Hook contracts for PATCH and verified checkout proofs are covered. No real payment or browser checkout is claimed.

See COMPATIBILITY.md for exact environments and remaining qualification limits. The isolated Docker project has no published ports and uses synthetic data/test-only credentials. Production, WordPress core, WooCommerce core and active themes were not modified. Remote CI results must be checked independently after push.

## Remaining production blockers

1. Native Checkout Blocks UI and safe initialization/resumption, complete browser checkout/payment tests and broad route/batch/HPOS acceptance.
2. Third-party account-creation/checkout adapters or explicit route rejection, plus multisite and privileged provisioning policy.
3. Sustained multi-worker/load/deadlock tests, migration recovery, real HTTPS/cookie/cache/proxy and mail-delivery qualification.
4. Advanced audit operations, privacy exporter/eraser, complete translations, uninstall erasure and independent security review.

Strict checkout is mandatory in this version. Existing users receive no exemption. Checkout proofs expire after 15 minutes and support retries; account-registration proofs are single-use. Deactivation preserves security data. No deployment was performed.

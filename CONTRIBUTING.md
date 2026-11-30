# Contributing

Mail/audit changes must run `tests/Integration/mail-audit.php` in the fresh isolated site. It covers transport claims/failures/interruption, four-worker duplicate requests, cancellation during transport, redaction/injection, provider-receipt trust, encryption/rotation and independent audit tamper/retention/migration fixtures. `tests/Browser/mail-audit.spec.mjs` covers administrative permissions, nonce rejection, dummy preview/test and masked reveal/export. No fixture may send real mail or persist a real OTP. Keep provider mocks and test keys out of release ZIPs.

Read AGENTS.md before changing code. Keep changes small and scoped, use constructor injection and PSR-4 names, and retain PHP 8.2 syntax compatibility. Run the Composer checks and ESLint before committing. Lockfiles belong in Git; vendor, node_modules, credentials, mail contents and runtime database files do not.

Tests must exercise security outcomes: replay denial, email/session/purpose binding, expiry, attempt exhaustion, persistent rate limits, SQL failures and concurrency. Do not replace transactional integration tests with mocks that merely reproduce the implementation.

The API suite dispatches real REST requests before WooCommerce is installed, tests schema/method/cache/session boundaries and runs four independent connections behind a database barrier for quota and token-claim contention. Migration tests simulate the previous schema and preserve legacy failures/resends. Browser tests additionally exercise real HTTPS headers/cookies, core rest_route URLs, native/classic forms and a conditional fake Turnstile SDK/provider. No real CAPTCHA, OTP mail or provider credential is used in these fixtures, which are excluded from ZIPs.

`tests/environment/run.sh` creates only its named Docker test project, downloads currently available WordPress/WooCommerce and runs tests inside its isolated site. Run on Linux/WSL with Docker Compose. It expects a fresh site. Do not change its URL to production or reuse production credentials. To repeat from scratch, remove only this test project's containers/volumes using its Compose file. Pin release versions for release qualification; a latest-version smoke test is not a support range.

The PHPCS rules use WordPress conventions with explicit PSR-4 filename, documentation and typed database-wrapper exceptions. Security SQL must still use prepared placeholders for values and table names from the closed table allowlist. Never use blanket inline exclusions to hide security findings. Document every new hook and its position relative to persistence.

Update README.md, CHANGELOG.md and implementation/compatibility documents with actual results. CI definitions alone are not evidence of passing runs. Do not deploy during development.

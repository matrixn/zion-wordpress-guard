# Implementation status — 0.7.1

## Control Center

Version 0.7.1 consolidates the five legacy WordPress Settings entries into Zion Email Guard. Legacy bookmarks redirect to the appropriate Control Center sections after authorization. The 0.7.1 WordPress and WooCommerce integration run passed 393 assertions on WordPress 7.1.5, WooCommerce 11.3.1, PHP 8.2.36 and MariaDB 11.4.13 with HPOS. Composer validation, PHPCS, PHP lint, PHPStan, PHPUnit (15 tests, 37 assertions) and ESLint passed. Four focused localhost Chromium tests passed across navigation, all five legacy redirects, customer access denial and dummy mail logging and disclosure.

Version 0.7.0 delivers the administration application, schema 6, OTP lifecycle settings, scoped exemptions and WordPress privacy operations. The Control Center guide documents how figures are counted, the scope of delegation and the distinction between transport acceptance and provider confirmation. [Control Center guide](CONTROL-CENTER.md)

The 0.7.0 production deployment verified the live Overview and a healthy schema 6 with Strict checkout and verification on every submission. [Deployment record](DEPLOYMENT-0.7.0-2026-11-30.md)

The local database suites passed on WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13 with PHP 8.2.36 and 8.5.13 using HPOS, and PHP 8.4.28 using legacy order storage. Each full run passed 382 assertions, including the initial 30 Control Center checks. The expanded Control Center suite then passed 41 assertions on each PHP version, including nonempty v5-to-v6 backfill, masking, privacy erasure, proof revocation, strict capabilities and lockout persistence after cancellation. A separate disposable fixture confirmed default uninstall retention and explicit plugin-only erasure.

All 15 localhost HTTPS Chromium tests passed, including Control Center navigation, the preview and setup checklist, customer access denial and the registration and checkout regression suites. A separate check confirmed the Overview renders at desktop and 390 px widths without page-level horizontal overflow. Mail and payments in these tests are fixtures. Large-store query load, independent accessibility certification and third-party provider delivery are outside the executed coverage.

Composer strict validation, PHP lint, PHPCS, PHPStan, PHPUnit (15 tests and 37 assertions), clean-cache npm installation and ESLint passed locally.

## Earlier: shared verification interface

Version 0.6.0 delivers the shared registration and checkout interface. It retains schema v5 and uses the existing verification engine. The added REST route revokes the previous address without sending a code. See [settings and behavior](FRONTEND.md).

Version 0.6.0 is active on zion3d.ro. WordPress reported healthy HTTPS and schema, Strict checkout, verification on every submission, and the modal-on-blur defaults. [Deployment record](DEPLOYMENT-0.6.0-2026-11-30.md)

The isolated card and express fixtures registered real test-only WooCommerce gateway IDs and verified that the Store API invokes their payment callback once after an exact proof, with no invocation or order persistence for absent proofs, mismatches or replay. Tests exercised both HPOS and legacy storage, including WooCommerce's bundled COD and BACS gateways. No payment provider, wallet or production order was used. [Gateway evidence and limits](INTEGRATIONS.md)

The WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13 test matrix passed 352 assertions per run on PHP 8.2.36, 8.4.28 and 8.5.13 with HPOS. The same 352 assertions passed with legacy order storage on PHP 8.2.36. The WordPress, migration, API and mail suites run before WooCommerce activation. Composer strict validation, PHP syntax checks, WordPress PHPCS, PHPStan, PHPUnit (15 tests, 37 assertions on WSL PHP 8.4.27), clean-cache npm installation and ESLint passed. Four focused localhost Chromium tests passed across navigation, all five legacy redirects, customer access denial and dummy mail logging and disclosure.

All 13 HTTPS Chromium 159.0.8154.6 tests passed. They cover native guest and authenticated checkout, the classic checkout guard and real unverified AJAX POST rejection, email changes and expiry, Romanian mobile copy, explicit dispatch, keyboard interaction, inline eight-digit paste and auto-verification, the full-page submit trigger, administrative permissions and controlled Turnstile behavior.

Separate 320 px RTL/dark/reduced-motion keyboard smoke checks passed on Chrome 158.0.8127.38, Edge 158.0.4370.45, Firefox 159.0 and Playwright WebKit 27.2 on Windows. They verified exact address display, focus inside the modal, Escape dismissal and no email request on blur. WebKit is engine coverage. Safari on Apple hardware and system OTP autofill remain untested. A separate Chromium check with JavaScript disabled displayed the recovery message and confirmed the Checkout block did not initialize.

## Server-side integrations

See [INTEGRATIONS.md](INTEGRATIONS.md) for reviewed source paths, strict and standard behavior, the SDK, authenticated identity policy and gateway boundaries. Schema v5 adds cart, submission and account-claim state to proofs. Version 0.4.0 evidence below is historical.

Version 0.5.0 is active on zion3d.ro. WordPress administration reported a successful update, healthy HTTPS and schema, Strict checkout and verification on every submission. The [deployment record](DEPLOYMENT-0.5.0-2026-11-30.md) identifies the exact archive and live checks.

Local WordPress 7.1.5 and WooCommerce 11.3.1 on MariaDB 11.4.13 passed 331 assertions on PHP 8.2.36 and 330 on PHP 8.4.28 and 8.5.13. The later 8.2 run added an assertion for the separate first-checkout identity setting. WooCommerce, offline payment, Blocks and diagnostics suites also passed on PHP 8.2 with HPOS disabled. The 12 offline payment assertions use real COD and BACS gateway code in disposable stores. They cover denial before payment, verified submission, verified Blocks account creation and replay. No payment provider sandbox was configured. Card and express claims are limited to rejection of synthetic new-order requests and suppression of native express blocks.

Ten Chromium HTTPS tests passed, including native guest and authenticated checkout, classic checkout, and direct POST rejection through both Store API routing formats. Composer validation, PHP lint, WordPress PHPCS, PHPStan, ESLint and PHPUnit passed. PHPUnit ran 15 tests and 37 assertions on PHP 8.2, 8.4 and 8.5. The CI configuration covers both HPOS settings. These are local results.

Date: 2026-11-30. Working standalone plugin with native Checkout Blocks integration. Qualification is limited to the environments and flows below; no universal production certification is claimed.

## Earlier: transactional mail and audit

Version **0.4.0** implements the [transactional mail/audit design](MAIL-AUDIT.md): wp_mail transport abstraction, correlated one-time send claims outside transactions, accepted/failed/uncertain outcomes, interruption recovery without stored OTPs, trusted receipt extension contract, navy/emerald HTML/text templates, English/Romanian mail and protected branding/preview/dummy tests. Schema v4 adds encrypted recipients, chain head and authenticated occurrence counters (12 tables), richer signed audit context, masked search/export and audited reveals, bounded retention anchors and recipient key rotation.

Database matrix: **295 assertions per PHP version** (46 WordPress, 3 migration, 115 public API/security, 60 mail/audit, 29 WooCommerce, 13 Blocks, 29 diagnostics), Linux PHP 8.2.36 / 8.4.28 / 8.5.13, WordPress 7.1.5, WooCommerce 11.3.1, MariaDB 11.4.13. Mail tests include four-process duplicate claims, false/exception/interrupted/lost-finalization outcomes, cancellation during transport, multipart hooks, no unrelated-mail capture, injection/redaction, trusted receipt boundaries, key rotation, v3 audit migration, tampering and retained-prefix integrity. They use only synthetic/intercepted mail.

PHPUnit: **15 tests / 37 assertions** passed on Windows PHP 8.2.17 / 8.4.14 and Linux PHP 8.5.13, plus WSL PHP 8.4.27 aggregate. Composer strict validation, PHP lint, PHPCS, PHPStan level 5 and ESLint passed. Four focused localhost Chromium tests passed across navigation, all five legacy redirects, customer access denial and dummy mail logging and disclosure. npm ci with a new task-local cache passed and audit reported zero vulnerabilities. The final HTTPS Chromium run passed **all 9 tests**: API, guest/authenticated Blocks, classic, session-report permissions, Romanian mobile modal, administrative mail/audit permissions/CSRF/preview/dummy-test/reveal/export, and two controlled Turnstile cases. Browser's earlier infrastructure interruption was an isolated HTTPS container stop; only the final complete run is counted.

The previously committed 0.3.0 API stage was deployed at the user's explicit request; [deployment evidence](DEPLOYMENT-API-2026-11-30.md) records its exact archive and healthy migrated state. Version **0.4.0 is now installed and active on zion3d.ro**: all 12 tables and recipient-crypto health pass; Romanian logo/template preview works and the observed complete audit check is valid (cursor 57). [The 0.4.0 deployment record](DEPLOYMENT-0.4.0-2026-11-30.md) pins the exact source/archive checksum and distinguishes observed live checks from fixture results. No live mail/order/payment was submitted. Real provider delivery receipt adapters, broad email-client/SMTP combinations, multi-node restore/load benchmarks and independent cryptographic review remain unqualified. Default transport acceptance never claims inbox delivery.

## Earlier: public API and security stage

The requested version remains **0.3.0**. Schema v3 adds the ninth table (hashed public selectors) and cumulative flow failure/resend/cancel state. [PUBLIC-API.md](PUBLIC-API.md) specifies all endpoints, strict schemas, structured errors/no-store headers, session isolation, atomic multi-dimensional quotas, explicit trusted proxies, local domain/IDN/DNS screening and optional Turnstile. Settings and Site Health cover operational prerequisites; stored provider secrets are encrypted and excluded from public output. New asset revision and package suffix distinguish this stage from the previous 0.3.0 inline package.

Final database matrix: **235 assertions per PHP version** (46 WordPress, 3 migration, 115 public API/security, 29 WooCommerce, 13 Blocks, 29 diagnostics), PHP 8.2.36/8.4.28/8.5.13, WordPress 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13. Four independent connections contend behind barriers for counters, distinct members and token claims; existing OTP/proof contention remains covered. The API tests execute before WooCommerce installation.

PHPUnit: **15 tests / 37 assertions** on PHP 8.2.17, 8.4.14 and 8.5.13, plus the WSL PHP 8.4.27 aggregate check. Composer strict validation, PHP lint, PHPCS, PHPStan level 5 and ESLint passed. Four focused localhost Chromium tests passed across navigation, all five legacy redirects, customer access denial and dummy mail logging and disclosure. Six HTTPS browser tests passed (API transport/cookies/cache/routing, guest/native, authenticated/native, classic, report access, Romanian modal), plus two controlled Turnstile browser tests. Plain rest_route transport was separately rechecked. Fake SDK/Siteverify fixtures test integration without real CAPTCHA, email or provider credentials.

This API stage is **not deployed to production**. Earlier live results below refer to their exact historical packages. Live Cloudflare account/CSP configuration, production DNS outage handling, sustained load and broader gateway/version matrices remain unqualified. No remote CI pass is inferred from local checks. The installable artifact is `build/zion-email-guard-0.3.0-public-api.zip`.

## Delivered behavior

- The 0.1.0 foundation remains: PSR-4/DI/bootstrap, seven InnoDB persistence models, versioned schema, keyed OTP hashing, anonymous secure sessions, scoped proofs, persistent limits, mail attempt tracking, redacted audit, admin health/settings, privacy retention and CLI.
- `BlocksGate.php` prevents the Checkout block's PHP render callback and inner-block initialization until its current WooCommerce billing email has an active session-bound checkout proof. It runs at the end of `pre_render_block` because earlier short-circuits can be replaced by core pre-render filters.
- `BlocksIntegration.php` uses WooCommerce's native integration registry, an inline contact-field portal and validation/checkout stores. `checkout-blocks.js`/CSS provide localized React verification, cooldown, email-change handling, proof rechecks and cart-only checkout resumption. No theme or checkout-page edits are needed.
- `/status` is a CSRF-protected, payload-bounded, persistently rate-limited proof check. The server still authorizes every protected Store API request; UI state never grants authority.
- Checkout is marked non-cacheable. Bootstrap failures also prevent native block rendering. Completed-order thank-you pages are preserved.
- The versioned ZIP excludes all development dependencies and test fixtures. CI includes quality, database integration and HTTPS browser jobs. WooCommerce stubs strengthen static analysis of the optional integration.
- Version 0.2.1 preserves pending-code instructions and explicit errors across background proof polling while continuing to update validation. The new regression fails against 0.2.0 and passes against the correction.

## Earlier executed verification

- Composer validation, PHP syntax checks, WordPress PHPCS, PHPStan level 5 and ESLint. PHPUnit: 11 tests / 21 assertions on local PHP 8.2.17 and 8.4.14; the foundation also passed PHP 8.5.13 and remains in the CI matrix.
- Database suites on Linux PHP 8.2.36, 8.4.28 and 8.5.13: 46 WordPress assertions, 29 WooCommerce assertions and 13 Blocks assertions per version (88 total), using WP 7.1.5, WooCommerce 11.3.1 and MariaDB 11.4.13.
- These cover actual account registration denial/success, OTP replay/exhaustion, email/session/purpose binding, generation replacement, expiry, persistent limits, origin/CSRF, mail failure, missing security table, lifecycle preservation and two-process OTP/proof contention.
- Real Store API GET/POST/PUT requests against a non-empty cart return the plugin's 403 and leave order counts unchanged for unverified emails, including authenticated customers.
- Chromium 159.0.8154.6 through Caddy HTTPS on localhost:9443: **2 browser tests passed** (guest and authenticated). Each proves there is no Checkout DOM or Checkout API initialization before verification, then verifies OTP, resumes native Checkout, checks secure/HttpOnly/SameSite cookie flags, changes the native contact email, checks WooCommerce validation, expires the server proof and confirms a reload cannot initialize Checkout. Order counts remain unchanged throughout.
- Browser mail is intercepted in an isolated fixture. A known synthetic code is installed exclusively as a keyed challenge hash by a CLI-only test helper; the plugin has no OTP-disclosure/debug endpoint. Isolated tests send no real mail or payments. Separate authorized live delivery/registration/checkout results are recorded below. Remote CI success is not inferred from local results.

## Deployment and limits

The user explicitly authorized browser deployment to the existing zion3d.ro administrator session on 2026-11-30. Version 0.2.0 was uploaded and activated; the admin health screen showed OK for PHP, HTTPS, schema, cron and all seven tables. See [deployment log](DEPLOYMENT-2026-11-30.md) for the observed UI results and uploaded archive checksum. Only plugin installation/activation and the plugin's managed schema/cron changed; core, themes, payment settings and existing orders were preserved. At that initial deployment, no production OTP email, payment or order was tested.

In the subsequent explicitly authorized live validation, real OTP delivery to the user's Gmail mailbox succeeded, public registration rejected missing/wrong verification and accepted the verified test alias as a Customer, and native Checkout resumed for both guest and authenticated sessions. No order was submitted and no payment was initiated; both test carts were restored. The approved test account remains. See [live validation](LIVE-VALIDATION-2026-11-30.md), including the minor feedback issue and mail-domain observation. The earlier deployment log is historical; live inbox delivery has now been exercised.

The corrected 0.2.1 package was subsequently uploaded through WordPress and remained active. Its live health screen reported all checks OK, and the Orders screen remained empty. The live-validation document records the exact uploaded ZIP checksum and distinguishes the 0.2.0 live flows from the 0.2.1 local regression and deployment checks.

Remaining qualification: paid orders/payment callbacks/refunds, broad batch/HPOS/historical-version coverage, third-party registration/express/order-pay/subscription adapters, CDN/proxy combinations, stress/deadlock/migration recovery, broader mail-provider qualification, advanced audit/privacy export/erasure, translations and independent review. Multisite remains unsupported; native field selectors, plugin scope and data-store APIs must be requalified after WooCommerce changes.

Strict checkout is mandatory. Authenticated users receive no exemption. Checkout proofs are reusable for 15 minutes; registration proofs are single-use. Deactivation preserves security data. Tests use named disposable Docker projects and synthetic data; the browser profile publishes only a loopback HTTPS port.

## 0.3.0 inline checkout and session diagnostics

See [feature specification and evidence](INLINE-CHECKOUT-AND-SESSIONS.md). The inline confirmation/modal, native submit locking, classic adapter, Romanian copy, schema v2 and pseudonymous session report supersede the earlier OrderMeta panel. Initial Blocks verification stays on the same URL with one authorized reload; subsequent native email re-verification has no navigation. Eight InnoDB tables are now required. Journey observations never authorize checkout.

This stage adds 29 database assertions per PHP line (117 total including the existing 46 WordPress, 29 WooCommerce and 13 Blocks assertions). Migration v1→v2 preserves security records; forged milestones, foreign origin, missing CSRF, unexpected email payloads, storage failure, retention and report bounds are covered. Final browser/check results are recorded in the feature document. Earlier live results and deployment notes remain historical; they do not certify the new interface.

The final 0.3.0 HTTPS Chromium suite passed all five tests (guest, authenticated Customer, classic checkout, report access control and Romanian modal). Composer strict validation/aggregate checks passed under WSL PHP 8.4.27; PHPCS, PHPStan, PHP lint, ESLint, clean-cache npm install/audit and PHPUnit passed. The feature document records exact scope and the native Windows Composer fallback. No remote CI result is claimed.

Version 0.3.0 was uploaded through the authorized WordPress admin session and remains active on zion3d.ro. Its health screen showed OK for schema v2 and all eight tables. A no-mail/no-order live smoke check confirmed Romanian inline confirmation, a disabled order button and the cart/checkout/email-entry report milestones. The temporary cart was emptied and the report left open. The exact ZIP checksum and scope are in the feature document.

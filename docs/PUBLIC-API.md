# Public verification API — 0.3.0

Historical API-stage contract/evidence: that exact package was subsequently [deployed at the user's request](DEPLOYMENT-API-2026-11-30.md). Version 0.4.0 preserves these routes and adds the [transactional mail and encrypted audit infrastructure](MAIL-AUDIT.md); its current evidence is in IMPLEMENTATION-STATUS.md. Earlier statements below about the stage being undeployed describe its build-time status.

Date: 2026-11-30. This stage reuses VerificationService and keeps the requested version **0.3.0**. Schema v3 and asset revision `0.3.0-public-api` distinguish it from the earlier inline-checkout package. The response envelope and flow references changed; bundled clients were updated together. Earlier live results do not qualify this API stage.

## Contract

Base: `/wp-json/zion-email-guard/v1/`. Require HTTPS and an exact Origin matching the WordPress home origin, including its port. Bootstrap takes `{}`. Later actions require its cookie and `X-Zeg-Csrf`. A WordPress guest nonce is insufficient. Authenticated WordPress clients may additionally require their normal REST nonce.

Mutations require a JSON object and no action query parameters. The core rest_route routing parameter is accepted only when it matches the actual route, so plain permalinks also work. Bodies are limited to 4096 bytes before REST argument processing. Unknown fields, wrong types, invalid purposes and malformed selectors/codes are rejected. OTP numbers are not coerced to strings. GET status has no body. OPTIONS describes routes without creating a session/proof.

| Method | Endpoint | Required fields | Optional fields | Success |
| --- | --- | --- | --- | --- |
| POST | `/session` | none | none | 200: CSRF and remaining session seconds |
| POST | `/request` | email, purpose | turnstile_token | 202: public selector, challenge lifetime 600 seconds |
| POST | `/challenge` | email, purpose | turnstile_token | Compatibility alias for request |
| POST | `/verify` | flow, otp | turnstile_token | 200: verified, proof lifetime 900 seconds |
| POST | `/resend` | flow, email | turnstile_token | 202: replacement generation selector |
| GET | `/status` | flow query | none | 200: session-bound verified boolean |
| POST | `/status` | email, purpose | none | Compatibility status lookup after reload |
| PATCH | `/email` | flow, email | turnstile_token | 202: old proof revoked, new challenge |
| POST | `/abandon` | email, purpose | none | 200: previous address revoked without dispatch (added in 0.6.0) |
| DELETE | `/verification` | flow | none | 200: code/proof cancelled |

Purposes are exactly `registration` and `checkout`. Email input is capped at 254 characters and validated again after normalization. Since 0.6.0, OTP is a string of six to eight decimal digits. Challenge responses include `server_time`, `expires_at`, `resend_at`, `remaining_resends`, `remaining_attempts` and `otp_length`. Times are UTC epoch seconds. Flow is a 64-character lowercase hexadecimal selector stored only as a keyed digest and bound to session and generation. GET selectors may appear in access logs. Email values and codes stay out of URLs.

Success: `{ "success": true, "code": "zeg_verified", "data": { "verified": true, "expires_in": 900 } }`.

Errors retain WordPress's code/message/data format, adding `success: false` at the HTTP boundary. Codes include `zeg_invalid_request` (400), `zeg_session_required`, `zeg_origin_denied`, `zeg_flow_unavailable`, `zeg_invalid_verification` (403), `zeg_method_not_allowed` (405 with Allow), `zeg_payload_too_large` (413), `zeg_email_not_accepted` (422), `zeg_rate_limited`, `zeg_attempt_limit`, `zeg_flow_limited` (429), and `zeg_unavailable`, `zeg_dns_unavailable`, `zeg_turnstile_unavailable` (503). Relevant errors include integer data.retry_after and Retry-After. Core validation errors are normalized without echoing submitted values/internal exceptions.

All namespace responses, including authentication/schema/method errors, receive `Cache-Control: no-store, private, max-age=0`, `Pragma: no-cache` and `Vary: Cookie, Origin`. Upstream caches must exclude the routes. No endpoint checks account existence. Mail acceptance does not promise inbox delivery; policy errors never disclose whether a mailbox/user exists.

## Sessions and flow transitions

Sessions use server-minted 256-bit tokens in `__Host-zeg_session`: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain. Only keyed hashes are stored. Unknown/expired chosen cookies are replaced. Valid cookies are reused without extending their one-hour lifetime; bootstrap returns actual remaining seconds. CSRF is a domain-separated HMAC bound to the cookie. The shared client coalesces bootstrap; no code/token/selector is put in persistent browser storage.

Resend invalidates older generation selectors, challenges and proofs. Failure counts persist across generations. Successful verification atomically consumes the challenge and extends its flow to the proof horizon. Resend/verify/cancel recheck generation under the session lock. Email change consumes a session budget, cancels the old flow/proof, then screens and sends to the new address. A failed screening/mail attempt leaves the old proof revoked; retry with a fresh request. Cancellation cannot unsend mail already dispatched. Closing the OTP modal preserves its pending code and is not API cancellation.

Cookie theft, same-origin XSS, server compromise and malicious administrators/plugins remain outside this boundary. Diagnostics, Turnstile, nonce values and frontend flags never replace normalized-email/session/purpose-bound OTP proof.

## Configuration and budgets

Open **Zion Email Guard → Settings → Abuse Prevention**. Settings require capability/nonce checks and are excluded from the public settings REST API. Policy changes are audited using a keyed administrator identifier, never settings values or secrets.

| Dimension | Default |
| --- | --- |
| Recipient send attempts | 5/hour, 10/day across IP/session/purpose rotation |
| IP send attempts | 20/hour |
| Session sends / distinct recipients | 10/hour / 5 addresses per hour |
| Site sends per purpose | 500/hour |
| Site-wide sends | 500/hour, 2000/day |
| Flow resends / invalid codes | 3 resends / 5 invalid codes across generations |
| Cooldown / email changes | 60 seconds / 3 per session per hour |
| Bootstrap | 30/IP/hour, 5000/site/hour |
| Public API | 240/IP and 240/session per ten minutes |
| OTP checks | 100/IP and 30/session per ten minutes |
| Status checks | 120/session per ten minutes |
| Siteverify calls | 30/IP per ten minutes, 1000/site/hour |

Failure/resend settings can tighten the hard ceilings, not raise them. Other settings are bounded positive values. Windows are fixed and anchored to first use, not a rolling-window guarantee. Independent reservations commit separately: later denial or mail failure can conservatively consume earlier budgets. Counters are not delivery statistics. No transient/cache/Redis state authorizes a request.

Atomic InnoDB counters enforce each dimension. Distinct-recipient admission locks a scope row and counts a keyed member once; concurrent reuse consumes one slot. Four-connection barrier tests cover caps, distinct admission, repeated members and token redemption. Denials do not roll counters back. IPv6 addresses normalize and group by /64; IPv4-mapped IPv6 becomes IPv4. Shared NAT users share IP budgets: tune those limits for actual traffic while retaining email/session/site controls. IP is not a user identity.

## Proxy boundary

Default: validated REMOTE_ADDR only. X-Forwarded-For and CF-Connecting-IP are ignored. Explicit configuration selects one header and a local list of actual immediate proxy IPs/CIDRs. XFF is bounded, validated and traversed right-to-left, stopping at the first untrusted hop. CF's single header is accepted only from a trusted peer. Malformed trusted chains fail closed; /0 is rejected by the settings UI.

Proxies must sanitize/overwrite the selected header. Restrict direct origin access and maintain trusted ranges locally. No proxy subnet or forwarded TLS header is automatically trusted. WordPress HTTPS detection behind a TLS terminator remains a hosting configuration responsibility. Site Health provides actionable HTTPS, intl, DNS and Turnstile guidance.

## Email screening

Syntax checking remains mandatory: PHP validation or the additional WordPress validator. Domain names normalize using UTS #46 punycode when PHP intl is present. ASCII/punycode remains usable without intl; raw Unicode domains fail explicitly and Site Health recommends the extension. SMTPUTF8 local parts remain unsupported. The established case-insensitive WordPress normalization policy remains.

Allow/deny entries cover each domain and its subdomains; deny wins. Disposable blocking is opt-in, using the small shipped assets/disposable-domains.txt starter list and an administrator-maintained list. It is not comprehensive and contacts no external list service.

Optional DNS accepts MX or A/AAAA SMTP fallback, follows bounded CNAMEs and rejects explicit Null MX. Resolver warnings/failures produce retryable 503 rather than a mailbox-existence claim. Native timing depends on host DNS configuration. No SMTP probing occurs; DNS never proves ownership. See [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321#section-5) and [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505).

## Optional Turnstile

Disabled by default. Configure site/secret keys, purposes and mode: always, suspicious activity, or a failure threshold (default three). Failure pressure persists by session and pseudonymous IP; suspicious send denials also influence policy. Request/resend/email-change/verify enforce the server-derived purpose. Status/cancel still require session/CSRF but no extra provider challenge.

Stored secrets use AES-256-GCM and a domain-separated key derived from WordPress salts. They are not rendered back or exported through REST. Blank preserves the existing secret; the protected server constant ZEG_TURNSTILE_SECRET can override storage. Salt rotation invalidates sessions/counters and requires re-entering encrypted secrets. Health checks detect unusable stored configuration.

The local browser bridge loads Cloudflare only when enabled policy requires it. The server calls the fixed official Siteverify endpoint through WordPress HTTP APIs with TLS verification, no redirects, five-second timeout and bounded response. It validates success, expected hostname, purpose-specific action and five-minute token age. A local atomic keyed token claim blocks replay during provider convergence. Failures consume that token; obtain a fresh one. Required provider/validation failures fail closed with usable retry messages. See [Cloudflare's validation contract](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/).

Enabled browsers contact Cloudflare; Siteverify receives the token and validated client IP, never OTP/email values. DNS sends domains to the host resolver. Both integrations are off by default; core verification needs neither. Review the privacy-policy suggestion, consent and CSP configuration. Mail/HTTP debugging plugins must not log OTP contents or provider secrets.

## Schema and evidence

Schema v3 adds the ninth table, zeg_handles, and explicit flow-column ALTERs for cumulative failures, resend counts and cancellation. Legacy challenge history backfills in 500-flow batches under the migration lock. DDL is resumable, not transactional. Indexed handle expiry follows bounded cleanup.

Package: `build/zion-email-guard-0.3.0-public-api.zip`. The suffix preserves the earlier live 0.3.0 archive; metadata remains 0.3.0. The asset revision invalidates old API clients. Test adapters/fixtures, dependencies and caches are excluded.

Executed database matrix: 46 WordPress + 3 migration + 115 public security + 29 WooCommerce + 13 Blocks + 29 journeys = **235 assertions per PHP line**, PHP 8.2.36 / 8.4.28 / 8.5.13, WP 7.1.5, WooCommerce 11.3.1, MariaDB 11.4.13. API tests run before WooCommerce installation and include forged requests, CSRF, fixation/expiry, replay, cross-session access, generation races, cancel/change, distributed budgets, proxy spoofing, DNS fallback/failure and provider bindings/outage. Migration preserves old budgets; four-process tests verify concurrency ceilings.

PHPUnit: **15 tests / 37 assertions** on PHP 8.2.17, 8.4.14 and 8.5.13; aggregate Composer checks passed on WSL PHP 8.4.27. IDN tests cover conversion with intl and explicit rejection without it. Composer validation, syntax, PHPCS, PHPStan level 5 and ESLint passed. Six HTTPS API/checkout browser tests passed, plus two fake SDK/provider integration tests; plain routing was separately rechecked after the routing extension. Provider tests use no real credentials. Real Cloudflare account configuration, resolver outage operations and paid-order certification remain unqualified. This API stage does not modify production.

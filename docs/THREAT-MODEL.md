# Threat model

Control Center separates aggregate access, log reading, recipient disclosure, exports, settings and security mutations. Its private POST routes require a WordPress REST nonce and return no-store responses. Timeline and export SQL projects allowlisted metadata. Exemptions are time-bounded and limited to the exact authenticated account and address. They cannot establish proof or remembered identity. Failed admin access from identifiable actors is aggregated to bound ledger growth.

The 0.6.0 interface uses text nodes for recipient addresses and error messages, and static SVG paths without template interpolation. Client deadlines, appearance and dialog flags do not grant authority. The change endpoint requires the active session and CSRF, consumes the server change quota and revokes incompatible unclaimed proofs under the session lock. Closing and reopening the dialog never spends a mail budget.

Version 0.5.0 checks the normalized address after customer-data filters and before WordPress user persistence. Multi-request proof reuse is prevented by an atomic submission claim. Account creation from the same checkout has a separate one-time claim. Strict mode binds the normal WooCommerce cookie session and checks new-order Store API requests before callbacks. Token-only checkout and unqualified Blocks versions fail closed. Standard mode deliberately permits unverified intermediate drafts while still protecting submission and payment. See [INTEGRATIONS.md](INTEGRATIONS.md) for the exact gateway and provisioning boundaries.

## 0.4.0 mail and audit boundary

New threats include duplicate SMTP calls, crashes after transport acceptance, cancellation during a send, persistent OTP leakage through external mail logs/queues, header/template injection, forged provider receipts, recipient disclosure, stolen ciphertext, lost encryption keys, audit edits/deletion/snapshot rollback and log flooding. Durable claims precede network calls; unknown outcomes close verification and recover without retransmission. Fixed escaped templates, non-secret subject variables and scoped PHPMailer hooks limit injection/cross-mail contamination. Only a signature-validating trusted adapter can supply provider outcomes; no public webhook ships.

Recipient ciphertext uses AES-GCM with lookup/key-bound AAD, separate keyed search and audited capability/nonce-controlled reveals. No message bodies/OTP values enter plugin storage. HMAC-linked append-only entries and authenticated exact aggregate counters provide local tamper evidence, with bounded cursor reads and integrity-checked retention anchors. Privileged database/key administrators and full-snapshot rollback remain outside that guarantee. Third-party SMTP/logging settings and broad mail-client behavior need independent operational qualification; documented warnings are not proof that logging is disabled.

Assets: account-creation authority, order/customer integrity, verified-email proofs, mail reputation, cryptographic secret and pseudonymous security records. Actors: anonymous visitors, authenticated low-privilege customers, distributed bots and administrators. Boundaries: browser → REST/form validation → plugin services → InnoDB; plugin → WordPress mail provider; administrator → audit UI. HTTPS, server salts, trusted plugin code and database access controls are prerequisites.

| Threat | Foundation controls | Residual risk / acceptance work |
| --- | --- | --- |
| OTP brute force | Six digits, CSPRNG, HMAC, five attempts, session verification budget, expiry | Distributed identity rotation; load and concurrency tests |
| Replay | Atomic challenge consumption, generation binding, single-use registration proof | Checkout proofs deliberately reusable for 15-minute retries |
| Email bombing | Persistent IP/email/session counters, cooldown, no automatic retry | Botnets, mailbox aliases, forged requests by compromised same-origin scripts |
| CSRF | Strict cookie, exact Origin check, session-bound CSRF header | Browser/proxy staging validation and custom headless clients |
| XSS | Escaped PHP output, DOM textContent, no inline secret configuration | Same-origin XSS elsewhere compromises this boundary |
| SQL injection | Prepared values, closed table-name allowlist, bounded reads | Review each future migration/query; no user-controlled identifiers |
| Session fixation | Server-minted 256-bit token, HMAC storage, secure HttpOnly cookie, expiry | No TLS termination inference from arbitrary forwarded headers; sibling-domain cookie attacks need deployment review |
| Race conditions | InnoDB transactions, consistent session-first lock order, atomic counters, proof row locks | Multi-process stress/deadlock and throughput qualification |
| Privilege escalation | manage_options for admin/settings; public proof purpose allowlist | Other plugins and privileged admin provisioning remain trusted |
| API bypass | Early Store API callback filter including checkout route families | Third-party REST, direct wp_insert_user, express/order-pay paths need adapters |
| Email enumeration | No user existence lookup in verification responses, generic failures | WordPress/WooCommerce's own existing-account responses are not rewritten |
| Audit-log leakage | No plaintext OTP/email/IP/token; pseudonymous hashes; capability check; bounded UI | Hashes are personal data under some policies; backups and DB operators need access control |
| Mail failure/leakage | Pending generation unusable until mail accepted, failure invalidates, no content logging | Mail plugins/providers necessarily handle plaintext codes; transport/delivery not guaranteed |
| Storage failure | Checked writes, generic errors, boot lockdown | Site-wide DB outage can prevent WordPress itself loading; operator recovery |
| Resource exhaustion | Payload bounds, indexed queries, bounded cleanup, rate counters | Web server/body limits and edge DDoS protection remain necessary |

No external audit is claimed. A compromised server, malicious administrator/plugin, mailbox takeover or intercepted mail cannot be solved by this plugin. HMAC protects low-entropy OTPs against a DB-only leak while salts remain secret. Rotating salts invalidates active session/proof identifiers.

## Public API and abuse boundary (schema v3)

The API rejects forged origins, missing/foreign CSRF, unknown/coerced fields and oversized requests before verification. Opaque public selectors are keyed at rest and bound to cookie session and generation, rather than exposing database IDs. Every protected action/status lookup requires its session; wrong/foreign/expired selectors use the same public error. Fixation tests prove chosen unknown cookies are replaced. Session expiry rotates on the next bootstrap; a stolen live cookie remains outside this protection.

Cumulative per-flow failures survive resend. Expected generations are checked under the session lock for verify/resend/cancel, and change/cancel revoke old proofs. Independent persistent recipient hourly/daily, IP, session, distinct-recipient, purpose/site and change counters contain session/IP rotation and distributed email bombing. Four-process barrier tests verify ordinary/distinct/repeated-member/token admission. Fixed-window boundaries, shared-IP false positives, high-volume audit storage and sustained distributed load still require operational qualification.

Client IP comes from a validated socket peer unless explicitly trusted proxy configuration authorizes one sanitized header. Right-to-left XFF traversal rejects spoofed leftmost identities, validates bounded chains and handles canonical IPv4/IPv6. Header trust does not grant arbitrary forwarded TLS trust. Site Health flags prerequisites.

Optional Turnstile validates expected hostname/action/time and atomically claims token hashes locally, including before provider replay convergence. Provider failure fails closed when required, while captcha success never creates email proof. Encrypted/provider-configured secrets are excluded from REST, rendered values and audits. Optional DNS accepts legitimate MX-less SMTP fallback and treats resolver failure as retryable; DNS and disposable lists never prove ownership or inspect mailboxes. Both external integrations are off by default. Provider fixtures are not live-provider certification.

The 0.2.0 pre-render gate prevents unverified Checkout PHP/browser initialization. Native contact-email edits invalidate frontend validation; a CSRF-bound server status check refreshes it every 30 seconds and on visibility changes. Every Store API call still checks the proof immediately, so polling delay or forged JavaScript state never authorizes draft creation. Server cache exclusions cannot protect a page served by an upstream cache before PHP; operators must exclude checkout at that layer. Native contact selectors and checkout stores are compatibility boundaries; they never authorize a server operation.

Executed tests now include HTTPS Chromium guest/authenticated verification, cookie flags, native initialization/resumption, billing-email changes, expiry, unchanged order counts and concurrent correct OTP/proof submissions. Production qualification still requires paid/payment callback flows, batch/alternate encodings, migration interruption, HPOS, broader cache/proxy behavior and sustained stress. See implementation status for actual evidence.

## Diagnostic observations (0.3.0)

Attackers may forge browser page/email-entry observations, suppress heartbeats or poison their own activity timeline. Observations are explicitly untrusted and cannot mark code-sent, verified or submitted: those stages originate only in server hooks. Every request requires the existing secure session, origin and CSRF checks, a 128-byte allowlisted payload and persistent session budget. Reports require manage_options, cap reads at 100 rows and omit security identifiers; storage contains no raw email/IP or cart/payment data. Pseudonymous session hashes still require controlled database/backups and bounded retention. Disabled collection stops new diagnostics, without disabling proof enforcement. A closed tab is not proof of abandonment; no automated recovery contact occurs. New tests cover forged stages, unexpected email payloads, origin/CSRF, disabled collection, report access, migration, storage failure and retention. OTP entry stays in a modal and cannot submit the parent checkout form; native checkout locks are preserved through WooCommerce's documented disable action.

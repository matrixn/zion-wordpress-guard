# Transactional email and security audit — 0.4.0

Date: 2026-11-30. Standalone WordPress services, no SMTP server, paid provider, persistent OTP queue or outbox body. Existing inline checkout and verification proof rules remain authoritative.

## Transport and recovery

`EmailSender` renders a transient `Message`; `MailTransport` accepts future adapters. The default `WordPressTransport` calls `wp_mail()` and preserves WordPress/SMTP hooks and configured transport. Sender identity is optional: blank uses the site's existing infrastructure; an SMTP plugin may intentionally override it. The scoped `phpmailer_init` handler supplies `AltBody` and Message-ID only for the matching X-Zeg-Message-ID header and removes itself and its transient properties after the call. A replacement wp_mail implementation that skips PHPMailer must honor the supplied HTML Content-Type; its multipart behavior needs adapter-specific qualification.

Delivery states:

| State | Meaning |
| --- | --- |
| pending | Durable reservation, no transport claim yet |
| sending | Exactly one worker claimed the reservation; result is not durable yet |
| accepted | wp_mail returned true; transport accepted the request, inbox delivery unknown |
| failed | Transport explicitly returned false |
| uncertain | Exception, interrupted process, or abandoned pending/sending reservation |
| delivered / bounced / deferred | Authenticated, trusted provider receipt only |

The [WordPress wp_mail contract](https://developer.wordpress.org/reference/functions/wp_mail/) explicitly distinguishes successful submission from receipt. Neither wp_mail_succeeded nor an admin test grants delivered status or an email proof.

Reservations correlate flow ID, challenge generation (the composite challenge identifier), purpose, keyed recipient lookup and a unique random message ID. The identifier is also included as X-Zeg-Message-ID and normally the MIME Message-ID. Transport plugins can rewrite MIME IDs; the generated correlation remains the plugin's stable reference. Old delivery rows retain generation zero/empty correlation and are not retroactively attributed to a challenge.

The session/flow transaction creates only a hashed pending challenge, encrypted recipient, reservation and safe audit events. After commit, an atomic pending→sending claim commits before any network/SMTP call. Only a durably accepted result can activate that current generation, under the session lock. Cancellation or replacement during transport cannot reactivate old codes. A duplicate claim never invokes transport again. Quotas are reserved separately and are not refunded after failure.

There is no exactly-once network-delivery guarantee: a process can stop after the server accepts mail but before the database records the result. Scheduled cleanup marks pending/sending rows older than 15 minutes uncertain in batches of 100 and invalidates still-pending challenges. It never reconstructs or resends the original OTP. The visitor requests a new generation after normal cooldown/limits. Database/audit failure closes protected actions; abandoned records remain recoverable when storage returns. A real external delivery might have occurred even when the public request failed.

`DeliveryReceiptVerifier` is a trusted PHP adapter contract, not a public webhook. An adapter must authenticate the provider signature, freshness and replay before returning a bounded message_id/status pair. The engine serializes transitions, rejects duplicates and terminal-state downgrades. No actual provider adapter or public receipt endpoint ships in 0.4.0. Default installations therefore never claim delivered/bounced/deferred. Controlled tests exercise that extension seam; they do not certify any provider.

## Templates and administration

Settings → **Zion — Email and audit** configures branding, a subject with only `{site_name}` and `{brand}`, sender name/address, HTTPS logo URL and language (site default, English or Romanian). Blank logo uses the WordPress site logo. The bundled fixed HTML file uses midnight navy, emerald accents, a prominent OTP, expiration, recipient and an unsolicited-message notice; text alternatives contain the same essential instructions. English strings use the WordPress text domain; Romanian email copy is built in. Other locale catalogs remain future work.

The renderer replaces a fixed allowlist once: site_name, otp, expiration, recipient, brand, title, intro, notice, locale and a renderer-generated safe logo fragment. Variables are escaped for their context; substituted text is never expanded recursively. Administrators cannot upload PHP, arbitrary templates, scripts or HTML. Subjects exclude OTP/recipient variables and strip control characters; sender values cannot add headers. Logo loading happens in the mail client/preview browser, never as a server fetch. Administrators control that URL and must account for the image host's privacy behavior.

Preview uses dummy `123456` in a sandboxed iframe. The administrative test sends that dummy through the same reservation/transport engine with purpose test; it creates no challenge or proof. Both require manage_options and a dedicated WordPress admin nonce. All admin actions share a 120/hour/user budget; tests additionally allow 3/hour/user and use recipient/IP/session/purpose/site send budgets. Public OTP and admin-test budgets share recipient and site controls. Responses say transport accepted, never delivered. No live test is sent automatically by installation.

## Audit model

Only plugin verification/security mail is recorded; there is no global wp_mail body listener. Events cover requested/generated/attempted/accepted/failed/uncertain mail, receipt transitions, entered/incorrect/verified/expired codes, resend/invalidation/cancellation, proof reservation/consumption, email change request/denial/completion, limits, session/CSRF/origin/replay/suspicious requests, registration/checkout decisions, administrative provisioning outside public verification, configuration, export, recipient access, retention and key rotation. An expiration event is observed when an expired code is presented; silent expiry is enforced by UTC predicates and bounded cleanup, not an event for every untouched timer.

Each new event has UTC time, severity, allowlisted event/reason, correlation ID, flow ID and generation where applicable, purpose, keyed recipient reference, actor type/user ID and a validated-IP-derived keyed request identifier. Anonymous identifiers are pseudonymous, not proof of anonymity. Pre-flow or unrelated administration events legitimately have empty flow/correlation/recipient fields; no fake binding is invented. Metadata permits only bounded nonnegative count/delivery_id/from_id/to_id integers. No arbitrary request payload, exception message/trace, submitted OTP, cookie, password, secret token, SMTP credential or complete message body is accepted.

Immutable ledger entries form an HMAC-SHA256 chain over canonical fields and the preceding hash. A locked singleton head serializes append operations inside the caller's transaction; nested services do not start/commit independent transactions. Application code has no audit edit/delete action. Controlled retention is the explicit exception. v3 rows remain marked legacy/unsigned, with their original events preserved; no authenticity is invented during migration. Integrity scanning uses indexed cursor batches of up to 500, checking links, entry MACs, authenticated occurrence counters and the tail/head. `wp zion-email-guard audit-check` scans all segments; the admin button reports one segment and its continuation status.

Repeated high-volume authorization/abuse events aggregate site-wide by event, safe reason, purpose and UTC minute. One immutable representative retains the first context; a separate HMAC-protected exact counter records every subsequent occurrence, including requests from different subjects. It is not a per-visitor event history. A locked scope prevents lost increments. Fresh signed email/lifecycle events remain individual and are bounded by persistent send/action limits. Aggregate counters are mutable by design; they are not presented as immutable ledger entries. This bounds abuse log cardinality without silently dropping the counted decisions.

Local integrity is tamper evidence, not an external transparency service. A privileged database administrator can delete/restore local storage, change checkpoints, restore an old complete snapshot or affect availability. An attacker with the application keys can forge HMACs. Keep independent backups/checkpoints and restrict database access. WordPress salt changes invalidate old audit MAC verification; do not misreport that as proof of a particular attacker.

## Recipient encryption and keys

Addresses are retained only in the recipients table for investigating this plugin's messages; deliveries and audit reference a separate keyed lookup. AES-256-GCM uses random 96-bit IVs, 128-bit tags and AAD binding the row lookup and key ID. Lists show a masked local part and domain. Reveals require manage_options, POST/admin nonce and a successful `recipient_accessed` append before decryption/output. Searches use POST and a keyed lookup; access is audited, no address enters the query string. Admin pages and exports send no-store headers; the JSON export is capped at the latest 500 masked events. Browser history/cache, mail providers and other privileged plugins remain separate trust boundaries.

The zero-configuration encryption key is domain-separated from the WordPress auth salt (`wp-salt-v1`). Protect wp-config.php and backups. For independently rotatable data keys, define `ZEG_DATA_KEY_ID` and `ZEG_DATA_KEYS` in protected server configuration: active ID ≤32 letters/digits/underscore/hyphen, mapping to independent CSPRNG 32-byte keys encoded as 64 lowercase hexadecimal characters. Never place these constants in the database, repo, support logs or browser. Retain old key IDs while old ciphertext/backups need them. The lookup/audit HMAC key remains WordPress-salt-derived and separate from these AES keys.

After adding a new key and selecting its ID, run `wp zion-email-guard rotate-recipients` repeatedly until the count is zero. Each batch handles at most 100 rows, authenticates existing ciphertext, locks each row, preserves its retention timestamp and records key_rotation counts without addresses/keys. New messages immediately use the active key. Test backups and recovery before retiring old keys. Losing old keys loses encrypted-address recovery; losing/changing WordPress salts also changes lookups, sessions, quotas, provider-secret encryption and audit verification. This CLI command is not a mechanism for rotating WordPress salts or re-signing historical evidence.

## Retention, logging conflicts and limits

Schema v4 adds recipients, audit_head and audit_counts (12 plugin tables total), delivery correlations and allowlisted audit fields/indexes through resumable explicit ALTERs. Audit/recipient/flow/correlation reads are indexed and bounded. Cleanup validates the oldest signed segment, advances a retained prefix anchor, and deletes at most 500 old events and their counters per run. Audit failure stops ledger pruning. Deliveries/encrypted recipients follow the configured 1–90 day retention, default 30; other security tables use their own expiry. Rotation preserves recipient activity time. Cron delays/backlogs can extend physical retention, so run a reliable server scheduler and monitor health. Deactivation preserves data.

Third-party mail/SMTP logging, debugging, offloading and queue plugins can store OTP bodies or credentials independently of this plugin. Site Health flags known SMTP/logging plugins for review without claiming logging is enabled; unknown, must-use, custom and remote logging cannot be detected reliably. Configure their exclusion mechanism for X-Zeg-Message-ID messages and avoid persistent OTP mail queues. Do not disable the SMTP transport itself. This plugin neither silently changes other plugins' settings nor promises to prevent privileged plugins from reading transient mail.

Qualification results and exact tested environments are recorded in IMPLEMENTATION-STATUS.md and COMPATIBILITY.md. Multi-node load/restore testing, real provider receipt adapters, broad mail-client rendering and independent cryptographic review remain outside the executed matrix. No production readiness claim follows solely from passing fixtures.

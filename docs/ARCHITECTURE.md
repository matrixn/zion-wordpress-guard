# Architecture

## Composition and boundaries

`zion-email-guard.php` guards direct access, defines version metadata, loads PSR-4 classes and registers lifecycle hooks. `Core/Plugin` composes services in a lazy `Container`; `IntegrationRegistry` registers `Contracts/Integration` implementations. WordPress alone is supported structurally; WooCommerce hooks are installed only when its class exists. No framework or external service is required.

Core owns lifecycle, health and safe error responses. Database owns checked queries, transactions and migrations. Security owns domain-separated HMAC and the fail-closed guard. Verification owns email normalization, challenge state and proofs. Sessions, RateLimiting, Mail and Audit provide focused infrastructure. REST validates origin, CSRF and payload types. Frontend/Templates/Assets render the widget. Settings/Admin own capability-protected options and bounded audit display. Privacy owns retention/policy content. CLI exposes operational commands. Turnstile provides optional provider validation; Languages documents remaining translation work.

## Data model (schema version 3)

All tables use `$wpdb->prefix . 'zeg_'`, InnoDB and database UTC timestamps. The migration obtains a per-prefix advisory lock, verifies engines and records its version only after successful completion. DDL is resumable, not transactional. V2 adds diagnostics; v3 adds public selector storage and explicit flow-column ALTERs. Existing challenge history backfills cumulative failures/resends in 500-flow batches; a retry while the version is incomplete resumes this work. Future structural changes require explicit migration SQL, rather than editing CREATE IF NOT EXISTS for an existing table.

| Table | Identity and responsibility |
| --- | --- |
| sessions | HMAC token key, one-hour expiry, no raw cookie token |
| flows | Internal ID, session/email hashes, purpose/generation/expiry, cumulative failed attempts, resend count, cancellation |
| challenges | Composite flow/generation key, HMAC OTP, attempts, pending/consumed state, expiry |
| proofs | Flow key, session/email/purpose binding, expiry, consumed state |
| deliveries | Attempt ID, flow ID, pending/accepted/failed, timestamp; no address/body |
| audit | Allowlisted event, pseudonymous subject hash, UTC timestamp |
| limits | HMAC bucket key, atomic hit count, expiry |
| journeys | Hashed verification session, first-touch cart/checkout/email-entry/mail/verification/submission times, indexed last activity; diagnostics only |
| handles | Keyed hash of random public selector, internal flow binding, session/generation and indexed expiry; never an authorization credential |

Binding indexes support proof/flow lookups. Expiry/created indexes support bounded hourly deletion (500 rows/table/run); heavy sites must schedule additional cleanup. No foreign keys: records expire independently; IDs do not authorize anything on their own. Audit/dashboard reads are capped at 50 records. No raw email is persisted, so mail retries require a new request supplying the address.

## Verification transitions

1. Same-origin HTTPS POST creates or reuses a database session and returns its CSRF token with no-store headers.
2. Challenge issuance applies independent IP/email/session/cooldown counters. Rejected counters commit, preventing rollback-based bypass.
3. A transaction locks the session and flow, increments generation, deletes previous proofs, writes a pending challenge hash and delivery record. The plaintext OTP exists only in memory and the mail call.
4. Mail dispatch happens outside the transaction. A second transaction records acceptance/failure and enables or invalidates that generation. Acceptance means `wp_mail()` accepted the message, not inbox delivery.
5. Verification locks the session/flow/challenge, increments attempts even on failure, compares HMAC in constant time, consumes the successful challenge and creates a 15-minute proof atomically.
6. Authorization locks the session and proof, checks email/purpose/expiry and consumes registration proofs once. Checkout proofs are reusable for retrying Store API calls within the short window. Resends invalidate prior proofs.

Lock order is session → flow/challenge or proof. Every security write is checked. No cache/transient authorizes an operation. Deadlocks/storage failures deny the request; users can retry. Mail is not retried automatically. No sensitive exception trace/message is logged.

## Hook boundaries

- WP `registration_errors` runs before `register_new_user()` calls user creation.
- WooCommerce `woocommerce_registration_errors` runs before `wc_create_new_customer()` persists its customer.
- Classic `woocommerce_after_checkout_validation` runs before checkout customer/order processing.
- Store API `rest_request_before_callbacks` gates all methods on checkout route families before the callback can create/update a draft. The same filter applies to dispatched batch subrequests. GET needs a previously set customer billing email and matching proof.

The foundation does not claim a universal veto for `wp_insert_user`, custom APIs, privileged provisioning or order-pay/express checkout. Boot failures install denial hooks including a pre-render Checkout denial; mail/storage failures return a generic safe error. Session invalidation follows expiry; no account-wide persistent verification flag is used.

## Native Checkout Blocks (0.3.0)

`BlocksGate` short-circuits `pre_render_block` for `woocommerce/checkout` before its render callback and inner blocks can initialize Checkout or a draft order. The gate loads a React verification form without hydrating Checkout. After OTP verification, a CSRF-protected status request rechecks the proof, WooCommerce's cart-only `cart/update-customer` endpoint records the verified billing email using native WooCommerce session semantics, and a reload passes the server-side gate. The plugin does not store raw email in its security tables.

`BlocksIntegration` implements WooCommerce's `IntegrationInterface` through its checkout block registration registry. It registers in the native checkout plugin scope and mounts a React portal immediately below the native `#email` field. The contact email comes from `wc/store/cart`; the DOM boundary supplies placement and accessible feedback without replacing the field. A validation-store error and documented `disableCheckoutFor` thunk hold submission until a server check succeeds. Email edits immediately invalidate local UI state; status is rechecked after a short debounce, every 30 seconds and on tab visibility. Old in-flight responses cannot authorize a changed email. The backend remains authoritative on each Store API request even between polling intervals or when scripts are disabled/tampered with.

Checkout responses have no-cache headers and `DONOTCACHEPAGE`; edge caches must honor checkout exclusions. No page content, theme or core file edits are needed. Browser fixtures and their test mail interception are excluded from release packaging. The contact-field selector, plugin scope and data-store APIs are explicit compatibility boundaries.

In 0.2.1, action feedback belongs to the current email address and remains visible while background status checks refresh validation. Email edits reset that feedback. Neither pending-code text nor a preserved verification error can grant proof validity; the server response still controls the validation state.

Reference contracts: [WordPress registration errors](https://developer.wordpress.org/reference/hooks/registration_errors/), [REST endpoints](https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/), [WooCommerce checkout API](https://developer.woocommerce.com/docs/apis/store-api/resources-endpoints/checkout). WooCommerce draft timing varies by version; test concrete versions rather than assuming a late checkout hook is sufficient.

## Public API, policy and optional providers

REST/Controller owns methods/schemas, early body bounds, origin/session CSRF, structured envelopes and no-store errors. PublicFlows resolves keyed public selectors against the current session and generation. VerificationService remains the only challenge/proof engine; transitions recheck generation under the session lock, cancellation revokes proofs, and failed counts survive resend. Existing frontend clients unwrap the new envelope and share bootstrap. The asset revision changes even though the requested release version stays 0.3.0.

SendPolicy reserves independent recipient/day, IP/session/purpose/site and cooldown budgets through Limiter. Each dimension commits independently; no nested transactions or rollback-based bypass. Distinct recipients use a locked scope row and keyed membership records in the existing limits table. Windows are anchored fixed windows, not rolling quotas. ClientIp validates REMOTE_ADDR and consults exactly one forwarded header only for configured trusted peers; IPv6 budgets group /64 and shared-IP limits remain configurable.

EmailScreening composes normalized syntax, local domain policies and an optional DnsResolver contract. Native DNS accepts MX or A/AAAA fallback, rejects Null MX and converts resolver failures to retryable errors. Turnstile is optional and off by default. It checks provider success/hostname/action/time, claims token hashes atomically and never produces OTP proof. SecuritySettings owns capability/nonce-protected policy fields; Crypto seals stored provider secrets, with protected server configuration as an alternative. The browser bridge contacts Cloudflare only on a required enabled policy. See [the API contract](PUBLIC-API.md) for response shapes, defaults, privacy and qualification.

## Diagnostic session module

Analytics/Journeys owns atomic first-touch milestones and a bounded 100-row report. WooCommerce/JourneyTracking registers CSRF/origin/rate-limited browser observations and server-only mail/verification/order hooks, conditionally on WooCommerce. Admin/JourneyDashboard requires manage_options. An observed email is only a flag. No email/IP/cart/payment values enter diagnostics; the report omits all security identifiers. Inactive means 30 minutes without activity, not proven abandonment. Tracking can be disabled and shares audit retention. It cannot grant a proof or affect a security decision. See [inline checkout and sessions](INLINE-CHECKOUT-AND-SESSIONS.md).

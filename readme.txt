=== Zion Email Guard ===
Contributors: matrixn
Tags: email verification, security, registration, woocommerce, otp
Requires PHP: 8.2
Stable tag: 0.7.1
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Verify first. Trust by design. Standalone email ownership verification by Zion3D.

== Description ==

Foundation release for staging evaluation. Verifies email ownership before integrated public registration and WooCommerce checkout paths using hashed one-time codes, persistent database rate limits, anonymous sessions and scoped proofs. No paid service is required.

Public API v1 supports session bootstrap, verification requests, OTP verification, resend, status, email changes and cancellation. Session-bound CSRF protection, atomic recipient/IP/session/site budgets, explicit trusted proxies and optional local domain/DNS screening protect these actions. Optional Cloudflare Turnstile is disabled by default and never replaces email verification. See docs/PUBLIC-API.md for configuration and the exact API contract.

HTTPS and InnoDB are required. WooCommerce is optional. Native Checkout Blocks is gated before PHP rendering and browser initialization, with a native verification interface and automatic resumption. Broad payment/production acceptance remains pending. See README.md and docs/COMPATIBILITY.md for actual tested environments and unsupported channels. Do not assume coverage of third-party registration or accelerated checkout APIs.

== Installation ==

1. Upload zion-email-guard to wp-content/plugins.
2. Activate on a single HTTPS staging site and inspect Settings > Zion Email Guard.
3. Use [zion_email_guard] or [zion_email_guard purpose="checkout"] as needed.

== Changelog ==

= 0.7.1 =
* Consolidates plugin administration under Zion Email Guard and redirects the old Settings links.

= 0.7.0 =
* Adds Control Center, schema 6 monitoring, delegated administrative capabilities, privacy tools and nine settings sections.

= 0.6.0 =
* Adds shared accessible verification UI, configurable presentation and OTP lengths, and confirmation before email dispatch.

= 0.5.0 =
* Exact-address registration checks before insertion, audited provisioning and a custom registration SDK.
* Strict and standard checkout policies, cart binding and single-use checkout submissions.
* Signed verified customer identity and a configurable trust period.

= 0.4.0 =
* Transactional wp_mail transport, HTML/text templates and protected branding, preview and dummy-test tools.
* Correlated send states, uncertainty recovery and trusted provider receipt extension contract; transport acceptance never claims inbox delivery.
* HMAC-linked audit, aggregate abuse counters, encrypted recipients, masked search/export, audited reveals, key rotation and schema v4.

= 0.3.0 =
* Public API with strict schemas, no-store responses, opaque session-bound selectors, cumulative attempt limits and concurrent abuse-prevention tests.
* Security settings, trusted proxy validation, domain/IDN/DNS screening and optional server-validated Turnstile with encrypted secrets.
* Schema v3; this API stage is packaged separately and has not been deployed to production.
* Inline email confirmation and accessible OTP modal, positive field feedback and disabled order submission until verification.
* Pseudonymous cart/checkout session report with email-entry and inactivity milestones, retention and collection control.
* Schema v2, Romanian checkout copy, browser and database acceptance tests.


= 0.2.1 =
Preserve verification instructions and errors while background proof checks run; add regressions and live validation evidence.

= 0.2.0 =
Native Checkout Blocks pre-render gate, verification SlotFill, validation-store checks, cart-only resumption, proof-status endpoint and HTTPS browser tests.

= 0.1.0 =
Initial modular foundation, hashed OTP verification, persistent security storage, integrated gates, admin health and auditing, retention, developer tooling and tests.

=== Zion Email Guard ===
Contributors: matrixn
Tags: email verification, security, registration, woocommerce, otp
Requires PHP: 8.2
Stable tag: 0.3.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Verify first. Trust by design. Standalone email ownership verification by Zion3D.

== Description ==

Foundation release for staging evaluation. Verifies email ownership before integrated public registration and WooCommerce checkout paths using hashed one-time codes, persistent database rate limits, anonymous sessions and scoped proofs. No paid service is required.

HTTPS and InnoDB are required. WooCommerce is optional. Native Checkout Blocks is gated before PHP rendering and browser initialization, with a native verification interface and automatic resumption. Broad payment/production acceptance remains pending. See README.md and docs/COMPATIBILITY.md for actual tested environments and unsupported channels. Do not assume coverage of third-party registration or accelerated checkout APIs.

== Installation ==

1. Upload zion-email-guard to wp-content/plugins.
2. Activate on a single HTTPS staging site and inspect Settings > Zion Email Guard.
3. Use [zion_email_guard] or [zion_email_guard purpose="checkout"] as needed.

== Changelog ==

= 0.3.0 =
* Inline email confirmation and accessible OTP modal, positive field feedback and disabled order submission until verification.
* Pseudonymous cart/checkout session report with email-entry and inactivity milestones, retention and collection control.
* Schema v2, Romanian checkout copy, browser and database acceptance tests.


= 0.2.1 =
Preserve verification instructions and errors while background proof checks run; add regressions and live validation evidence.

= 0.2.0 =
Native Checkout Blocks pre-render gate, verification SlotFill, validation-store checks, cart-only resumption, proof-status endpoint and HTTPS browser tests.

= 0.1.0 =
Initial modular foundation, hashed OTP verification, persistent security storage, integrated gates, admin health and auditing, retention, developer tooling and tests.

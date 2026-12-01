# Zion Email Guard Control Center

The WordPress **Zion Email Guard** menu contains the plugin's administration pages. Use **Settings → General**, **Appearance** or **Abuse Prevention** for the former WordPress Settings entries. The old email and audit bookmark opens **Email Logs**, with **Security Events** alongside it. **Checkout sessions** is available in this menu when WooCommerce is active. Bookmarked pages redirect for users with the destination permission.

Open **Zion Email Guard** from the WordPress administration menu. The top-level page includes a setup checklist for platform health, checkout policy and a dummy mail test. Each view loads the WordPress scripts and styles it needs. Tables scroll within their region on narrow screens. Keyboard navigation, empty states and a tabular alternative to the chart are available.

## What the overview measures

Date ranges use UTC, include both selected dates and allow at most 90 days. The comparison uses the preceding range of the same length. Totals reflect retained observations. The active, expiring and expired counts describe the current state of flows created in the selected range. A missing observation appears as unavailable where appropriate.

| Metric | Measurement |
| --- | --- |
| Verification requests and OTP generations | Recorded issuance events, including resends. |
| Email attempts | Actual transport invocation events, including dummy tests. |
| Transport acceptance | Attempts in the range with a correlated acceptance before its end, divided by correlated attempts in the range. |
| Verification success and average duration | Retained flows created in the selected range, with completion by the end of that range. Timing uses the first generation's creation timestamp. |
| Resend rate | Resend events divided by OTP generation events in the period. |
| Blocked requests, prevented registrations and prevented checkouts | Recorded security decisions. Multiple checks can concern the same visitor or submission. |
| Suspicious activity | Suspicious-request, replay and session-mismatch events. |
| Provider-confirmed delivery | Trusted adapter observations. The default WordPress mail transport yields acceptance and failure results. |

Audit counters aggregate repeated decisions by minute, event, context and reason. A grouped audit row carries the representative event and exact occurrence count. Individual requests within an aggregate cannot be reconstructed. Flow timelines show retained per-flow events, OTP generation metadata and delivery attempts. The grid refreshes every 15 seconds when the first unsearched page is visible. It pauses while the operator is working in the grid or viewing a timeline. All countdowns derive from server timestamps.

Email Logs shows the template identifier and default/custom subject configuration as observed at reservation time. It keeps subject content, message bodies, SMTP credentials and OTP data out of the grid and exports. Events and mail exports contain up to 500 records within the selected filters. Search uses the exact normalized address in a POST body and is audited. Recipient display stays masked until a separately authorized disclosure.

## Capabilities

Version 0.7.0 adds these capabilities to the administrator role once. Delegate explicit combinations by WordPress role or user-capability management. Each route also requires the WordPress administrator REST nonce.

| Capability | Permission |
| --- | --- |
| `zeg_access_control_center` | Enter the application and view aggregate counts and health. Required for every other capability. |
| `zeg_view_logs` | View monitor, timelines, mail and security events. |
| `zeg_manage_settings` | Read configuration, edit permitted settings, and preview or send a rate-limited dummy email. |
| `zeg_disclose_recipients` | Reveal a recipient with log access. |
| `zeg_export_data` | Export logs with log access or configuration with settings access. |
| `zeg_manage_security` | Cancel challenges, revoke unused proofs, manage exemptions, clear expired locks, run cleanup and check ledger integrity. Security settings require both settings and security capabilities. |

Exemptions expire within seven days, apply only to an authenticated WordPress account and the exact address present when the exemption was granted, and are audited. They do not create verified identity. Revocation applies to an unused session proof. It does not interrupt an already claimed checkout or alter the separate remembered-identity policy. Cancel and revoke coordinate with the same session locks as the public verification engine.

## Settings and retention

The nine settings tabs cover protection and existing-user policy, OTP limits, email change, abuse prevention, appearance, email templates, integrations, privacy and operations. Defaults protect public registration and guest and authenticated checkout. WordPress and WooCommerce signup dependencies prevent selectively disabling guest checkout protection while checkout account creation still needs proof. The SDK retains its explicit validation contract. OTP lifetime is bounded to 120–600 seconds, proof lifetime to 120–900 seconds and maximum flow duration to 300–1800 seconds. A lockout remains in force after a flow is cancelled. Only expired locks can be cleared.

Appearance supports the local WordPress logo attachment, colors with runtime contrast fallback, radius, overlay, motion and public prompt/success text. Preview controls use synthetic data. Email preview uses a sandboxed iframe and a dummy code. Import/export is versioned JSON. It excludes the Turnstile credential and uninstall directive. Restoring defaults preserves the encrypted Turnstile credential while disabling the integration.

Schema 6 keeps expired generation and flow metadata through the scheduled retention interval. Expired OTP verifiers are cleared in bounded batches. WordPress privacy tools export a user's retained delivery metadata and can erase the encrypted recipient record and remembered account record. Immutable pseudonymous audit records remain until retention so the audit chain stays verifiable. Uninstall erasure is disabled by default and requires an explicit confirmed setting and a later WordPress uninstall. Deactivation preserves data. [WordPress personal data tools](https://developer.wordpress.org/plugins/privacy/adding-the-personal-data-eraser-to-your-plugin/)

Site Health checks WordPress and WooCommerce compatibility, the database schema, background cleanup and mail prerequisites. Transport can be checked with the dummy email workflow. Confirmed delivery requires a trusted provider receipt adapter.

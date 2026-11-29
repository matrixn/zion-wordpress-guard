# Security policy

Version 0.1.0 is a foundation under active development. Do not assume production readiness or coverage of unlisted registration/checkout channels. See docs/THREAT-MODEL.md and docs/COMPATIBILITY.md.

Report suspected vulnerabilities privately through the repository's GitHub private vulnerability reporting feature when available. If unavailable, contact Zion3D via https://zion3d.ro and request a private security channel before sharing technical details. Do not post active exploit details, personal information, OTPs, session secrets, credentials or audit dumps publicly.

Include the plugin/WP/WooCommerce/PHP/database versions, affected entry point, minimum reproduction, prerequisites and expected versus observed behavior. Use a disposable site and synthetic data. Do not test another person's production system without authorization.

No response-time SLA or external security audit is claimed. Contributors must read AGENTS.md. Fixes require regression tests for the affected trust boundary and documentation of residual limitations. Rotating WordPress authentication salts invalidates plugin HMAC identifiers and active proofs; old records expire under retention. A compromised WordPress runtime/mail provider/database administrator is outside the protection boundary.

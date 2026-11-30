# Security policy

Version 0.4.0 remains under active qualification. Do not assume production certification or coverage of unlisted registration/checkout channels. See docs/THREAT-MODEL.md, docs/PUBLIC-API.md, docs/MAIL-AUDIT.md and docs/COMPATIBILITY.md.

Report suspected vulnerabilities privately through the repository's GitHub private vulnerability reporting feature when available. If unavailable, contact Zion3D via https://zion3d.ro and request a private security channel before sharing technical details. Do not post active exploit details, personal information, OTPs, session secrets, credentials or audit dumps publicly.

Include the plugin/WP/WooCommerce/PHP/database versions, affected entry point, minimum reproduction, prerequisites and expected versus observed behavior. Use a disposable site and synthetic data. Do not test another person's production system without authorization.

No response-time SLA or external security audit is claimed. Contributors must read AGENTS.md. Fixes require regression tests for the affected trust boundary and documentation of residual limitations. Rotating WordPress authentication salts invalidates plugin HMAC identifiers and active proofs; old records expire under retention. A compromised WordPress runtime/mail provider/database administrator is outside the protection boundary.

Public API selectors are not database IDs or proof credentials. Every action after bootstrap requires its own session/CSRF; origins, schemas, quota state and generation are checked server-side. Review token replay, proxy trust, cross-session access, failure-budget reset, cancellation and cache/error paths. Never weaken guest CSRF to the shared WordPress guest nonce.

Turnstile and DNS are opt-in. Provider checks never replace OTP. Stored Turnstile secrets use authenticated encryption; salt rotation requires re-entering them unless server configuration supplies the secret. No public settings export or audit entry may reveal secret values, tokens, OTPs, raw emails/IPs or internal exceptions. Audits of policy changes record only an event and keyed actor identifier.

Disposable lists are small local policy inputs, not a universal classification service. DNS only screens routing and must preserve valid SMTP address fallback. Shared IPs and fixed-window boundaries are explicit quota tradeoffs; operators should qualify budgets, proxy header sanitation, resolver timing and provider/CSP settings for their deployment.

Mail bodies/OTPs exist transiently only; review SMTP/body-logging/queue plugins independently. No external delivery provider adapter is bundled. Audit MACs are tamper evidence under a protected application key, not protection against privileged database/key administrators or full snapshot rollback. Recipient ciphertext uses AES-256-GCM and optional server key rings; follow MAIL-AUDIT.md before salt/data-key rotation. Administrative reveal is the sole intentional raw-recipient display, capability/nonce checked and audited before output; logs and exports never contain the plaintext address.

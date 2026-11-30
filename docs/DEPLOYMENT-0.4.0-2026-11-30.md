# Version 0.4.0 deployment — 2026-11-30

The user explicitly authorized commit/push and WordPress deployment after completed tasks. Source commit `0f60e7b` was pushed to origin/main before uploading the tested package through the existing zion3d.ro administrator tab. WordPress showed 0.3.0 → 0.4.0 and confirmed successful replacement. No manual production SQL or edits to core, themes, payment settings or unrelated plugins were performed; the plugin ran its own normal managed migration.

Exact uploaded artifact: `build/zion-email-guard-0.4.0.zip`.
SHA-256: `5a2c4e3ebd98d048c5d3b162e0e38dd377f876973b17b0fba1cac7f277645078`.

Observed results after installation:

- The health page reports version 0.4.0, recipient_crypto/PHP/HTTPS/schema/cron/DNS/Turnstile configuration checks OK and all twelve plugin tables OK, including recipients, audit_head and audit_counts.
- The email/audit administration page loads the previous three accepted transport records and prior security events. Legacy entries are explicitly unsigned/legacy, generation zero and without invented recipient/correlation data.
- Dummy preview renders the website logo, navy/emerald layout, Romanian confirmation/expiration/security copy and dummy code `123456`. No challenge/proof or email is created by preview. A new template_preview event appears in the audit.
- The administrative audit integrity check reports: `First audit segment valid; cursor 57, complete: yes.` This is observed local chain evidence; legacy rows remain outside signed-history guarantees.
- Site Health warns that an SMTP/mail-logging integration is active (SMTP Mailer is present). That is a review prompt, not proof that logging is enabled. Other plugin settings were not changed. Review body/debug/queue exclusions for X-Zeg-Message-ID independently.

No live test mail, OTP request, registration, order submission or payment was performed in this deployment. The 0.4.0 email engine's delivery outcomes and provider receipt extension were tested with synthetic/intercepted mail in isolated environments; older live inbox evidence does not certify this new transport/template stage. No provider receipt adapter is bundled.

Release evidence before upload: Composer strict validation, PHP lint, PHPCS, PHPStan level 5, ESLint; PHPUnit 15 tests/37 assertions on PHP 8.2/8.4/8.5; 295 database assertions per tested PHP line; all nine HTTPS browser tests passed. See IMPLEMENTATION-STATUS.md and MAIL-AUDIT.md. The exact uploaded ZIP is retained; this post-deployment record is committed separately and the archive is not regenerated after adding it.

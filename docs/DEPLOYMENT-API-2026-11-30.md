# Public API deployment — 2026-11-30

At the user's explicit request, installed the previously committed API stage (`1e34f1d`) through the existing WordPress administrator tab on zion3d.ro. WordPress confirmed successful replacement of the installed plugin. The health page showed version 0.3.0, schema/HTTPS/cron/crypto-related configuration checks and all nine tables OK, including handles. Turnstile/DNS remain off by default; no policy was changed.

Uploaded exact archive: `build/zion-email-guard-0.3.0-public-api.zip`, SHA-256 `cbd0ec1c8dc05253d3463fda7bb18639b0d7636035a78bc5cf3bfb811ad77af3`. The archive was retained from the tested API stage. No core/theme files, payment settings, orders or unrelated plugins were edited. Only the plugin's managed migrations ran through its normal bootstrap. No live OTP, payment or order was submitted during this deployment check. Earlier API-stage statements that it was not deployed describe the state before this explicit request.

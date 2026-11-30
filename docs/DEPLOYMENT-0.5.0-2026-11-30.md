# Zion Email Guard 0.5.0 deployment

On 2026-11-30, the authorized WordPress administrator session on zion3d.ro installed `build/zion-email-guard-0.5.0.zip` over the active 0.4.0 release. The archive was built from source commit `1522f02`. Its SHA-256 is `8c40c5f85b3a7854d4680fcd10a28fe60ebdc2519851a26ffaeb40fc5af09ac0`.

WordPress displayed the 0.4.0 → 0.5.0 comparison and confirmed successful replacement. The plugin settings subsequently reported version 0.5.0, HTTPS and schema checks OK, Strict checkout selected, and **Verify every submission** selected.

Production verification covered installation and the administrator health and policy indicators. This deployment did not send an OTP, create a user or order, or initiate a payment. The isolated checkout suite exercised real WooCommerce COD and bank transfer gateway code. Positive tests with card and express payment provider sandboxes remain open. [Integration coverage](INTEGRATIONS.md) · [Implementation status](IMPLEMENTATION-STATUS.md)

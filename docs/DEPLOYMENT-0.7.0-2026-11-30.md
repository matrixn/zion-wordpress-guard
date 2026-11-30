# Zion Email Guard 0.7.0 deployment

On 2026-11-30 the authorized WordPress administrator session on zion3d.ro installed `build/zion-email-guard-0.7.0.zip` over 0.6.0. The archive was built from source commit `3000506`. Its SHA-256 is `86da273601413b54d335b3f08e0369b0cb8294f6a9a9658b483e236f4126a331`.

WordPress confirmed successful replacement. Control Center displayed 0.7.0 and loaded the Overview metrics and activity chart. General settings showed protection and guest verification enabled, Strict Checkout Blocks selected and verification on every submission selected. Advanced diagnostics showed schema 6 / 6, HTTPS OK, the exemption table healthy and cleanup scheduled.

Production checks covered installation, health and read-only administration. Test mail, proofs, exemptions, orders and payments were exercised in the disposable environments described in the implementation status. [Validation results](IMPLEMENTATION-STATUS.md)

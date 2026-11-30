# Zion Email Guard 0.6.0 deployment

On 2026-11-30 the authorized WordPress administrator session on zion3d.ro installed `build/zion-email-guard-0.6.0.zip` over 0.5.0. The archive was built from source commit `23e207a`. Its SHA-256 is `bfa19629c902e6c20b5fb29caf44c4497f4b37185319da639d88700f39a0cca4`.

WordPress showed the 0.5.0 → 0.6.0 comparison and confirmed successful replacement. The plugin dashboard reported **0.6.0**, HTTPS and schema OK, Strict checkout selected, and verification on every submission selected. The interface settings showed the defaults for modal popup, device appearance, open on valid email blur and six-digit codes.

Production checks covered the installation, health indicators and selected policies. Production payment settings were untouched. This release did not send live test mail, create a live test order or submit a payment. The local test suite covers the verification interface and native Store API payment ordering. [Executed results](IMPLEMENTATION-STATUS.md)

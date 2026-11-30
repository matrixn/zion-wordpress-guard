<?php
/** WordPress invokes this only on explicit uninstall. */
declare(strict_types=1);
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) || is_multisite() ) {
	exit;
}
$settings = get_option( 'zeg_control', array() );
if ( ! is_array( $settings ) || true !== ( $settings['erase_uninstall'] ?? false ) ) {
	return;
}
global $wpdb;
if ( ! preg_match( '/^[a-zA-Z0-9_]+$/D', $wpdb->prefix ) ) {
	return;
}
foreach ( array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles', 'recipients', 'audit_head', 'audit_counts', 'exemptions' ) as $name ) {
	$table = $wpdb->prefix . 'zeg_' . $name;
	$wpdb->query( "DROP TABLE IF EXISTS `$table`" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery,WordPress.DB.PreparedSQL -- Validated prefix, fixed allowlist.
}
delete_metadata( 'user', 0, '_zeg_verified_email_v1', '', true );
wp_clear_scheduled_hook( 'zeg_cleanup' );
foreach ( array( 'control', 'frontend', 'security', 'mail', 'checkout_mode', 'identity_mode', 'identity_days', 'retention_days', 'journeys_enabled', 'schema_version', 'capabilities_installed', 'onboarded', 'recipient_rotation_key' ) as $name ) {
	delete_option( 'zeg_' . $name );
}
require_once __DIR__ . '/src/Admin/Capabilities.php';
$administrator = get_role( 'administrator' );
if ( $administrator ) {
	foreach ( \Zion\EmailGuard\Admin\Capabilities::ALL as $capability ) {
		$administrator->remove_cap( $capability );
	}
}

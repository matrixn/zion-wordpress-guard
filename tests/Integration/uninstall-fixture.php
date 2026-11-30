<?php
/** Run last in a disposable WordPress Compose site. The opt-in case drops the fixture's plugin tables. */
declare(strict_types=1);
if ( ! defined( 'WP_CLI' ) || ! WP_CLI || 'https://zeg.test' !== home_url() || 'db' !== DB_HOST || '1' !== getenv( 'ZEG_UNINSTALL_FIXTURE' ) ) {
	throw new RuntimeException( 'Selected disposable uninstall fixture only.' );
}

global $wpdb;
$table  = $wpdb->prefix . 'zeg_flows';
$exists = static fn(): bool => $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
define( 'WP_UNINSTALL_PLUGIN', 'zion-email-guard/zion-email-guard.php' );
$script = dirname( __DIR__, 2 ) . '/uninstall.php';
delete_option( 'zeg_control' );
require $script;
if ( ! $exists() ) {
	throw new RuntimeException( 'Default uninstall must retain records.' );
}
update_option( 'zeg_control', array( 'erase_uninstall' => true ) );
require $script;
if ( $exists() || false !== get_option( 'zeg_schema_version' ) || ! get_user_by( 'login', 'zeg-admin' ) ) {
	throw new RuntimeException( 'Opt-in uninstall must remove plugin data and preserve WordPress accounts.' );
}
WP_CLI::success( 'Uninstall: default retention and explicit plugin-only erasure passed.' );

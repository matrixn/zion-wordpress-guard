<?php
/** CLI-only fixtures. Never an HTTP endpoint and never shipped. */
declare(strict_types=1);
if ( ! defined( 'WP_CLI' ) || ! WP_CLI || home_url() !== 'https://localhost:9443' || ! defined( 'ZEG_BROWSER_TESTS' ) ) {
	throw new RuntimeException( 'Isolated browser site only.' ); }
global $wpdb;
$operation = getenv( 'ZEG_TEST_OPERATION' );
if ( 'info' === $operation ) {
	WP_CLI::line(
		(string) wp_json_encode(
			array(
				'product'  => (int) get_option( 'zeg_test_product' ),
				'checkout' => (int) get_option( 'zeg_test_checkout' ),
				'classic'  => (int) get_option( 'zeg_test_classic' ),
			)
		)
	);
} elseif ( in_array( $operation, array( 'turnstile-on', 'turnstile-down' ), true ) ) {
	$crypto = new Zion\EmailGuard\Security\Crypto( wp_salt( 'auth' ) );
	update_option( 'zeg_test_turnstile', $operation );
	update_option(
		'zeg_security',
		array(
			'turnstile_mode'     => 'always',
			'turnstile_contexts' => array( 'checkout' ),
			'turnstile_site_key' => 'synthetic-browser-site-key',
			'_turnstile_secret'  => $crypto->seal( 'synthetic-browser-secret' ),
		)
	);
} elseif ( 'turnstile-off' === $operation ) {
	delete_option( 'zeg_test_turnstile' );
	update_option( 'zeg_security', array() );
} elseif ( 'locale-ro' === $operation ) {
	update_option( 'WPLANG', 'ro_RO' );
} elseif ( 'locale-en' === $operation ) {
	update_option( 'WPLANG', '' );
} elseif ( 'classic-on' === $operation ) {
	update_option( 'woocommerce_checkout_page_id', (int) get_option( 'zeg_test_classic' ) );
} elseif ( 'classic-off' === $operation ) {
	update_option( 'woocommerce_checkout_page_id', (int) get_option( 'zeg_test_checkout' ) );
} elseif ( 'interface-inline' === $operation ) {
	update_option( 'users_can_register', 1 );
	update_option(
		'zeg_frontend',
		array(
			'mode'          => 'inline',
			'trigger'       => 'manual',
			'auto_verify'   => true,
			'otp_length'    => 8,
			'show_attempts' => true,
		)
	);
} elseif ( 'interface-page' === $operation ) {
	update_option(
		'zeg_frontend',
		array(
			'mode'       => 'page',
			'trigger'    => 'submit',
			'escape'     => false,
			'auto_close' => false,
		)
	);
} elseif ( 'interface-default' === $operation ) {
	delete_option( 'zeg_frontend' );
	update_option( 'users_can_register', 0 );
} elseif ( 'reset-limits' === $operation ) {
	$table = $wpdb->prefix . 'zeg_limits';
	$wpdb->query( "DELETE FROM `$table`" );
} elseif ( 'journeys' === $operation ) {
	WP_CLI::line( (string) wp_json_encode( ( new Zion\EmailGuard\Analytics\Journeys( new Zion\EmailGuard\Database\Connection( $wpdb ) ) )->recent() ) );
} elseif ( 'count' === $operation ) {
	WP_CLI::line(
		(string) wc_get_orders(
			array(
				'limit'    => 1,
				'paginate' => true,
				'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
			)
		)->total
	);
} elseif ( 'seed' === $operation ) {
	$flow_id = getenv( 'ZEG_TEST_FLOW' );
	if ( ! is_string( $flow_id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $flow_id ) ) {
		throw new RuntimeException( 'Invalid fixture flow.' ); }
	$flows   = $wpdb->prefix . 'zeg_flows';
	$handles = $wpdb->prefix . 'zeg_handles';
	$crypto  = new Zion\EmailGuard\Security\Crypto( wp_salt( 'auth' ) );
	$flow_id = $wpdb->get_var( $wpdb->prepare( "SELECT flow_id FROM `$handles` WHERE handle_hash=%s AND expires_at>UTC_TIMESTAMP()", $crypto->digest( 'public-flow', $flow_id ) ) );
	if ( ! is_string( $flow_id ) ) {
		throw new RuntimeException( 'Fixture handle not found.' );
	}
	$challenges = $wpdb->prefix . 'zeg_challenges';
	$generation = (int) $wpdb->get_var( $wpdb->prepare( "SELECT generation FROM `$flows` WHERE id=%s", $flow_id ) );
	$crypto     = new Zion\EmailGuard\Security\Crypto( wp_salt( 'auth' ) );
	// Known synthetic fixture only: database still stores exclusively a keyed hash.
	$test_code = 8 === ( new Zion\EmailGuard\Settings\Configuration() )->frontend()['otp_length'] ? '12345678' : '123456';
	$hash      = $crypto->digest( 'otp:' . $flow_id . ':' . $generation, $test_code );
	if ( 1 !== $wpdb->query( $wpdb->prepare( "UPDATE `$challenges` SET otp_hash=%s WHERE flow_id=%s AND generation=%d AND consumed=0", $hash, $flow_id, $generation ) ) ) {
		throw new RuntimeException( 'Fixture challenge not found.' ); }
} elseif ( 'expire' === $operation ) {
	$table = $wpdb->prefix . 'zeg_proofs';
	$wpdb->query( "UPDATE `$table` SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND)" );
}

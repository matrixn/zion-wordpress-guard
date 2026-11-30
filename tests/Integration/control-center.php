<?php
/** Control Center contract against a disposable WordPress site. */
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Admin\Capabilities;
use Zion\EmailGuard\Verification\CustomerIdentity;

$admin = get_user_by( 'login', 'zeg-admin' );
$assert( (bool) $admin, 'Disposable administrator exists.' );
$call = static function ( string $name, array $data = array(), bool $nonce = true ): WP_REST_Response {
	$request = new WP_REST_Request( 'POST', '/zion-email-guard-control/v1/' . $name );
	$request->set_header( 'Content-Type', 'application/json' );
	if ( $nonce ) {
		$request->set_header( 'X-WP-Nonce', wp_create_nonce( 'wp_rest' ) );
	}
	$request->set_body( $data ? (string) wp_json_encode( $data ) : '{}' );
	return rest_do_request( $request );
};
wp_set_current_user( 0 );
$assert( 403 === $call( 'overview' )->get_status(), 'Unauthenticated Control Center request fails.' );
wp_set_current_user( $admin->ID );
$assert( 403 === $call( 'overview', array(), false )->get_status(), 'WordPress REST CSRF nonce is mandatory even for administrator.' );
$assert(
	400 === $call(
		'overview',
		array(
			'from' => '2026-02-31',
			'to'   => '2026-03-01',
		)
	)->get_status(),
	'Invalid period is rejected.'
);
$range = array(
	'from' => gmdate( 'Y-m-d' ),
	'to'   => gmdate( 'Y-m-d' ),
);
$assert(
	400 === $call(
		'save',
		array(
			'tab'    => 'otp',
			'values' => array(
				'otp_expiry' => 120,
				'cooldown'   => 120,
			),
		)
	)->get_status(),
	'Incompatible OTP and resend timings rejected before option changes.'
);
$assert(
	400 === $call(
		'save',
		array(
			'tab'    => 'otp',
			'values' => array( 'otp_length' => 4 ),
		)
	)->get_status(),
	'Insecure OTP length rejected.'
);
$assert(
	200 === $call(
		'save',
		array(
			'tab'    => 'otp',
			'values' => array(
				'otp_length'     => 8,
				'otp_expiry'     => 240,
				'proof_lifetime' => 180,
			),
		)
	)->get_status(),
	'Dedicated settings route saves valid values.'
);
$assert( 8 === $configuration->otp_length(), 'Configured OTP length reaches runtime.' );
$before  = $call( 'overview', $range )->get_data()['period']['measures'];
$email   = 'control-' . substr( $crypto->token(), 0, 10 ) . '@example.test';
$flow_id = $service->issue( $email, 'registration', '192.0.2.86' );
$code    = $last_code;
$monitor = $call(
	'monitor',
	$range + array(
		'search' => $email,
		'state'  => 'pending',
	)
);
$assert( 200 === $monitor->get_status(), 'Filtered monitor query succeeds.' );
$row = $monitor->get_data()['rows'][0];
$assert( $flow_id === $row['id'] && 'accepted' === $row['delivery'] && ! empty( $row['first_sent'] ) && $email !== $row['recipient'], 'Monitor distinguishes accepted transport and masks address.' );
$assert( (int) strtotime( $row['expires_at'] . ' UTC' ) - time() <= 240, 'Monitor uses actual configured code expiration.' );
$assert( 12 === strlen( $row['request_id'] ) && ! isset( $row['request_hash'], $row['session_hash'], $row['recipient_hash'] ), 'Monitor projects only safe request identifiers.' );
$detail = $call( 'timeline', array( 'id' => $flow_id ) )->get_data()['rows'];
$assert( in_array( 'generation', array_column( $detail, 'kind' ), true ) && in_array( 'delivery', array_column( $detail, 'kind' ), true ), 'Timeline combines events, generations and delivery attempts.' );
$assert( ! str_contains( (string) wp_json_encode( $detail ), $code ) && ! str_contains( (string) wp_json_encode( $detail ), $email ), 'Timeline contains no code or clear recipient.' );
$assert( 400 === $call( 'cancel', array( 'id' => $flow_id ) )->get_status(), 'Cancellation requires explicit confirmation.' );
$assert( $service->verify( $flow_id, $code ), 'An actual OTP is required to establish proof.' );
$flow_table = $connection->table( 'flows' );
$connection->execute( $wpdb->prepare( "UPDATE `$flow_table` SET verified_at=NULL,challenge_expires_at=NULL WHERE id=%s", $flow_id ) );
update_option( 'zeg_schema_version', 5 );
( new Zion\EmailGuard\Database\Migrations( $connection ) )->migrate();
$observed = $connection->row( $wpdb->prepare( "SELECT verified_at,challenge_expires_at FROM `$flow_table` WHERE id=%s", $flow_id ) );
$assert( 6 === (int) get_option( 'zeg_schema_version' ) && ! empty( $observed['verified_at'] ) && ! empty( $observed['challenge_expires_at'] ), 'Version-five active observations backfill into schema six.' );
$assert(
	$call(
		'revoke',
		array(
			'id'      => $flow_id,
			'confirm' => true,
		)
	)->get_data()['changed'] && ! $service->authorize(
		$email,
		'registration'
	),
	'Revocation removes unused proof authority.'
);
$assert( $email === $call( 'reveal', array( 'id' => $flow_id ) )->get_data()['recipient'], 'Dedicated audited reveal recovers address.' );
$after = $call( 'overview', $range )->get_data()['period']['measures'];
$assert( $after['requests'] === $before['requests'] + 1 && $after['attempted'] === $before['attempted'] + 1, 'Overview counts real requests and attempts.' );
$export = $call(
	'export',
	$range + array(
		'kind'   => 'email',
		'search' => $email,
	)
)->get_data();
$assert( 'verification-otp' === $export['rows'][0]['template_key'] && ! isset( $export['rows'][0]['recipient_hash'] ) && ! str_contains( (string) wp_json_encode( $export ), $email ), 'Mail metadata export is masked and identifies template.' );
$configuration_export = $call( 'config-export' )->get_data();
$assert( ! isset( $configuration_export['settings']['integrations']['turnstile_secret'], $configuration_export['settings']['privacy']['erase_uninstall'] ), 'Configuration export omits secret and destructive directive.' );
$assert( 200 === $call( 'config-import', $configuration_export + array( 'confirm' => true ) )->get_status(), 'Configuration round trip preserves strict validation.' );
$restricted_mail = 'limited-' . substr( $crypto->token(), 0, 10 ) . '@example.test';
$user            = wp_insert_user(
	array(
		'user_login' => 'control-limited-' . substr( $crypto->token(), 0, 10 ),
		'user_pass'  => $crypto->token(),
		'user_email' => $restricted_mail,
		'role'       => 'subscriber',
	)
);
$assert( is_int( $user ), 'Disposable restricted actor exists.' );
$restricted = get_userdata( $user );
$restricted->add_cap( Capabilities::ACCESS );
$restricted->add_cap( Capabilities::LOGS );
$assert(
	200 === $call(
		'exemption',
		array(
			'user'    => $user,
			'hours'   => 4,
			'confirm' => true,
		)
	)->get_status(),
	'Authorized administrator grants a limited exemption.'
);
$flow_identity = new CustomerIdentity( $crypto, $configuration, $connection );
$assert( $flow_identity->exempt( $user, $restricted_mail ) && ! $flow_identity->exempt( $user, 'different@example.test' ) && ! $flow_identity->trusts( $user, $restricted_mail ), 'Exemption matches account address and creates no verified identity.' );
wp_set_current_user( $user );
$assert( 200 === $call( 'monitor', $range )->get_status() && 403 === $call( 'reveal', array( 'id' => $flow_id ) )->get_status(), 'Read-only operator can monitor but cannot disclose recipients.' );
$assert(
	403 === $call(
		'save',
		array(
			'tab'    => 'appearance',
			'values' => array( 'theme' => 'dark' ),
		)
	)->get_status() && 403 === $call(
		'export',
		array( 'kind' => 'email' )
	)->get_status(),
	'Read-only operator cannot configure or export.'
);
$assert(
	403 === $call(
		'revoke',
		array(
			'id'      => $flow_id,
			'confirm' => true,
		)
	)->get_status(),
	'Read-only operator cannot revoke proof.'
);
wp_set_current_user( $admin->ID );
$assert(
	200 === $call(
		'exemption',
		array(
			'user'    => $user,
			'hours'   => 0,
			'confirm' => true,
		)
	)->get_status() && ! $flow_identity->exempt(
		$user,
		$restricted_mail
	),
	'Explicit removal terminates the exemption.'
);
$assert(
	200 === $call(
		'save',
		array(
			'tab'    => 'privacy',
			'values' => array(
				'recipient_display'      => 'hidden',
				'show_request_reference' => false,
			),
		)
	)->get_status(),
	'Privacy display controls save safely.'
);
$masked = $call( 'monitor', $range + array( 'id' => $flow_id ) )->get_data()['rows'][0];
$assert( null === $masked['recipient'] && ! isset( $masked['request_id'] ), 'Metadata projections honor display minimization.' );
$privacy = new Zion\EmailGuard\Privacy\PersonalData( $connection, $crypto, $audit );
$assert( count( $privacy->export( $email )['data'] ) > 0, 'WordPress privacy export finds the appropriate retained mail metadata.' );
$erased = $privacy->erase( $email );
$assert( $erased['items_removed'] && $erased['items_retained'], 'Encrypted recipient is erased while the signed ledger is retained.' );
$assert(
	200 === $call(
		'save',
		array(
			'tab'    => 'otp',
			'values' => array( 'failures' => 1 ),
		)
	)->get_status(),
	'Administrator can configure a stricter attempt ceiling.'
);
$locked_mail = 'locked-' . substr( $crypto->token(), 0, 10 ) . '@example.test';
$locked_flow = $service->issue( $locked_mail, 'registration', '192.0.2.86' );
$assert( ! $service->verify( $locked_flow, '000000' === $last_code ? '111111' : '000000' ), 'The first incorrect OTP locks this flow.' );
$assert(
	$call(
		'cancel',
		array(
			'id'      => $locked_flow,
			'confirm' => true,
		)
	)->get_data()['changed'],
	'Administrator can cancel an active challenge.'
);
$limits_table = $connection->table( 'limits' );
$cooldown     = $crypto->digest( 'limit', 'cooldown:' . $sessions->current() . $crypto->digest( 'email', $locked_mail ) );
$connection->execute( $wpdb->prepare( "DELETE FROM `$limits_table` WHERE bucket_hash=%s", $cooldown ) );
try {
	$service->issue( $locked_mail, 'registration', '192.0.2.86' );
	$assert( false, 'A cancelled flow cannot bypass its active lockout.' );
} catch ( Zion\EmailGuard\Security\PublicFailure $error ) {
	$assert( 'zeg_flow_limited' === $error->error_code && $error->retry_after > 0, 'Lockout persists after cancellation even when cooldown is gone.' );
}
$assert( 200 === $call( 'clear-locks', array( 'confirm' => true ) )->get_status(), 'Expired-lock maintenance is admin-only and callable.' );
$flows_table = $connection->table( 'flows' );
$active      = $connection->row( $wpdb->prepare( "SELECT lock_until FROM `$flows_table` WHERE id=%s", $locked_flow ) );
$assert( $active && $active['lock_until'] > gmdate( 'Y-m-d H:i:s' ), 'Clearing expired locks preserves active security locks.' );
$assert( 200 === $call( 'reset', array( 'confirm' => true ) )->get_status() && 6 === $configuration->otp_length(), 'Reset restores safe defaults.' );
wp_set_current_user( 0 );
WP_CLI::success( 'Control Center: ' . $assertions . ' assertions passed.' );

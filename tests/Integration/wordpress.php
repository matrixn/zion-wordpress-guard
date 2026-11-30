<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Core\HealthCheck;
use Zion\EmailGuard\Core\Lifecycle;
use Zion\EmailGuard\Database\Migrations;
use Zion\EmailGuard\Integrations\WordPress\Registration;
use Zion\EmailGuard\REST\Controller;

$assert( ! class_exists( 'WooCommerce' ), 'WordPress-only environment required.' );
$assert( ! in_array( false, ( new HealthCheck( $connection, $configuration, $crypto ) )->inspect(), true ), 'Health prerequisites.' );
( new Migrations( $connection ) )->migrate();
$registration = new Registration( $guard );
$assert( $registration->validate( new WP_Error(), 'unverified', 'unverified@example.test' )->has_errors(), 'Unverified registration denied.' );
$assert( is_wp_error( register_new_user( 'unverified-public', 'unverified-public@example.test' ) ), 'Actual public registration denied.' );
$flow_id         = $service->issue( 'owner@example.test', 'registration', '192.0.2.1' );
$code            = $last_code;
$original_cookie = ( new ReflectionProperty( $sessions, 'token' ) )->getValue( $sessions );
unset( $_COOKIE['__Host-zeg_session'] );
$foreign_sessions = new Zion\EmailGuard\Sessions\SessionManager( $connection, $crypto, $audit );
$foreign_sessions->current( true );
$foreign_service = new Zion\EmailGuard\Verification\VerificationService( $connection, $crypto, $foreign_sessions, $limiter, $delivery, $audit, $configuration, $send_policy, $screening );
$assert( ! $foreign_service->verify( $flow_id, $code ), 'Correct code from another session denied.' );
$_COOKIE['__Host-zeg_session'] = $original_cookie;
$assert( ! $service->verify( $flow_id, '000000' === $code ? '111111' : '000000' ), 'Wrong OTP denied.' );
$assert( $service->verify( $flow_id, $code ), 'Correct OTP accepted.' );
$assert( ! $service->verify( $flow_id, $code ), 'OTP replay denied.' );
$assert( ! $service->authorize( 'other@example.test', 'registration' ), 'Email binding.' );
$assert( ! $service->authorize( 'owner@example.test', 'checkout' ), 'Purpose binding.' );
$assert( ! $registration->validate( new WP_Error(), 'owner', 'owner@example.test' )->has_errors(), 'Verified registration allowed.' );
$assert( $service->authorize( 'owner@example.test', 'registration' ), 'Friendly validation leaves proof for final insertion.' );
$assert( is_int( \Zion\EmailGuard\SDK\PublicRegistration::create( 'owner-zeg-sdk', 'owner@example.test', wp_generate_password() ) ), 'SDK creates verified account.' );
$assert( ! $service->authorize( 'owner@example.test', 'registration' ), 'Final insertion consumes registration proof.' );
$users_before = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->users" );
$meta_before  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->usermeta" );
$assert( is_wp_error( \Zion\EmailGuard\SDK\PublicRegistration::create( 'unverified-zeg-sdk', 'unverified-zeg-sdk@example.test', wp_generate_password() ) ), 'Public SDK cannot use CLI exemption.' );
$assert( $users_before === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->users" ) && $meta_before === (int) $wpdb->get_var( "SELECT COUNT(*) FROM $wpdb->usermeta" ), 'Unverified insertion creates zero users and zero metadata.' );
$identity = new \Zion\EmailGuard\Verification\CustomerIdentity( $crypto, $configuration );
$owner    = get_user_by( 'login', 'owner-zeg-sdk' );
update_option( 'zeg_identity_days', 30 );
update_option( 'zeg_identity_mode', 'first' );
$assert( ! $identity->trusts( $owner->ID, 'owner@example.test' ), 'First-checkout policy requires a checkout verification after registration.' );
update_option( 'zeg_identity_mode', 'remember' );
$assert( $identity->trusts( $owner->ID, 'owner@example.test' ) && ! $identity->trusts( 0, 'owner@example.test' ) && ! $identity->trusts( $owner->ID, 'other@example.test' ), 'Authenticated trust requires the precise verified address and user.' );
wp_update_user(
	array(
		'ID'         => $owner->ID,
		'user_email' => 'owner-changed@example.test',
	)
);
$assert( ! $identity->trusts( $owner->ID, 'owner@example.test' ), 'Changing the account address invalidates remembered billing identity.' );
update_option( 'zeg_identity_days', 0 );
update_option( 'zeg_identity_mode', 'every' );

$flow_id = $service->issue( 'exhaust@example.test', 'registration', '192.0.2.1' );
$code    = $last_code;
for ( $i = 0; $i < 5; ++$i ) {
	$assert( ! $service->verify( $flow_id, '000000' === $code ? '111111' : '000000' ), 'Failed attempt committed.' );
}
$assert( ! $service->verify( $flow_id, $code ), 'Attempt budget exhausted.' );
$controller = $api;
$request    = new WP_REST_Request( 'POST', '/zion-email-guard/v1/challenge' );
$request->set_header( 'origin', 'https://attacker.test' );
$assert( is_wp_error( $controller->permission( $request ) ), 'Foreign origin denied.' );
$request->set_header( 'origin', 'https://zeg.test' );
$assert( is_wp_error( $controller->permission( $request ) ), 'Missing CSRF denied.' );
$request->set_header( 'x-zeg-csrf', $sessions->csrf() );
$assert( true === $controller->permission( $request ), 'Bound CSRF accepted.' );
$assert( $limiter->allow( 'unit-counter', 1, 60 ), 'First request allowed.' );
$assert( ! $limiter->allow( 'unit-counter', 1, 60 ), 'Persistent rate limit denies.' );
$assert( ! $limiter->allow( 'unit-counter', 1, 60 ), 'Denied request does not reset rate limit.' );

$flow_id  = $service->issue( 'resend@example.test', 'registration', '192.0.2.1' );
$old_code = $last_code;
$assert( $service->verify( $flow_id, $old_code ), 'First generation verified.' );
$table = $connection->table( 'limits' );
$wpdb->query( "UPDATE `$table` SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND)" );
$new_id = $service->issue( 'resend@example.test', 'registration', '192.0.2.1' );
$assert( $new_id === $flow_id, 'Flow reused with new generation.' );
$assert( ! $service->authorize( 'resend@example.test', 'registration' ), 'Resend invalidates old proof.' );
$assert( $service->verify( $flow_id, $last_code ), 'New generation verified.' );
$proofs = $connection->table( 'proofs' );
$wpdb->query( "UPDATE `$proofs` SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND)" );
$assert( ! $service->authorize( 'resend@example.test', 'registration' ), 'Expired proof denied.' );

$flow_id = $service->issue( 'public-success@example.test', 'registration', '192.0.2.1' );
$assert( $service->verify( $flow_id, $last_code ), 'Public registration challenge accepted.' );
$assert( is_int( register_new_user( 'public-success', 'public-success@example.test' ) ), 'Actual verified WordPress registration succeeds.' );
require __DIR__ . '/concurrency.php';

$_SERVER['HTTP_ORIGIN'] = 'https://attacker.test';
$assert( ! $guard->allows( 'owner@example.test', 'registration' ), 'Foreign origin form denied.' );
unset( $_SERVER['HTTP_ORIGIN'] );
$proof_table = $connection->table( 'proofs' );
$wpdb->query( "RENAME TABLE `$proof_table` TO `{$proof_table}_test_unavailable`" );
$previous_suppression = $wpdb->suppress_errors( true );
try {
	$assert( ! $guard->allows( 'owner@example.test', 'registration' ), 'Storage outage fails closed.' );
} finally {
	$wpdb->query( "RENAME TABLE `{$proof_table}_test_unavailable` TO `$proof_table`" );
	$wpdb->suppress_errors( $previous_suppression );
}

remove_filter( 'pre_wp_mail', $mail_hook );
add_filter( 'pre_wp_mail', '__return_false' );
try {
	$service->issue( 'mailfail@example.test', 'registration', '192.0.2.1' );
	$assert( false, 'Mail failure must fail closed.' );
} catch ( RuntimeException $error ) {
	$assert( ! $service->authorize( 'mailfail@example.test', 'registration' ), 'Mail failure grants no proof.' );
}
$tables = array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions' );
foreach ( $tables as $name ) {
	$table   = $connection->table( $name );
	$rows    = $wpdb->get_results( "SELECT * FROM `$table` LIMIT 500", ARRAY_A );
	$payload = wp_json_encode( $rows );
	$assert( ! str_contains( $payload, 'owner@example.test' ), 'No plaintext email in security tables.' );
	if ( 'challenges' === $name ) {
		$assert( ! str_contains( $payload, '"otp"' ), 'No plaintext OTP column.' );
	}
}
Lifecycle::deactivate();
$assert( ! wp_next_scheduled( 'zeg_cleanup' ), 'Deactivation clears cron.' );
$assert( (int) get_option( 'zeg_schema_version' ) === Zion\EmailGuard\Database\Migrations::VERSION, 'Deactivation preserves data.' );
Lifecycle::activate();
WP_CLI::success( 'WordPress integration: ' . $assertions . ' assertions passed.' );

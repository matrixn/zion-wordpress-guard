<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Integrations\WooCommerce\JourneyTracking;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Admin\JourneyDashboard;
use Zion\EmailGuard\Privacy\Retention;
use Zion\EmailGuard\Database\Migrations;

$journeys = new Journeys( $connection );
$tracking = new JourneyTracking( $journeys, $sessions, $limiter, new Configuration() );
$table    = $connection->table( 'journeys' );
$session  = $sessions->current();
$flows    = $connection->table( 'flows' );
$count    = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$flows`" );
// Reproduce an existing v1 installation with security data but no diagnostics table.
$wpdb->query( "DROP TABLE `$table`" );
update_option( 'zeg_schema_version', 1 );
( new Migrations( $connection ) )->migrate();
$assert( $count === (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$flows`" ), 'Version 1 to 2 migration preserves security data.' );
$assert( Migrations::VERSION === (int) get_option( 'zeg_schema_version' ), 'Schema upgrade version recorded.' );
$journeys->record( $session, 'cart' );
$journeys->record( $session, 'checkout' );
$journeys->record( $session, 'email_entered' );
$row = $connection->row( $wpdb->prepare( "SELECT * FROM `$table` WHERE session_hash=%s", $session ) );
$assert( $row['cart_at'] && $row['checkout_at'] && $row['email_at'] && ! $row['verified_at'], 'Funnel milestones recorded without granting verification.' );
$wpdb->query( $wpdb->prepare( "UPDATE `$table` SET email_at='2026-01-01 00:00:00',last_seen_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 31 MINUTE) WHERE session_hash=%s", $session ) );
$assert( 'inactive' === $journeys->recent()[0]['state'], 'Inactivity inferred after 30 minutes.' );
$journeys->record( $session, 'email_entered' );
$row = $connection->row( $wpdb->prepare( "SELECT * FROM `$table` WHERE session_hash=%s", $session ) );
$assert( '2026-01-01 00:00:00' === $row['email_at'], 'Repeated observations preserve first-touch timestamp.' );
$assert( 'active' === $journeys->recent()[0]['state'], 'Returning browser reactivates observation.' );
$request = new WP_REST_Request( 'POST', '/zion-email-guard/v1/journey' );
$request->set_header( 'content-type', 'application/json' );
$request->set_header( 'origin', 'https://zeg.test' );
$request->set_body( '{"stage":"email_entered"}' );
$assert( is_wp_error( $tracking->permission( $request ) ), 'Missing CSRF rejected.' );
$request->set_header( 'x-zeg-csrf', $sessions->csrf() );
$request->set_header( 'origin', 'https://attacker.test' );
$assert( is_wp_error( $tracking->permission( $request ) ), 'Foreign origin rejected.' );
$request->set_header( 'origin', 'https://zeg.test' );
$assert( true === $tracking->permission( $request ), 'Bound same-origin observation allowed.' );
foreach ( array( 'verified', 'submitted', 'code_sent', 'invalid' ) as $stage ) {
	$request->set_body( (string) wp_json_encode( array( 'stage' => $stage ) ) );
	$assert( is_wp_error( $tracking->observe( $request ) ), 'Browser cannot forge privileged or arbitrary milestones.' );
}
$request->set_body( '{"stage":"email_entered","email":"private@example.test"}' );
$assert( is_wp_error( $tracking->observe( $request ) ), 'Tracking rejects email values and unexpected parameters.' );
$request->set_body( '{"stage":"checkout"}' );
$assert( $tracking->observe( $request ) instanceof WP_REST_Response, 'Valid bounded observation accepted.' );
$assert( ! $guard->allows( 'journey@example.test', 'checkout' ), 'Observed checkout does not authorize protected operations.' );
$flow = $service->issue( 'journey@example.test', 'checkout', '192.0.2.11' );
$row  = $connection->row( $wpdb->prepare( "SELECT * FROM `$table` WHERE session_hash=%s", $session ) );
$assert( $row['code_at'] && ! $row['verified_at'], 'Server mail acceptance recorded, not verification.' );
$assert( ! $service->verify( $flow, '000000' === $last_code ? '111111' : '000000' ), 'Wrong OTP rejected.' );
$assert( ! $journeys->recent()[0]['verified_at'], 'Wrong OTP cannot mark journey verified.' );
$assert( $service->verify( $flow, $last_code ), 'Correct OTP accepted.' );
$assert( (bool) $journeys->recent()[0]['verified_at'], 'Server verification marks milestone.' );
$tracking->submitted();
$assert( 'submitted' === $journeys->recent()[0]['state'], 'Server order hook marks submitted, not paid.' );
$payload = (string) wp_json_encode( $wpdb->get_results( "SELECT * FROM `$table` LIMIT 100", ARRAY_A ) );
$assert( ! str_contains( $payload, 'journey@example.test' ) && ! str_contains( $payload, '192.0.2.11' ), 'No plaintext email or IP in journey storage.' );
$assert( ! array_key_exists( 'session_hash', $journeys->recent()[0] ), 'Administrator report omits hashed security identifiers.' );
update_option( 'zeg_journeys_enabled', 0 );
$assert( is_wp_error( $tracking->permission( $request ) ), 'Disabled diagnostics reject collection.' );
update_option( 'zeg_journeys_enabled', true );
// Multiple independent rows exercise report bounds and cleanup without touching security decisions.
for ( $index = 0; $index < 105; ++$index ) {
	$journeys->record( hash( 'sha256', 'journey-fixture-' . $index ), 'cart' );
}
$assert( 100 === count( $journeys->recent() ), 'Administrator report is capped at 100 rows.' );
$wpdb->query( "UPDATE `$table` SET last_seen_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 91 DAY)" );
( new Retention( $connection, new Configuration() ) )->cleanup();
$assert( 0 === (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$table`" ), 'Retention removes stale observations.' );
$journeys->record( $session, 'email_entered' );
wp_set_current_user( (int) get_user_by( 'login', 'zeg-admin' )->ID );
ob_start();
( new JourneyDashboard( $journeys ) )->render();
$html = (string) ob_get_clean();
$assert( str_contains( $html, 'Email entered' ) && ! str_contains( $html, $session ), 'Admin report renders milestones without security identifiers.' );
$previous = $wpdb->suppress_errors( true );
$wpdb->query( "RENAME TABLE `$table` TO `{$table}_test_unavailable`" );
try {
	$assert( is_wp_error( $tracking->observe( $request ) ), 'Storage failure reports failure rather than claiming recorded data.' );
} finally {
	$wpdb->query( "RENAME TABLE `{$table}_test_unavailable` TO `$table`" );
	$wpdb->suppress_errors( $previous );
}
WP_CLI::success( 'Journey integration: ' . $assertions . ' assertions passed.' );

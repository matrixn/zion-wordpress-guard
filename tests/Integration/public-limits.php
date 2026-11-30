<?php
/** Included by public-api.php inside the guarded disposable environment. */
declare(strict_types=1);
// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Guarded CLI fixture cookies, not HTTP input.

use Zion\EmailGuard\Security\PublicFailure;

$reset_limits();
update_option( 'zeg_security', array() );
$response   = $call(
	'POST',
	'request',
	array(
		'email'   => 'resend-cap@example.test',
		'purpose' => 'checkout',
	)
);
$cap_handle = $response->get_data()['data']['flow'];
for ( $index = 0; $index < 3; ++$index ) {
	$reset_limits(); // Isolate the flow cap from the separately tested cooldown/budgets.
	$response = $call(
		'POST',
		'resend',
		array(
			'flow'  => $cap_handle,
			'email' => 'resend-cap@example.test',
		)
	);
	$assert( 202 === $response->get_status(), 'Three resends are permitted after cooldown.' );
	$cap_handle = $response->get_data()['data']['flow'];
}
$reset_limits();
$assert(
	429 === $call(
		'POST',
		'resend',
		array(
			'flow'  => $cap_handle,
			'email' => 'resend-cap@example.test',
		)
	)->get_status(),
	'A fourth resend cannot reset the flow budget.'
);
$reset_limits();
$response   = $call(
	'POST',
	'request',
	array(
		'email'   => 'change-cap-0@example.test',
		'purpose' => 'checkout',
	)
);
$cap_handle = $response->get_data()['data']['flow'];
for ( $index = 1; $index <= 3; ++$index ) {
	$response = $call(
		'PATCH',
		'email',
		array(
			'flow'  => $cap_handle,
			'email' => 'change-cap-' . $index . '@example.test',
		)
	);
	$assert( 202 === $response->get_status(), 'Configured email-change allowance accepted.' );
	$cap_handle = $response->get_data()['data']['flow'];
}
$assert(
	429 === $call(
		'PATCH',
		'email',
		array(
			'flow'  => $cap_handle,
			'email' => 'change-cap-4@example.test',
		)
	)->get_status(),
	'Email changes are rate limited across flow replacements.'
);
foreach ( array( 'email_hour', 'site_day', 'purpose_hour', 'ip_hour', 'session_hour' ) as $dimension ) {
	$reset_limits();
	update_option( 'zeg_security', array( $dimension => 2 ) );
	for ( $index = 1; $index <= 3; ++$index ) {
		$email_key   = hash( 'sha256', 'email_hour' === $dimension ? 'one-email' : 'recipient-' . $index );
		$session_key = hash( 'sha256', 'session_hour' === $dimension ? 'one-session' : 'session-' . $index );
		try {
			$send_policy->reserve( $email_key, $session_key, 'checkout', 'ip_hour' === $dimension ? '2001:db8:1:2::' . $index : '192.0.2.' . $index );
			$assert( $index <= 2, 'Independent ' . $dimension . ' must reject request three.' );
		} catch ( PublicFailure $error ) {
			$assert( 3 === $index && 429 === $error->status, 'Independent ' . $dimension . ' remains authoritative under rotated identities.' );
		}
	}
}
update_option(
	'zeg_security',
	array(
		'turnstile_mode'     => 'suspicious',
		'turnstile_contexts' => array( 'checkout' ),
	)
);
$reset_limits();
$limiter->allow( 'suspicious:' . $sessions->current(), 10, 900 );
$assert( $turnstile->required( 'checkout', $sessions->current(), '192.0.2.1' ), 'Suspicious-activity policy requires a provider check.' );
$reset_limits();
$limiter->allow( 'failed-ip:' . Zion\EmailGuard\Security\ClientIp::budget_key( '192.0.2.1' ), 100, 3600 );
$limiter->allow( 'failed-ip:' . Zion\EmailGuard\Security\ClientIp::budget_key( '192.0.2.1' ), 100, 3600 );
$limiter->allow( 'failed-ip:' . Zion\EmailGuard\Security\ClientIp::budget_key( '192.0.2.1' ), 100, 3600 );
$assert( $turnstile->required( 'checkout', hash( 'sha256', 'rotated-session' ), '192.0.2.1' ), 'IP failure pressure survives session rotation.' );
update_option( 'zeg_security', array() );
$reset_limits();

$reset_limits();
$response     = $call(
	'POST',
	'request',
	array(
		'email'   => 'stale-selector@example.test',
		'purpose' => 'checkout',
	)
);
$stale_handle = $response->get_data()['data']['flow'];
$stale_flow   = $public_flows->resolve( $stale_handle );
$reset_limits();
$response       = $call(
	'POST',
	'resend',
	array(
		'flow'  => $stale_handle,
		'email' => 'stale-selector@example.test',
	)
);
$current_handle = $response->get_data()['data']['flow'];
$current_code   = $last_code;
try {
	$service->cancel( $stale_flow['id'], (int) $stale_flow['generation'] );
	$assert( false, 'Stale generation cannot cancel newer flow.' );
} catch ( PublicFailure $error ) {
	$assert( 'zeg_flow_unavailable' === $error->error_code, 'Cancellation rechecks generation under the session lock.' );
}
	$assert( ! $service->verify( $stale_flow['id'], $current_code, (int) $stale_flow['generation'] ), 'Stale generation cannot verify a newer code.' );
	$reset_limits();
try {
	$service->resend( $stale_flow, 'stale-selector@example.test', '192.0.2.1' );
	$assert( false, 'Stale resend must fail.' );
} catch ( PublicFailure $error ) {
		$assert( 'zeg_flow_unavailable' === $error->error_code, 'Resend rechecks generation atomically before sending mail.' );
}
		$assert(
			200 === $call(
				'POST',
				'verify',
				array(
					'flow' => $current_handle,
					'otp'  => $current_code,
				)
			)->get_status(),
			'Current generation still verifies after stale actions.'
		);
		$assert( 200 === $call( 'DELETE', 'verification', array( 'flow' => $current_handle ) )->get_status() && ! $service->authorize( 'stale-selector@example.test', 'checkout' ), 'Cancellation revokes a successfully verified proof.' );
		$sessions_table = $connection->table( 'sessions' );
		$session_hash   = $sessions->current();
		$expiry         = $wpdb->get_var( $wpdb->prepare( "SELECT expires_at FROM `$sessions_table` WHERE token_hash=%s", $session_hash ) );
		$wpdb->query( $wpdb->prepare( "UPDATE `$sessions_table` SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND) WHERE token_hash=%s", $session_hash ) );
		$assert( 403 === $call( 'GET', 'status', array( 'flow' => $current_handle ) )->get_status(), 'Expired session cannot retrieve verification status.' );
		$old_cookie = $_COOKIE['__Host-zeg_session'];
		$call( 'POST', 'session' );
		$assert( $_COOKIE['__Host-zeg_session'] !== $old_cookie, 'Expired session bootstrap rotates to a fresh identifier.' );
		$wpdb->query( $wpdb->prepare( "UPDATE `$sessions_table` SET expires_at=%s WHERE token_hash=%s", $expiry, $session_hash ) );
		$_COOKIE['__Host-zeg_session'] = $original;
		$csrf                          = $sessions->csrf();
		update_option(
			'zeg_security',
			array(
				'turnstile_mode'     => 'always',
				'turnstile_site_key' => 'synthetic-site',
				'_turnstile_secret'  => 'invalid-cipher',
			)
		);
		$health = new Zion\EmailGuard\Core\HealthCheck( $connection, $configuration, $crypto );
		$assert( ! $health->inspect()['turnstile_config'], 'Health detects unusable encrypted Turnstile configuration.' );
		$_SERVER['HTTPS'] = 'off';
		$assert( 503 === $call( 'POST', 'session' )->get_status(), 'Plain HTTP cannot bootstrap a verification cookie.' );
		$assert( str_contains( implode( ' ', $health->warnings() ), 'HTTPS' ), 'Site Health gives actionable TLS guidance.' );
		$_SERVER['HTTPS'] = 'on';
		update_option( 'zeg_security', array() );
		$reset_limits();

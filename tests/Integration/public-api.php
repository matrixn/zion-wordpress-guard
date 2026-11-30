<?php
/** Real REST dispatch and policy tests. Only the guarded disposable site may run these fixtures. */
declare(strict_types=1);
// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Guarded CLI fixture cookies are minted by SessionManager, not HTTP input.
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Verification\VerificationService;
use Zion\EmailGuard\Verification\PublicFlows;
use Zion\EmailGuard\Verification\EmailScreening;
use Zion\EmailGuard\Integrations\Turnstile\Turnstile;
use Zion\EmailGuard\REST\Controller;
use Zion\EmailGuard\Settings\SecuritySettings;

$limits_table = $connection->table( 'limits' );
$reset_limits = static function () use ( $wpdb, $limits_table ): void {
	$wpdb->query( "DELETE FROM `$limits_table`" );
};
$reset_limits();
update_option( 'zeg_security', array() );
rest_get_server();
$csrf = $sessions->csrf();
$call = static function ( string $method, string $action, array $body = array(), ?string $csrf_override = null, string $origin = 'https://zeg.test' ) use ( &$csrf, $connection, $crypto, $limiter, $audit, $configuration, $send_policy, $screening, $delivery ): WP_REST_Response {
	$local_sessions = new SessionManager( $connection, $crypto, $audit );
	$local_service  = new VerificationService( $connection, $crypto, $local_sessions, $limiter, $delivery, $audit, $configuration, $send_policy, $screening );
	$controller     = new Controller( $local_sessions, $local_service, $limiter, new PublicFlows( $connection, $crypto, $local_sessions, $audit ), new ClientIp( $configuration ), new Turnstile( $configuration, $limiter, $crypto, $audit ), $audit, $crypto, $configuration );
	$controller->routes();
	$request = new WP_REST_Request( $method, '/zion-email-guard/v1/' . $action );
	$request->set_header( 'origin', $origin );
	$request->set_header( 'x-zeg-csrf', $csrf_override ?? $csrf );
	$request->set_header( 'content-type', 'application/json' );
	if ( 'GET' === $method ) {
		$request->set_query_params( $body );
	} else {
		$request->set_body( $body ? (string) wp_json_encode( $body ) : '{}' );
	}
	$response = rest_do_request( $request );
	$response = $controller->headers( $response, rest_get_server(), $request );
	if ( 'session' === $action && $response->get_status() === 200 ) {
		$_COOKIE['__Host-zeg_session'] = ( new ReflectionProperty( $local_sessions, 'token' ) )->getValue( $local_sessions );
		$csrf                          = $response->get_data()['data']['csrf'];
	}
	return $response;
};

$cookie_before = $_COOKIE['__Host-zeg_session'];
$bootstrap     = $call( 'POST', 'session' );
$assert( 200 === $bootstrap->get_status() && $_COOKIE['__Host-zeg_session'] === $cookie_before, 'Bootstrap reuses only a valid server-minted cookie.' );
$assert( isset( $bootstrap->get_data()['data']['csrf'] ) && ! isset( $bootstrap->get_data()['data']['session'] ), 'Bootstrap exposes CSRF, never the session token or hash.' );
$assert( str_contains( $bootstrap->get_headers()['Cache-Control'], 'no-store' ), 'Bootstrap is never cacheable.' );
$assert(
	403 === $call(
		'POST',
		'request',
		array(
			'email'   => 'api@example.test',
			'purpose' => 'registration',
		),
		'',
		'https://attacker.test'
	)->get_status(),
	'Forged origin rejected.'
);
$missing_csrf = $call(
	'POST',
	'request',
	array(
		'email'   => 'api@example.test',
		'purpose' => 'registration',
	),
	''
);
$assert( 403 === $missing_csrf->get_status() && str_contains( $missing_csrf->get_headers()['Cache-Control'], 'no-store' ), 'Missing anonymous CSRF rejected with no-store.' );
$assert( 405 === $call( 'GET', 'request' )->get_status(), 'Incorrect HTTP method rejected before the engine.' );
$assert(
	400 === $call(
		'POST',
		'request',
		array(
			'email'   => 123,
			'purpose' => 'registration',
		)
	)->get_status(),
	'Numeric email is not coerced into a string.'
);
$assert(
	400 === $call(
		'POST',
		'request',
		array(
			'email'   => 'api@example.test',
			'purpose' => 'registration',
			'session' => 'injected',
		)
	)->get_status(),
	'Unexpected fields rejected.'
);
$assert( 413 === $call( 'POST', 'session', array( 'oversized' => str_repeat( 'x', 4100 ) ) )->get_status(), 'Oversized bootstrap rejected before JSON field processing.' );

$requested = $call(
	'POST',
	'request',
	array(
		'email'   => 'api@example.test',
		'purpose' => 'registration',
	)
);
$assert( 202 === $requested->get_status(), 'Request accepted with structured success.' );
$handle = $requested->get_data()['data']['flow'];
$code   = $last_code;
$flow   = $public_flows->resolve( $handle );
$assert( $handle !== $flow['id'] && ! str_contains( (string) wp_json_encode( $requested->get_data() ), $flow['id'] ), 'Public selector is not the database flow ID.' );
$assert( ! isset( $requested->get_data()['data']['otp'], $requested->get_data()['data']['otp_hash'] ), 'No OTP or verifier in public output.' );
$assert( false === $call( 'GET', 'status', array( 'flow' => $handle ) )->get_data()['data']['verified'], 'Session-bound GET status is pending.' );
$assert(
	400 === $call(
		'POST',
		'verify',
		array(
			'flow' => $handle,
			'otp'  => 123456,
		)
	)->get_status(),
	'Numeric OTP rejected by strict JSON schema.'
);
$cooldown = $call(
	'POST',
	'resend',
	array(
		'flow'  => $handle,
		'email' => 'api@example.test',
	)
);
$assert( 429 === $cooldown->get_status() && (int) $cooldown->get_headers()['Retry-After'] > 0, 'Resend cooldown uses HTTP 429 and Retry-After.' );
$assert(
	200 === $call(
		'POST',
		'verify',
		array(
			'flow' => $handle,
			'otp'  => $code,
		)
	)->get_status(),
	'Correct OTP verified through real REST dispatch.'
);
$assert( true === $call( 'GET', 'status', array( 'flow' => $handle ) )->get_data()['data']['verified'], 'Verified status belongs to this session.' );
$assert(
	403 === $call(
		'POST',
		'verify',
		array(
			'flow' => $handle,
			'otp'  => $code,
		)
	)->get_status(),
	'OTP replay rejected.'
);
$assert(
	false === $call(
		'POST',
		'status',
		array(
			'email'   => 'api@example.test',
			'purpose' => 'checkout',
		)
	)->get_data()['data']['verified'],
	'Purpose binding enforced in legacy status too.'
);

$original = $_COOKIE['__Host-zeg_session'];
unset( $_COOKIE['__Host-zeg_session'] );
$foreign_bootstrap = $call( 'POST', 'session' );
$foreign_csrf      = $csrf;
$assert( 403 === $call( 'GET', 'status', array( 'flow' => $handle ) )->get_status(), 'Foreign session cannot read another selector.' );
$assert( 403 === $call( 'DELETE', 'verification', array( 'flow' => $handle ) )->get_status(), 'Foreign session cannot cancel another flow.' );
$_COOKIE['__Host-zeg_session'] = $original;
$csrf                          = $sessions->csrf();
$assert( 403 === $call( 'GET', 'status', array( 'flow' => $handle ), $foreign_csrf )->get_status(), 'Foreign CSRF cannot be reused with the owner cookie.' );
$changed = $call(
	'PATCH',
	'email',
	array(
		'flow'  => $handle,
		'email' => 'changed-api@example.test',
	)
);
$assert( 202 === $changed->get_status(), 'Change email creates a new bound challenge.' );
$changed_handle = $changed->get_data()['data']['flow'];
$assert( false === $service->authorize( 'api@example.test', 'registration' ), 'Email change revokes the old proof.' );
$assert( 403 === $call( 'GET', 'status', array( 'flow' => $handle ) )->get_status(), 'Changed selector is unusable.' );
$assert( 200 === $call( 'DELETE', 'verification', array( 'flow' => $changed_handle ) )->get_status(), 'Cancellation succeeds only in the owner session.' );
$assert(
	403 === $call(
		'POST',
		'verify',
		array(
			'flow' => $changed_handle,
			'otp'  => $last_code,
		)
	)->get_status(),
	'Cancelled code cannot create proof.'
);

$reset_limits();
$requested  = $call(
	'POST',
	'request',
	array(
		'email'   => 'generations@example.test',
		'purpose' => 'checkout',
	)
);
$old_handle = $requested->get_data()['data']['flow'];
$code       = $last_code;
$wrong      = '000000' === $code ? '111111' : '000000';
for ( $i = 0; $i < 2; ++$i ) {
	$assert(
		403 === $call(
			'POST',
			'verify',
			array(
				'flow' => $old_handle,
				'otp'  => $wrong,
			)
		)->get_status(),
		'Wrong generation attempt committed.'
	);
}
$reset_limits();
$resent = $call(
	'POST',
	'resend',
	array(
		'flow'  => $old_handle,
		'email' => 'generations@example.test',
	)
);
$assert( 202 === $resent->get_status(), 'Valid resend creates a new generation selector.' );
$new_handle = $resent->get_data()['data']['flow'];
$assert( 403 === $call( 'GET', 'status', array( 'flow' => $old_handle ) )->get_status(), 'Old generation handle rejected after resend.' );
$assert( 2 === (int) $public_flows->resolve( $new_handle )['failed_attempts'], 'Resend preserves cumulative failed attempts.' );
$wrong = '000000' === $last_code ? '111111' : '000000';
for ( $i = 0; $i < 3; ++$i ) {
	$assert(
		403 === $call(
			'POST',
			'verify',
			array(
				'flow' => $new_handle,
				'otp'  => $wrong,
			)
		)->get_status(),
		'Remaining per-flow attempt consumed.'
	);
}
$assert(
	429 === $call(
		'POST',
		'verify',
		array(
			'flow' => $new_handle,
			'otp'  => $last_code,
		)
	)->get_status(),
	'Exhaustion is HTTP 429 even with the correct code.'
);

// Distributed sends still share recipient/day, purpose and site budgets.
$reset_limits();
update_option(
	'zeg_security',
	array(
		'email_hour' => 100,
		'email_day'  => 2,
		'site_hour'  => 100,
		'cooldown'   => 1,
	)
);
for ( $i = 1; $i <= 3; ++$i ) {
	try {
		$send_policy->reserve( hash( 'sha256', 'distributed-recipient' ), hash( 'sha256', 'distributed-session-' . $i ), $i % 2 ? 'checkout' : 'registration', '192.0.2.' . $i );
		$assert( $i <= 2, 'Recipient daily limit must deny distributed request three.' );
	} catch ( PublicFailure $error ) {
		$assert( 3 === $i && 429 === $error->status, 'Daily recipient cap spans IP, session and purpose rotation.' );
	}
}
$reset_limits();
update_option(
	'zeg_security',
	array(
		'site_hour'    => 2,
		'purpose_hour' => 100,
	)
);
for ( $i = 1; $i <= 3; ++$i ) {
	try {
		$send_policy->reserve( hash( 'sha256', 'site-recipient-' . $i ), hash( 'sha256', 'site-session-' . $i ), 'checkout', '192.0.2.' . $i );
		$assert( $i <= 2, 'Site-wide cap must deny request three.' );
	} catch ( PublicFailure $error ) {
		$assert( 3 === $i && 429 === $error->status, 'Site cap limits distributed email bombing across recipients.' );
	}
}
$reset_limits();
for ( $i = 1; $i <= 6; ++$i ) {
	try {
		$limiter->distinct( 'distinct-fixture', 'recipient-' . $i, 5, 3600 );
		$assert( $i <= 5, 'Distinct sixth recipient must fail.' );
	} catch ( PublicFailure $error ) {
		$assert( 6 === $i, 'Distinct recipient cap persists.' );
	}
}
$limiter->distinct( 'distinct-fixture', 'recipient-1', 5, 3600 );
$assert( true, 'Existing recipient does not consume another distinct slot.' );

update_option( 'zeg_security', array() );
$extractor = new ClientIp( $configuration );
$assert(
	'192.0.2.7' === $extractor->extract(
		array(
			'REMOTE_ADDR'           => '192.0.2.7',
			'HTTP_X_FORWARDED_FOR'  => '198.51.100.1',
			'HTTP_CF_CONNECTING_IP' => '198.51.100.2',
		)
	),
	'Untrusted proxy headers are ignored.'
);
update_option(
	'zeg_security',
	array(
		'trusted_proxies' => array( '10.0.0.0/8' ),
		'proxy_header'    => 'x-forwarded-for',
	)
);
$assert(
	'192.0.2.8' === $extractor->extract(
		array(
			'REMOTE_ADDR'          => '10.0.0.1',
			'HTTP_X_FORWARDED_FOR' => '198.51.100.100, 192.0.2.8, 10.1.0.1',
		)
	),
	'XFF traversed right to left, stopping before spoofed leftmost entry.'
);
update_option(
	'zeg_security',
	array(
		'trusted_proxies' => array( '10.0.0.1' ),
		'proxy_header'    => 'cf-connecting-ip',
	)
);
$assert(
	'2001:db8::1' === $extractor->extract(
		array(
			'REMOTE_ADDR'           => '10.0.0.1',
			'HTTP_CF_CONNECTING_IP' => '2001:db8:0:0::1',
		)
	),
	'Explicit trusted CF header is canonicalized.'
);
try {
	$extractor->extract(
		array(
			'REMOTE_ADDR'           => '10.0.0.1',
			'HTTP_CF_CONNECTING_IP' => 'forged,header',
		)
	);
	$assert( false, 'Malformed trusted header must fail.' );
} catch ( InvalidArgumentException ) {
	$assert( true, 'Malformed trusted header fails closed.' );
}
$reset_limits();
update_option( 'zeg_security', array() );
// Session fixation: an attacker-chosen unregistered cookie is replaced, never adopted.
$_COOKIE['__Host-zeg_session'] = str_repeat( 'a', 64 );
$fixed                         = $_COOKIE['__Host-zeg_session'];
$fixation                      = $call( 'POST', 'session' );
$assert( 200 === $fixation->get_status() && $_COOKIE['__Host-zeg_session'] !== $fixed, 'Unregistered chosen session cookie is replaced.' );
$_COOKIE['__Host-zeg_session'] = $original;
$csrf                          = $sessions->csrf();

// Optional DNS policy uses MX or SMTP A/AAAA fallback, not mailbox probing.
$resolver   = new class() implements Zion\EmailGuard\Contracts\DnsResolver {
	public array $records  = array();
	public bool $temporary = false;
	public function records( string $domain ): array { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter -- Deterministic fixture implements DNS contract.

		if ( $this->temporary ) {
			throw new PublicFailure( 'zeg_dns_unavailable', 'Temporary DNS fixture', 503, 30 );
		}
		return $this->records;
	}
};
$dns_screen = new EmailScreening( $configuration, $resolver, $audit );
update_option( 'zeg_security', array( 'dns_check' => true ) );
foreach ( array(
	array(
		'type'   => 'MX',
		'target' => 'mail.example.test',
	),
	array(
		'type' => 'A',
		'ip'   => '192.0.2.1',
	),
	array(
		'type' => 'AAAA',
		'ipv6' => '2001:db8::1',
	),
) as $record ) {
	$resolver->records = array( $record );
	$assert( 'dns@example.test' === $dns_screen->accept( 'dns@example.test', $sessions->current() ), 'MX and both valid SMTP fallback address families accepted.' );
}
$resolver->records = array(
	array(
		'type'   => 'MX',
		'target' => '.',
	),
	array(
		'type' => 'A',
		'ip'   => '192.0.2.1',
	),
);
try {
	$dns_screen->accept( 'dns@example.test', $sessions->current() );
	$assert( false, 'Null MX must reject.' );
} catch ( PublicFailure $error ) {
	$assert( 422 === $error->status, 'Null MX cannot use address fallback.' );
}
	$resolver->temporary = true;
try {
	$dns_screen->accept( 'dns@example.test', $sessions->current() );
	$assert( false, 'Temporary DNS must retry.' );
} catch ( PublicFailure $error ) {
		$assert( 503 === $error->status && 30 === $error->retry_after, 'Temporary DNS does not label a domain invalid.' );
}
foreach ( array( array( 'deny_domains' => array( 'example.test' ) ), array( 'allow_domains' => array( 'allowed.test' ) ), array( 'block_disposable' => true ) ) as $settings ) {
	update_option( 'zeg_security', $settings );
	try {
		$screening->accept( ! empty( $settings['block_disposable'] ) ? 'person@mailinator.com' : 'person@sub.example.test', $sessions->current() );
		$assert( false, 'Domain policy must reject.' );
	} catch ( PublicFailure $error ) {
				$assert( 'zeg_email_not_accepted' === $error->error_code, 'Domain policies use a generic non-enumerating error.' );
	}
}

		$settings = new SecuritySettings( $configuration, $crypto, $audit );
		$stored   = $settings->sanitize(
			array(
				'turnstile_mode'     => 'always',
				'turnstile_site_key' => 'synthetic-site-key',
				'turnstile_secret'   => 'synthetic-secret-key',
				'turnstile_contexts' => array( 'checkout' ),
			)
		);
		update_option( 'zeg_security', $stored );
		$assert( ! str_contains( (string) wp_json_encode( get_option( 'zeg_security' ) ), 'synthetic-secret-key' ), 'Admin stores only authenticated encrypted secret.' );
		$assert( $turnstile->required( 'checkout', $sessions->current(), '192.0.2.1' ) && ! $turnstile->required( 'registration', $sessions->current(), '192.0.2.1' ), 'Turnstile contexts are enforced independently.' );
		try {
			$turnstile->enforce( 'checkout', $sessions->current(), '192.0.2.1', '' );
			$assert( false, 'Missing required token must fail.' );
		} catch ( PublicFailure $error ) {
			$assert( 'zeg_turnstile_required' === $error->error_code && ! isset( $error->details['secret'] ), 'Required response contains only public widget configuration.' );
		}
			$provider_data = array(
				'success'      => true,
				'hostname'     => 'zeg.test',
				'action'       => 'zeg_checkout',
				'challenge_ts' => gmdate( DATE_ATOM ),
			);
			$provider_down = false;
			$requests      = 0;
			$http_mock     = static function ( mixed $pre, array $args, string $url ) use ( &$provider_data, &$provider_down, &$requests ): mixed {
				if ( 'https://challenges.cloudflare.com/turnstile/v0/siteverify' !== $url ) {
					return $pre;
				}
				++$requests;
				return $provider_down ? new WP_Error( 'fixture_unavailable', 'Synthetic provider failure' ) : array(
					'headers'  => array(),
					'response' => array( 'code' => 200 ),
					'body'     => wp_json_encode( $provider_data ),
					'cookies'  => array(),
				);
			};
			add_filter( 'pre_http_request', $http_mock, 10, 3 );
			$reset_limits();
			$turnstile->enforce( 'checkout', $sessions->current(), '192.0.2.1', 'synthetic-valid-token' );
			$assert( 1 === $requests, 'Official Siteverify endpoint called server-side.' );
			try {
				$turnstile->enforce( 'checkout', $sessions->current(), '192.0.2.1', 'synthetic-valid-token' );
				$assert( false, 'Replay must fail locally.' );
			} catch ( PublicFailure $error ) {
				$assert( 1 === $requests && 'zeg_turnstile_failed' === $error->error_code, 'Local atomic token redemption prevents replay even before provider convergence.' );
			}
			foreach ( array( array( 'hostname', 'attacker.test' ), array( 'action', 'another_action' ), array( 'challenge_ts', gmdate( DATE_ATOM, time() - 600 ) ), array( 'success', false ) ) as $index => $change ) {
				$copy                        = $provider_data;
				$provider_data[ $change[0] ] = $change[1];
				try {
					$turnstile->enforce( 'checkout', $sessions->current(), '192.0.2.1', 'synthetic-invalid-' . $index );
					$assert( false, 'Invalid provider binding must fail.' );
				} catch ( PublicFailure $error ) {
						$assert( 'zeg_turnstile_failed' === $error->error_code, 'Hostname/action/expiry/provider rejection fails closed.' );
				}
					$provider_data = $copy;
			}
				$provider_down = true;
			try {
				$turnstile->enforce( 'checkout', $sessions->current(), '192.0.2.1', 'synthetic-outage' );
				$assert( false, 'Provider outage must fail.' );
			} catch ( PublicFailure $error ) {
					$assert( 503 === $error->status, 'Required provider outage is usable HTTP 503.' );
			}
					remove_filter( 'pre_http_request', $http_mock, 10 );
					update_option(
						'zeg_security',
						array(
							'turnstile_mode'      => 'failures',
							'turnstile_threshold' => 2,
							'turnstile_contexts'  => array( 'checkout' ),
						)
					);
					$reset_limits();
					$assert( ! $turnstile->required( 'checkout', $sessions->current(), '192.0.2.1' ), 'Optional checks are not required below threshold.' );
					$limiter->allow( 'failed:' . $sessions->current(), 100, 3600 );
					$limiter->allow( 'failed:' . $sessions->current(), 100, 3600 );
					$assert( $turnstile->required( 'checkout', $sessions->current(), '192.0.2.1' ), 'Failure threshold requires Turnstile.' );
					$assert( ! $service->authorize( 'turnstile-only@example.test', 'checkout' ), 'Turnstile cannot create OTP proof.' );
					update_option( 'zeg_security', array() );
					$reset_limits();
					require __DIR__ . '/public-limits.php';
					require __DIR__ . '/limit-concurrency.php';
					$reset_limits();
					$ui_target = array(
						'email'   => 'frontend-policy@example.test',
						'purpose' => 'registration',
					);
					update_option(
						'zeg_frontend',
						array(
							'otp_length'      => 8,
							'change_active'   => false,
							'change_verified' => false,
						)
					);
					$ui_challenge = $call( 'POST', 'request', $ui_target );
					$ui_data      = $ui_challenge->get_data()['data'];
					$assert( 202 === $ui_challenge->get_status() && 8 === strlen( $last_code ) && 8 === $ui_data['otp_length'], 'Configured eight-digit challenge delivers and advertises eight digits.' );
					$assert( 3 === $ui_data['remaining_resends'] && 5 === $ui_data['remaining_attempts'] && $ui_data['expires_at'] > $ui_data['resend_at'] && $ui_data['resend_at'] > $ui_data['server_time'], 'Response includes bounded policy and server deadlines.' );
					$assert( 403 === $call( 'POST', 'abandon', $ui_target, '' )->get_status(), 'Email change requires session CSRF.' );
					$assert( 'zeg_change_denied' === $call( 'POST', 'abandon', $ui_target )->get_data()['code'], 'Active address policy blocks abandonment.' );
					update_option(
						'zeg_frontend',
						array(
							'otp_length'      => 6,
							'change_verified' => false,
						)
					);
					$assert(
						200 === $call(
							'POST',
							'verify',
							array(
								'flow' => $ui_data['flow'],
								'otp'  => $last_code,
							)
						)->get_status(),
						'A previous eight-digit generation verifies after a length setting change.'
					);
					$assert( 'zeg_change_denied' === $call( 'POST', 'abandon', $ui_target )->get_data()['code'], 'Verified address policy prevents replacement.' );
					delete_option( 'zeg_frontend' );
					$assert( 200 === $call( 'POST', 'abandon', $ui_target )->get_status(), 'Allowed abandonment succeeds without issuing another OTP.' );
					$assert( false === $call( 'POST', 'status', $ui_target )->get_data()['data']['verified'], 'Abandonment invalidates the old proof.' );
					$assert( 'zeg_rate_limited' === $call( 'POST', 'abandon', $ui_target )->get_data()['code'], 'Repeated email changes are counted against a common server quota.' );
					WP_CLI::success( 'Public API security: ' . $assertions . ' assertions passed.' );

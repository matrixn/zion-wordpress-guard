<?php
/** Disposable HTTPS test environment only; excluded from release ZIPs. */
declare(strict_types=1);
if ( defined( 'ZEG_BROWSER_TESTS' ) && ZEG_BROWSER_TESTS ) {
	$_SERVER['HTTPS'] = 'on';
	add_filter( 'pre_wp_mail', '__return_true' );
	add_filter(
		'pre_http_request',
		static function ( mixed $preempt, array $args, string $url ): mixed {
			if ( 'https://challenges.cloudflare.com/turnstile/v0/siteverify' !== $url || ! get_option( 'zeg_test_turnstile' ) ) {
				return $preempt;
			}
			if ( 'turnstile-down' === get_option( 'zeg_test_turnstile' ) ) {
				return new WP_Error( 'zeg_test_provider_down', 'Synthetic provider outage.' );
			}
			return array(
				'headers'  => array(),
				'response' => array( 'code' => 200 ),
				'cookies'  => array(),
				'body'     => wp_json_encode(
					array(
						'success'      => true,
						'hostname'     => 'localhost',
						'action'       => 'zeg_checkout',
						'challenge_ts' => gmdate( DATE_ATOM ),
					)
				),
			);
		},
		10,
		3
	);
}

<?php
/** Runs only inside the disposable WordPress test site. Never load on production. */
declare(strict_types=1);

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Mail\Mailer;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\Guard;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Verification\VerificationService;

if ( ! defined( 'WP_CLI' ) || ! WP_CLI || home_url() !== 'https://zeg.test' ) {
	throw new RuntimeException( 'Disposable test site only.' );
}
$_SERVER['HTTPS']       = 'on';
$_SERVER['REMOTE_ADDR'] = '192.0.2.200';
global $wpdb;
$connection    = new Connection( $wpdb );
$crypto        = new Crypto( wp_salt( 'auth' ) );
$limiter       = new Limiter( $connection, $crypto );
$sessions      = new SessionManager( $connection, $crypto, new Logger( $connection ) );
$audit         = new Logger( $connection );
$configuration = new Zion\EmailGuard\Settings\Configuration();
$send_policy   = new Zion\EmailGuard\RateLimiting\SendPolicy( $limiter, $configuration, $audit );
$screening     = new Zion\EmailGuard\Verification\EmailScreening( $configuration, new Zion\EmailGuard\Verification\NativeDnsResolver(), $audit );
$delivery      = new Zion\EmailGuard\Mail\DeliveryEngine( $connection, new Mailer(), $crypto, $audit, new Zion\EmailGuard\Audit\Recipients( $connection, $crypto, $audit ) );
$service       = new VerificationService( $connection, $crypto, $sessions, $limiter, $delivery, $audit, $configuration, $send_policy, $screening );
$public_flows  = new Zion\EmailGuard\Verification\PublicFlows( $connection, $crypto, $sessions, $audit );
$turnstile     = new Zion\EmailGuard\Integrations\Turnstile\Turnstile( $configuration, $limiter, $crypto, $audit );
$api           = new Zion\EmailGuard\REST\Controller( $sessions, $service, $limiter, $public_flows, new Zion\EmailGuard\Security\ClientIp( $configuration ), $turnstile, $audit, $crypto, $configuration );
$guard         = new Guard( $service );
$assertions    = 0;
$assert        = static function ( bool $condition, string $message ) use ( &$assertions ): void {
	++$assertions;
	if ( ! $condition ) {
		throw new RuntimeException( esc_html( $message ) );
	}
};
// Capture test mail only in process memory. No messages/codes are printed or stored.
$last_code = '';
$mail_hook = static function ( $preempt, array $mail ) use ( &$last_code ) {
	preg_match( '/>([0-9]{6,8})<\//', $mail['message'], $matches );
	$last_code = $matches[1] ?? '';
	return true;
};
add_filter( 'pre_wp_mail', $mail_hook, 10, 2 );
$sessions->current( true );
// Emulate the browser returning the freshly issued cookie on its next request.
$_COOKIE['__Host-zeg_session'] = ( new ReflectionProperty( $sessions, 'token' ) )->getValue( $sessions );

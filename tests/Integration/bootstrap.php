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
$_SERVER['HTTPS'] = 'on';
global $wpdb;
$connection = new Connection( $wpdb );
$crypto     = new Crypto( wp_salt( 'auth' ) );
$limiter    = new Limiter( $connection, $crypto );
$sessions   = new SessionManager( $connection, $crypto );
$audit      = new Logger( $connection );
$service    = new VerificationService( $connection, $crypto, $sessions, $limiter, new Mailer(), $audit );
$guard      = new Guard( $service );
$assertions = 0;
$assert     = static function ( bool $condition, string $message ) use ( &$assertions ): void {
	++$assertions;
	if ( ! $condition ) {
		throw new RuntimeException( esc_html( $message ) );
	}
};
// Capture test mail only in process memory. No messages/codes are printed or stored.
$last_code = '';
$mail_hook = static function ( $preempt, array $mail ) use ( &$last_code ) {
	preg_match( '/\b([0-9]{6})\b/', $mail['message'], $matches );
	$last_code = $matches[1] ?? '';
	return true;
};
add_filter( 'pre_wp_mail', $mail_hook, 10, 2 );
$sessions->current( true );
// Emulate the browser returning the freshly issued cookie on its next request.
$_COOKIE['__Host-zeg_session'] = ( new ReflectionProperty( $sessions, 'token' ) )->getValue( $sessions );

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Throwable;
use WP_Error;
use Zion\EmailGuard\Admin\Dashboard;
use Zion\EmailGuard\Admin\JourneyDashboard;
use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\CLI\Commands;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Database\Migrations;
use Zion\EmailGuard\Frontend\Widget;
use Zion\EmailGuard\Integrations\WooCommerce\Checkout;
use Zion\EmailGuard\Integrations\WooCommerce\BlocksGate;
use Zion\EmailGuard\Integrations\WooCommerce\JourneyTracking;
use Zion\EmailGuard\Integrations\WordPress\Registration;
use Zion\EmailGuard\Mail\Mailer;
use Zion\EmailGuard\Privacy\Retention;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\REST\Controller;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\Guard;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Verification\VerificationService;

final class Plugin {
	public static function boot(): void {
		try {
			global $wpdb;
			$c = new Container();
			$c->set( Connection::class, static fn() => new Connection( $wpdb ) );
			$c->set( Crypto::class, static fn() => new Crypto( wp_salt( 'auth' ) ) );
			$c->set( Configuration::class, static fn() => new Configuration() );
			$c->set( Journeys::class, static fn( Container $c ) => new Journeys( $c->get( Connection::class ) ) );
			$c->set( Limiter::class, static fn( Container $c ) => new Limiter( $c->get( Connection::class ), $c->get( Crypto::class ) ) );
			$c->set( SessionManager::class, static fn( Container $c ) => new SessionManager( $c->get( Connection::class ), $c->get( Crypto::class ) ) );
			$c->set( Logger::class, static fn( Container $c ) => new Logger( $c->get( Connection::class ) ) );
			$c->set( Mailer::class, static fn() => new Mailer() );
			$c->set( VerificationService::class, static fn( Container $c ) => new VerificationService( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( SessionManager::class ), $c->get( Limiter::class ), $c->get( Mailer::class ), $c->get( Logger::class ) ) );
			$c->set( Guard::class, static fn( Container $c ) => new Guard( $c->get( VerificationService::class ) ) );
			$c->set( HealthCheck::class, static fn( Container $c ) => new HealthCheck( $c->get( Connection::class ) ) );
			$c->set( Retention::class, static fn( Container $c ) => new Retention( $c->get( Connection::class ), $c->get( Configuration::class ) ) );
			if ( (int) get_option( 'zeg_schema_version', 0 ) !== Migrations::VERSION ) {
				( new Migrations( $c->get( Connection::class ) ) )->migrate();
			}
			$registry = new IntegrationRegistry();
			$registry->register(
				new Registration( $c->get( Guard::class ) ),
				new Controller( $c->get( SessionManager::class ), $c->get( VerificationService::class ), $c->get( Limiter::class ) ),
				new Widget(),
				new Dashboard( $c->get( Connection::class ), $c->get( HealthCheck::class ) ),
				$c->get( Retention::class ),
				new Commands( $c->get( HealthCheck::class ), $c->get( Retention::class ) )
			);
			if ( class_exists( 'WooCommerce' ) ) {
				$registry->register( new Checkout( $c->get( Guard::class ) ), new BlocksGate( $c->get( Guard::class ) ), new JourneyTracking( $c->get( Journeys::class ), $c->get( SessionManager::class ), $c->get( Limiter::class ), $c->get( Configuration::class ) ), new JourneyDashboard( $c->get( Journeys::class ) ) );
			}
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			self::lockdown();
		}
	}

	private static function lockdown(): void {
		$deny = static function ( WP_Error $errors ): WP_Error {
			$errors->add( 'zeg_unavailable', ErrorHandler::error()->get_error_message() );
			return $errors;
		};
		add_filter( 'registration_errors', $deny, PHP_INT_MAX );
		add_filter( 'woocommerce_registration_errors', $deny, PHP_INT_MAX );
		add_action(
			'woocommerce_after_checkout_validation',
			static function ( array $data, WP_Error $errors ) use ( $deny ): void {
				$deny( $errors );
			},
			PHP_INT_MAX,
			2
		);
		add_filter(
			'rest_request_before_callbacks',
			static function ( mixed $response, array $handler, \WP_REST_Request $request ): mixed {
				return preg_match( '#^/(?:wc/store/v[0-9]+/checkout(?:/|$)|zion-email-guard/)#i', $request->get_route() ) ? ErrorHandler::error() : $response;
			},
			PHP_INT_MAX,
			3
		);
		add_action(
			'admin_notices',
			static function (): void {
				echo '<div class="notice notice-error"><p>' . esc_html__( 'Zion Email Guard storage is unavailable. Protected registration and checkout are blocked.', 'zion-email-guard' ) . '</p></div>';
			}
		);
		add_filter(
			'pre_render_block',
			static function ( ?string $content, array $block ): ?string {
				return 'woocommerce/checkout' === ( $block['blockName'] ?? '' ) && ! is_admin()
				? '<p>' . esc_html__( 'Email verification is temporarily unavailable. Please try again later.', 'zion-email-guard' ) . '</p>'
				: $content;
			},
			PHP_INT_MAX,
			2
		);
	}
}

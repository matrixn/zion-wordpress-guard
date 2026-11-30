<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Throwable;
use WP_Error;
use Zion\EmailGuard\Admin\Dashboard;
use Zion\EmailGuard\Admin\JourneyDashboard;
use Zion\EmailGuard\Admin\Capabilities;
use Zion\EmailGuard\Admin\ControlActions;
use Zion\EmailGuard\Admin\ControlApi;
use Zion\EmailGuard\Admin\ControlCenter;
use Zion\EmailGuard\Admin\ControlData;
use Zion\EmailGuard\Admin\ControlSettings;
use Zion\EmailGuard\Admin\MailAudit;
use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\CLI\Commands;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Database\Migrations;
use Zion\EmailGuard\Frontend\Widget;
use Zion\EmailGuard\Frontend\ClientAssets;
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
use Zion\EmailGuard\Settings\SecuritySettings;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Integrations\Turnstile\Turnstile;
use Zion\EmailGuard\RateLimiting\SendPolicy;
use Zion\EmailGuard\Verification\EmailScreening;
use Zion\EmailGuard\Verification\NativeDnsResolver;
use Zion\EmailGuard\Verification\PublicFlows;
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
			$c->set( SessionManager::class, static fn( Container $c ) => new SessionManager( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( Logger::class ) ) );
			$c->set( Logger::class, static fn( Container $c ) => new Logger( $c->get( Connection::class ) ) );
			$c->set( Mailer::class, static fn() => new Mailer() );
			$c->set( \Zion\EmailGuard\Audit\Recipients::class, static fn( Container $c ) => new \Zion\EmailGuard\Audit\Recipients( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( Logger::class ) ) );
			$c->set( \Zion\EmailGuard\Mail\DeliveryEngine::class, static fn( Container $c ) => new \Zion\EmailGuard\Mail\DeliveryEngine( $c->get( Connection::class ), $c->get( Mailer::class ), $c->get( Crypto::class ), $c->get( Logger::class ), $c->get( \Zion\EmailGuard\Audit\Recipients::class ) ) );
			$c->set( ClientIp::class, static fn( Container $c ) => new ClientIp( $c->get( Configuration::class ) ) );
			$c->set( SendPolicy::class, static fn( Container $c ) => new SendPolicy( $c->get( Limiter::class ), $c->get( Configuration::class ), $c->get( Logger::class ) ) );
			$c->set( EmailScreening::class, static fn( Container $c ) => new EmailScreening( $c->get( Configuration::class ), new NativeDnsResolver(), $c->get( Logger::class ) ) );
			$c->set( PublicFlows::class, static fn( Container $c ) => new PublicFlows( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( SessionManager::class ), $c->get( Logger::class ) ) );
			$c->set( Turnstile::class, static fn( Container $c ) => new Turnstile( $c->get( Configuration::class ), $c->get( Limiter::class ), $c->get( Crypto::class ), $c->get( Logger::class ) ) );
			$c->set( VerificationService::class, static fn( Container $c ) => new VerificationService( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( SessionManager::class ), $c->get( Limiter::class ), $c->get( \Zion\EmailGuard\Mail\DeliveryEngine::class ), $c->get( Logger::class ), $c->get( Configuration::class ), $c->get( SendPolicy::class ), $c->get( EmailScreening::class ) ) );
			$c->set( Guard::class, static fn( Container $c ) => new Guard( $c->get( VerificationService::class ) ) );
			$c->set( HealthCheck::class, static fn( Container $c ) => new HealthCheck( $c->get( Connection::class ), $c->get( Configuration::class ), $c->get( Crypto::class ) ) );
			$c->set( Retention::class, static fn( Container $c ) => new Retention( $c->get( Connection::class ), $c->get( Configuration::class ) ) );
			if ( (int) get_option( 'zeg_schema_version', 0 ) !== Migrations::VERSION ) {
				( new Migrations( $c->get( Connection::class ) ) )->migrate();
			}
			add_action( 'init', array( Capabilities::class, 'install' ), 0 );
			$identity = new \Zion\EmailGuard\Verification\CustomerIdentity( $c->get( Crypto::class ), $c->get( Configuration::class ), $c->get( Connection::class ) );
			$identity->register();
			$registration = new Registration( $c->get( Guard::class ), $identity, $c->get( Connection::class ), $c->get( Configuration::class ) );
			$mail         = new MailAudit( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( Logger::class ), $c->get( \Zion\EmailGuard\Audit\Recipients::class ), $c->get( \Zion\EmailGuard\Mail\DeliveryEngine::class ), $c->get( Limiter::class ), $c->get( SendPolicy::class ) );
			$security     = new SecuritySettings( $c->get( Configuration::class ), $c->get( Crypto::class ), $c->get( Logger::class ) );
			$control      = new ControlData( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( Logger::class ) );
			$actions      = new ControlActions( $c->get( Connection::class ), $c->get( Logger::class ), $control, $c->get( \Zion\EmailGuard\Audit\Recipients::class ), $c->get( Retention::class ), $c->get( Crypto::class ) );
			$settings     = new ControlSettings( $c->get( Configuration::class ), $security, $mail, $c->get( Logger::class ), $control );
			$registry     = new IntegrationRegistry();
			$registry->register(
				new ClientAssets(),
				$mail,
				new ControlCenter(),
				new ControlApi( $control, $actions, $settings, $mail, $c->get( HealthCheck::class ), $c->get( Logger::class ), $c->get( Crypto::class ) ),
				$registration,
				new Controller( $c->get( SessionManager::class ), $c->get( VerificationService::class ), $c->get( Limiter::class ), $c->get( PublicFlows::class ), $c->get( ClientIp::class ), $c->get( Turnstile::class ), $c->get( Logger::class ), $c->get( Crypto::class ), $c->get( Configuration::class ), $identity ),
				$security,
				new Widget( $c->get( Configuration::class ) ),
				new Dashboard( $c->get( Connection::class ), $c->get( HealthCheck::class ) ),
				$c->get( Retention::class ),
				new \Zion\EmailGuard\Privacy\PersonalData( $c->get( Connection::class ), $c->get( Crypto::class ), $c->get( Logger::class ) ),
				new Commands( $c->get( HealthCheck::class ), $c->get( Retention::class ) )
			);
			add_action( 'zeg_cleanup', array( $c->get( \Zion\EmailGuard\Mail\DeliveryEngine::class ), 'recover' ), 5 );
			if ( defined( 'WP_CLI' ) && WP_CLI ) {
				\WP_CLI::add_command(
					'zion-email-guard audit-check',
					function () use ( $c ): void {
						$cursor = 0;
						do {
							$result = $c->get( Logger::class )->integrity( $cursor );
							if ( ! $result['valid'] || ( ! $result['complete'] && $result['cursor'] <= $cursor ) ) {
								\WP_CLI::error( 'Audit integrity failure.' );
							}
							$cursor = $result['cursor'];
						} while ( ! $result['complete'] );
						\WP_CLI::success( 'Signed audit chain valid. Legacy unsigned entries are outside this guarantee.' );
					}
				);
				\WP_CLI::add_command(
					'zion-email-guard rotate-recipients',
					function () use ( $c ): void {
						$count = $c->get( \Zion\EmailGuard\Audit\Recipients::class )->rotate();
						\WP_CLI::success( 'Re-encrypted recipients in bounded batch: ' . $count . '. Repeat until zero, retaining old keys.' );
					}
				);
			}
			if ( class_exists( 'WooCommerce' ) ) {
				$registry->register( new Checkout( $c->get( Guard::class ), $registration, $c->get( Configuration::class ), $identity, $c->get( Connection::class ) ), new BlocksGate( $c->get( Guard::class ), $c->get( Configuration::class ), $identity ), new JourneyTracking( $c->get( Journeys::class ), $c->get( SessionManager::class ), $c->get( Limiter::class ), $c->get( Configuration::class ) ), new JourneyDashboard( $c->get( Journeys::class ) ) );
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
		add_filter( 'wp_pre_insert_user_data', static fn( array $data, bool $update ): array => $update ? $data : array(), PHP_INT_MAX, 2 );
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

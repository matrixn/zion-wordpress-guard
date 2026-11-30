<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WooCommerce;

use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\OriginPolicy;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Settings\Configuration;

final class JourneyTracking implements Integration {
	public function __construct( private readonly Journeys $journeys, private readonly SessionManager $sessions, private readonly Limiter $limiter, private readonly Configuration $configuration ) {}

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'routes' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'zeg_checkout_code_sent', fn( string $session ) => $this->record( $session, 'code_sent' ) );
		add_action( 'zeg_checkout_verified', fn( string $session ) => $this->record( $session, 'verified' ) );
		add_action( 'woocommerce_checkout_order_processed', array( $this, 'submitted' ) );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( $this, 'submitted' ) );
	}

	public function routes(): void {
		register_rest_route(
			'zion-email-guard/v1',
			'/journey',
			array(
				'methods'             => 'POST',
				'permission_callback' => array( $this, 'permission' ),
				'callback'            => array( $this, 'observe' ),
			)
		);
	}

	public function permission( WP_REST_Request $request ): bool|WP_Error {
		try {
			return $this->configuration->journeys_enabled() && is_ssl() && OriginPolicy::allows( $request->get_header( 'origin' ) ) && $this->sessions->validate( $request->get_header( 'x-zeg-csrf' ) ) ? true : ErrorHandler::error();
		} catch ( Throwable $error ) {
			return ErrorHandler::report( $error );
		}
	}

	public function observe( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$params = $request->get_json_params();
			if ( strlen( $request->get_body() ) > 128 || ! is_array( $params ) || array_keys( $params ) !== array( 'stage' ) || ! in_array( $params['stage'], array( 'cart', 'checkout', 'email_entered', 'heartbeat' ), true ) ) {
				return ErrorHandler::error();
			}
			$session = $this->sessions->current();
			if ( ! $this->limiter->allow( 'journey:' . $session, 120, 600 ) ) {
				return ErrorHandler::error();
			}
			$this->journeys->record( $session, $params['stage'] );
			return new WP_REST_Response( array( 'recorded' => true ), 200, array( 'Cache-Control' => 'no-store, private' ) );
		} catch ( Throwable $error ) {
			return ErrorHandler::report( $error );
		}
	}

	public function submitted(): void {
		try {
			$this->record( $this->sessions->current(), 'submitted' );
		} catch ( Throwable $error ) {
			// Diagnostics must not change the outcome of an order already submitted.
			ErrorHandler::report( $error );
		}
	}

	private function record( string $session, string $stage ): void {
		if ( ! $this->configuration->journeys_enabled() ) {
			return;
		}
		try {
			$this->journeys->record( $session, $stage );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
		}
	}

	public function assets(): void {
		if ( ! $this->configuration->journeys_enabled() || ! ( is_cart() || ( is_checkout() && ! is_order_received_page() && ! is_wc_endpoint_url( 'order-pay' ) ) ) ) {
			return;
		}
		wp_enqueue_script( 'zeg-verification-client', plugins_url( 'assets/verification-client.js', ZION_EMAIL_GUARD_FILE ), array(), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_enqueue_script( 'zeg-journeys', plugins_url( 'assets/journeys.js', ZION_EMAIL_GUARD_FILE ), array( 'zeg-verification-client' ), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_add_inline_script(
			'zeg-journeys',
			'window.zionEmailGuardJourneys = ' . wp_json_encode(
				array(
					'endpoint' => rest_url( 'zion-email-guard/v1/' ),
					'stage'    => is_cart() ? 'cart' : 'checkout',
				),
				JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT
			) . ';',
			'before'
		);
	}
}

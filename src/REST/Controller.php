<?php
declare(strict_types=1);

namespace Zion\EmailGuard\REST;

use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\OriginPolicy;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Verification\VerificationService;

final class Controller implements Integration {
	public function __construct( private readonly SessionManager $sessions, private readonly VerificationService $verification, private readonly Limiter $limiter ) {}

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'routes' ) );
	}

	public function routes(): void {
		foreach ( array( 'session', 'challenge', 'verify', 'status' ) as $action ) {
			register_rest_route(
				'zion-email-guard/v1',
				'/' . $action,
				array(
					'methods'             => 'POST',
					'permission_callback' => array( $this, 'permission' ),
					'callback'            => fn( WP_REST_Request $request ) => $this->handle( $action, $request ),
				)
			);
		}
	}

	public function permission( WP_REST_Request $request ): bool|WP_Error {
		if ( ! is_ssl() || ! OriginPolicy::allows( $request->get_header( 'origin' ) ) ) {
			return ErrorHandler::error();
		}
		if ( str_ends_with( $request->get_route(), '/session' ) ) {
			return true;
		}
		try {
			return $this->sessions->validate( $request->get_header( 'x-zeg-csrf' ) ) ? true : ErrorHandler::error();
		} catch ( Throwable $error ) {
			return ErrorHandler::report( $error );
		}
	}

	public function handle( string $action, WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : 'unknown'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
			if ( 'session' === $action ) {
				if ( ! $this->limiter->allow( 'bootstrap:' . $ip, 30, 3600 ) ) {
					return ErrorHandler::error();
				}
				$this->sessions->current( true );
				$data = array( 'csrf' => $this->sessions->csrf() );
			} else {
				$params = $request->get_json_params();
				if ( ! is_array( $params ) || strlen( $request->get_body() ) > 2048 ) {
					return ErrorHandler::error();
				}
				foreach ( ( in_array( $action, array( 'challenge', 'status' ), true ) ? array( 'email', 'purpose' ) : array( 'flow', 'otp' ) ) as $key ) {
					if ( ! isset( $params[ $key ] ) || ! is_string( $params[ $key ] ) || strlen( $params[ $key ] ) > 254 ) {
						return ErrorHandler::error();
					}
				}
				if ( 'status' === $action ) {
					if ( ! $this->limiter->allow( 'status:' . $this->sessions->current(), 120, 600 ) ) {
						return ErrorHandler::error();
					}
					$data = array( 'verified' => $this->verification->authorize( $params['email'], $params['purpose'] ) );
				} elseif ( 'challenge' === $action ) {
					$data = array( 'flow' => $this->verification->issue( $params['email'], $params['purpose'], $ip ) );
				} else {
					if ( ! $this->verification->verify( $params['flow'], $params['otp'] ) ) {
						return ErrorHandler::error();
					}
					$data = array( 'verified' => true );
				}
			}
			return new WP_REST_Response( $data, 200, array( 'Cache-Control' => 'no-store, private' ) );
		} catch ( Throwable $error ) {
			return ErrorHandler::report( $error );
		}
	}
}

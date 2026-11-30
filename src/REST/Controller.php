<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\REST;

use InvalidArgumentException;
use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Integrations\Turnstile\Turnstile;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\OriginPolicy;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Sessions\SessionManager;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Verification\Email;
use Zion\EmailGuard\Verification\PublicFlows;
use Zion\EmailGuard\Verification\VerificationService;

final class Controller implements Integration {
	private const FIELDS = array(
		'session'      => array(),
		'request'      => array( 'email', 'purpose' ),
		'challenge'    => array( 'email', 'purpose' ),
		'verify'       => array( 'flow', 'otp' ),
		'resend'       => array( 'flow', 'email' ),
		'email'        => array( 'flow', 'email' ),
		'abandon'      => array( 'email', 'purpose' ),
		'verification' => array( 'flow' ),
		'status'       => array( 'email', 'purpose' ),
	);

	public function __construct(
		private readonly SessionManager $sessions,
		private readonly VerificationService $verification,
		private readonly Limiter $limiter,
		private readonly PublicFlows $flows,
		private readonly ClientIp $client_ip,
		private readonly Turnstile $turnstile,
		private readonly Logger $audit,
		private readonly Crypto $crypto,
		private readonly Configuration $configuration,
		private readonly ?\Zion\EmailGuard\Verification\CustomerIdentity $identity = null
	) {}

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'routes' ) );
		add_filter( 'rest_post_dispatch', array( $this, 'headers' ), PHP_INT_MAX, 3 );
		add_filter( 'rest_pre_dispatch', array( $this, 'preflight' ), 1, 3 );
	}

	public function routes(): void {
		foreach ( self::FIELDS as $action => $fields ) {
			$method = 'email' === $action ? 'PATCH' : ( 'verification' === $action ? 'DELETE' : 'POST' );
			register_rest_route(
				'zion-email-guard/v1',
				'/' . $action,
				array(
					'methods'             => $method,
					'args'                => $this->arguments( $fields, $action ),
					'permission_callback' => array( $this, 'permission' ),
					'callback'            => fn( WP_REST_Request $request ) => $this->handle( $action, $request ),
				),
				true
			);
		}
		register_rest_route(
			'zion-email-guard/v1',
			'/status',
			array(
				'methods'             => 'GET',
				'args'                => $this->arguments( array( 'flow' ), 'status' ),
				'permission_callback' => array( $this, 'permission' ),
				'callback'            => fn( WP_REST_Request $request ) => $this->handle( 'status', $request ),
			)
		);
	}

	private function arguments( array $fields, string $action ): array {
		$args = array();
		foreach ( $fields as $field ) {
			$args[ $field ] = array(
				'required'          => true,
				'type'              => 'string',
				'minLength'         => 1,
				'maxLength'         => 'email' === $field ? 254 : 64,
				'sanitize_callback' => static fn( mixed $value ): mixed => $value,
			);
			if ( 'purpose' === $field ) {
				$args[ $field ]['enum'] = array( 'registration', 'checkout' );
			} elseif ( 'flow' === $field || 'otp' === $field ) {
				$args[ $field ]['pattern'] = 'flow' === $field ? '^[a-f0-9]{64}$' : '^[0-9]{6,8}$';
			}
		}
		if ( in_array( $action, array( 'request', 'challenge', 'resend', 'email', 'verify' ), true ) ) {
			$args['turnstile_token'] = array(
				'type'              => 'string',
				'maxLength'         => 2048,
				'sanitize_callback' => static fn( mixed $value ): mixed => $value,
			);
		}
		return $args;
	}

	public function permission( WP_REST_Request $request ): bool|WP_Error {
		try {
			if ( ! is_ssl() ) {
				$this->decision( 'request_denied' );
				return $this->error( 'zeg_https_required', __( 'Secure HTTPS is required for email verification.', 'zion-email-guard' ), 503 );
			}
			if ( ! OriginPolicy::allows( $request->get_header( 'origin' ) ) ) {
				$this->decision( 'origin_denied' );
				return $this->error( 'zeg_origin_denied', __( 'This verification request is not allowed.', 'zion-email-guard' ), 403 );
			}
			if ( '/zion-email-guard/v1/session' === $request->get_route() ) {
				return true;
			}
			if ( ! $this->sessions->validate( $request->get_header( 'x-zeg-csrf' ) ) ) {
				$this->decision( 'csrf_denied' );
				return $this->error( 'zeg_session_required', __( 'Reload this page to establish a secure verification session.', 'zion-email-guard' ), 403 );
			}
			return true;
		} catch ( PublicFailure $error ) {
			return $this->error( 'zeg_session_required', __( 'Reload this page to establish a secure verification session.', 'zion-email-guard' ), 403 );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return $this->error( 'zeg_unavailable', __( 'Email verification is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
		}
	}

	public function handle( string $action, WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			$params = $this->parameters( $action, $request );
			$ip     = $this->client_ip->extract( $_SERVER );
			$ip_key = ClientIp::budget_key( $ip );
			$policy = $this->configuration->security();
			if ( 'session' === $action ) {
				$this->limiter->enforce( 'bootstrap:' . $ip_key, $policy['bootstrap_hour'], 3600 );
				$this->limiter->enforce( 'bootstrap-site', $policy['bootstrap_site_hour'], 3600 );
				$this->sessions->current( true );
				$this->audit->record( 'session_ready', $this->sessions->current() );
				return $this->success(
					'zeg_session_ready',
					array(
						'csrf'       => $this->sessions->csrf(),
						'expires_in' => $this->sessions->remaining(),
					)
				);
			}
			$session = $this->sessions->current();
			$this->limiter->enforce( 'public:' . $ip_key, $policy['public_ip_window'], 600 );
			$this->limiter->enforce( 'public-session:' . $session, $policy['public_session_window'], 600 );
			if ( 'status' === $action ) {
				$this->limiter->enforce( 'status:' . $session, $policy['status_session_window'], 600 );
				$verified = 'GET' === $request->get_method() ? $this->verification->flow_verified( $this->flows->resolve( $params['flow'] ) ) : ( ( 'checkout' === $params['purpose'] && $this->identity && $this->identity->trusts( get_current_user_id(), $params['email'] ) ) || $this->verification->authorize( $params['email'], $params['purpose'] ) );
				if ( 'GET' === $request->get_method() ) {
					$this->audit->record( $verified ? 'proof_authorized' : 'proof_denied', $session );
				}
				$data = array( 'verified' => $verified );
				if ( 'POST' === $request->get_method() && 'checkout' === $params['purpose'] && ! $verified && $this->identity && $this->identity->exempt( get_current_user_id(), $params['email'] ) ) {
					$data['exempt'] = true;
				}
				return $this->success( 'zeg_status', $data );
			}
			$flow = isset( $params['flow'] ) ? $this->flows->resolve( $params['flow'] ) : null;
			if ( 'verification' === $action ) {
				if ( false === $this->configuration->control()['public_cancel'] ) {
					throw new PublicFailure( 'zeg_cancellation_disabled', __( 'Verification cancellation is disabled by site policy.', 'zion-email-guard' ) );
				}
				$this->verification->cancel( $flow['id'], (int) $flow['generation'] );
				return $this->success( 'zeg_cancelled', array( 'verified' => false ) );
			}
			if ( 'abandon' === $action ) {
				$this->verification->abandon_email( $params['email'], $params['purpose'] );
				return $this->success( 'zeg_abandoned', array( 'verified' => false ) );
			}
			$purpose = $flow ? $flow['purpose'] : Email::purpose( $params['purpose'] );
			if ( ! $this->configuration->protected( $purpose ) ) {
				throw new PublicFailure( 'zeg_context_inactive', __( 'Verification is not enabled for this action.', 'zion-email-guard' ) );
			}
			$this->turnstile->enforce( $purpose, $session, $ip, $params['turnstile_token'] ?? '' );
			if ( 'verify' === $action ) {
				if ( ( $flow['lock_until'] && $flow['lock_until'] > gmdate( 'Y-m-d H:i:s' ) ) || (int) $flow['failed_attempts'] >= $this->configuration->security()['failures'] ) {
					throw new PublicFailure( 'zeg_attempt_limit', __( 'Too many invalid codes. Wait before starting a new verification.', 'zion-email-guard' ), 429, max( 1, (int) strtotime( ( $flow['lock_until'] ?? $flow['expires_at'] ) . ' UTC' ) - time() ) );
				}
				$this->limiter->enforce( 'verify-ip:' . $ip_key, $policy['verify_ip_window'], 600 );
				if ( ! $this->verification->verify( $flow['id'], $params['otp'], (int) $flow['generation'] ) ) {
					$this->limiter->allow( 'failed-ip:' . $ip_key, 100000, 3600 );
					$current = $this->flows->resolve( $params['flow'] );
					return $this->error( 'zeg_invalid_verification', __( 'The code is invalid, expired or unavailable. Request a new code if needed.', 'zion-email-guard' ), 403, 0, array( 'remaining_attempts' => max( 0, $policy['failures'] - (int) $current['failed_attempts'] ) ) );
				}
				if ( 'checkout' === $purpose && $this->identity && get_current_user_id() > 0 ) {
					$this->identity->remember_verified_hash( get_current_user_id(), $flow['email_hash'] );
				}
				return $this->success(
					'zeg_verified',
					array(
						'verified'   => true,
						'expires_in' => $this->configuration->control()['proof_lifetime'],
					)
				);
			}
			$generation_info = null;
			$id              = match ( $action ) {
				'resend' => $this->verification->resend( $flow, $params['email'], $ip, $generation_info ),
				'email' => $this->verification->change_email( $flow, $params['email'], $ip, $generation_info ),
				default => $this->verification->issue( $params['email'], $purpose, $ip, null, $generation_info ),
			};
			$handle = $this->flows->create( $id, $generation_info['generation'] );
			$issued = $this->flows->resolve( $handle );
			$expiry = (int) strtotime( $issued['expires_at'] . ' UTC' );
			return $this->success(
				'zeg_verification_requested',
				array(
					'flow'               => $handle,
					'expires_in'         => max( 0, $expiry - time() ),
					'server_time'        => time(),
					'expires_at'         => $expiry,
					'resend_at'          => $generation_info['resend_at'],
					'remaining_resends'  => max( 0, $policy['resends'] - (int) $issued['resends'] ),
					'remaining_attempts' => max( 0, $policy['failures'] - (int) $issued['failed_attempts'] ),
					'otp_length'         => $generation_info['otp_length'],
				),
				202
			);
		} catch ( PublicFailure $error ) {
			try {
				$this->decision( 429 === $error->status ? 'rate_limited' : 'request_denied' );
			} catch ( Throwable $storage_error ) {
				return $this->error( 'zeg_unavailable', __( 'Email verification is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
			}
			return $this->error( $error->error_code, $error->getMessage(), $error->status, $error->retry_after, $error->details );
		} catch ( InvalidArgumentException $error ) {
			try {
				$this->decision( 'payload_denied' );
			} catch ( Throwable $storage_error ) {
				return $this->error( 'zeg_unavailable', __( 'Email verification is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
			}
			return $this->error( 'zeg_invalid_request', __( 'Check the verification request fields and try again.', 'zion-email-guard' ), 400 );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return $this->error( 'zeg_unavailable', __( 'Email verification is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
		}
	}

	private function parameters( string $action, WP_REST_Request $request ): array {
		if ( ! isset( self::FIELDS[ $action ] ) || strlen( (string) $request->get_body() ) > 4096 ) {
			throw new PublicFailure( 'zeg_payload_too_large', __( 'The verification request is too large.', 'zion-email-guard' ), 413 );
		}
		$read   = 'GET' === $request->get_method();
		$fields = $read ? array( 'flow' ) : self::FIELDS[ $action ];
		$query  = $request->get_query_params();
		if ( isset( $query['rest_route'] ) ) {
			if ( ! is_string( $query['rest_route'] ) || '/' . trim( $query['rest_route'], '/' ) !== rtrim( $request->get_route(), '/' ) ) {
				throw new InvalidArgumentException( 'Invalid core route parameter.' );
			}
			unset( $query['rest_route'] );
		}
		$params = $read ? $query : $request->get_json_params();
		if ( ! is_array( $params ) || ( ! $read && ( ! $request->is_json_content_type() || ! str_starts_with( ltrim( (string) $request->get_body() ), '{' ) || $query ) ) || ( $read && '' !== (string) $request->get_body() ) ) {
			throw new InvalidArgumentException( 'JSON or query schema required.' );
		}
		$args = $this->arguments( $fields, $action );
		if ( array_diff( array_keys( $params ), array_keys( $args ) ) ) {
			throw new InvalidArgumentException( 'Unknown fields.' );
		}
		foreach ( $args as $key => $schema ) {
			if ( ! array_key_exists( $key, $params ) ) {
				if ( $schema['required'] ?? false ) {
					throw new InvalidArgumentException( 'Missing field.' );
				}
				continue;
			}
			if ( ! is_string( $params[ $key ] ) || is_wp_error( rest_validate_value_from_schema( $params[ $key ], $schema, $key ) ) ) {
				throw new InvalidArgumentException( 'Invalid field.' );
			}
		}
		return $params;
	}

	private function success( string $code, array $data, int $status = 200 ): WP_REST_Response {
		return new WP_REST_Response(
			array(
				'success' => true,
				'code'    => $code,
				'data'    => $data,
			),
			$status,
			array(
				'Cache-Control' => 'no-store, private, max-age=0',
				'Pragma'        => 'no-cache',
			)
		);
	}

	private function error( string $code, string $message, int $status, int $retry = 0, array $details = array() ): WP_Error {
		return new WP_Error(
			$code,
			$message,
			array_merge(
				$details,
				array(
					'status'      => $status,
					'retry_after' => $retry,
				)
			)
		);
	}

	public function headers( mixed $response, object $server, WP_REST_Request $request ): mixed {
		if ( ! str_starts_with( $request->get_route(), '/zion-email-guard/v1/' ) ) {
			return $response;
		}
		$response = rest_ensure_response( $response );
		if ( $response instanceof WP_REST_Response ) {
			$response->header( 'Cache-Control', 'no-store, private, max-age=0' );
			$response->header( 'Pragma', 'no-cache' );
			$response->header( 'Vary', 'Cookie, Origin' );
			$data = $response->get_data();
			if ( $response->get_status() >= 400 ) {
				try {
					$this->decision( 'request_denied' );
				} catch ( Throwable $error ) {
					ErrorHandler::report( $error );
					$response->set_status( 503 );
					$data = array(
						'code'    => 'zeg_unavailable',
						'message' => __( 'Email verification is temporarily unavailable. Please try again.', 'zion-email-guard' ),
						'data'    => array(
							'status'      => 503,
							'retry_after' => 30,
						),
					);
				}
				if ( ! is_array( $data ) || ! str_starts_with( (string) ( $data['code'] ?? '' ), 'zeg_' ) ) {
					$data = array(
						'code'    => 'zeg_invalid_request',
						'message' => __( 'This verification request could not be processed.', 'zion-email-guard' ),
						'data'    => array( 'status' => $response->get_status() ),
					);
				}
				$data['success'] = false;
				$response->set_data( $data );
			}
			$retry = is_array( $data ) ? (int) ( $data['data']['retry_after'] ?? 0 ) : 0;
			if ( $retry > 0 ) {
				$response->header( 'Retry-After', (string) $retry );
			}
			if ( 405 === $response->get_status() ) {
				$action = basename( $request->get_route() );
				$response->header( 'Allow', 'email' === $action ? 'PATCH, OPTIONS' : ( 'verification' === $action ? 'DELETE, OPTIONS' : ( 'status' === $action ? 'GET, POST, OPTIONS' : 'POST, OPTIONS' ) ) );
			}
		}
		return $response;
	}

	public function preflight( mixed $result, object $server, WP_REST_Request $request ): mixed {
		if ( ! str_starts_with( $request->get_route(), '/zion-email-guard/v1/' ) ) {
			return $result;
		}
		if ( strlen( (string) $request->get_body() ) > 4096 ) {
			return $this->error( 'zeg_payload_too_large', __( 'The verification request is too large.', 'zion-email-guard' ), 413 );
		}
		$action = substr( $request->get_route(), strlen( '/zion-email-guard/v1/' ) );
		if ( isset( self::FIELDS[ $action ] ) && 'OPTIONS' !== $request->get_method() ) {
			$allowed = 'email' === $action ? array( 'PATCH' ) : ( 'verification' === $action ? array( 'DELETE' ) : ( 'status' === $action ? array( 'POST', 'GET' ) : array( 'POST' ) ) );
			if ( ! in_array( $request->get_method(), $allowed, true ) ) {
				return $this->error( 'zeg_method_not_allowed', __( 'This HTTP method is not allowed.', 'zion-email-guard' ), 405 );
			}
		}
		return $result;
	}

	private function decision( string $event ): void {
		try {
			$subject = $this->sessions->current();
		} catch ( Throwable ) {
			$subject = $this->crypto->digest( 'public-audit', is_string( $_SERVER['REMOTE_ADDR'] ?? null ) ? $_SERVER['REMOTE_ADDR'] : 'unknown' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
		}
		$this->audit->record( $event, $subject );
	}
}

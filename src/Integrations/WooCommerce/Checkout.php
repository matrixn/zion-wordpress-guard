<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WooCommerce;

use WP_Error;
use WP_REST_Request;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Security\Guard;

final class Checkout implements Integration {
	private ?string $checkout_email = null;

	public function __construct( private readonly Guard $guard ) {}

	public function register(): void {
		add_filter( 'woocommerce_registration_errors', array( $this, 'registration' ), PHP_INT_MAX, 3 );
		add_action( 'woocommerce_after_checkout_validation', array( $this, 'classic' ), PHP_INT_MAX, 2 );
		// This filter also runs for REST batch subrequests, before checkout callbacks create drafts.
		add_filter( 'rest_request_before_callbacks', array( $this, 'store_api' ), PHP_INT_MAX, 3 );
	}

	public function registration( WP_Error $errors, string $username, string $email ): WP_Error {
		$purpose = strtolower( trim( $email ) ) === $this->checkout_email ? 'checkout' : 'registration';
		if ( ! $errors->has_errors() && ! $this->guard->allows( $email, $purpose, 'registration' === $purpose ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
		}
		return $errors;
	}

	public function classic( array $data, WP_Error $errors ): void {
		$email = isset( $data['billing_email'] ) && is_string( $data['billing_email'] ) ? $data['billing_email'] : '';
		if ( ! $this->guard->allows( $email, 'checkout' ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
		} else {
			$this->checkout_email = strtolower( trim( $email ) );
		}
	}

	public function store_api( mixed $response, array $handler, WP_REST_Request $request ): mixed {
		if ( ! preg_match( '#^/wc/store/v[0-9]+/checkout(?:/|$)#i', $request->get_route() ) || 'OPTIONS' === $request->get_method() ) {
			return $response;
		}
		$billing = $request->get_param( 'billing_address' );
		$email   = is_array( $billing ) && isset( $billing['email'] ) && is_string( $billing['email'] ) ? $billing['email'] : '';
		// GET cannot supply a billing payload; require the existing WooCommerce customer billing email.
		if ( ! is_array( $billing ) && function_exists( 'WC' ) && WC()->customer ) {
			$email = WC()->customer->get_billing_email();
		}
		if ( ! $this->guard->allows( $email, 'checkout' ) ) {
			return ErrorHandler::error();
		}
		$this->checkout_email = strtolower( trim( $email ) );
		return $response;
	}
}

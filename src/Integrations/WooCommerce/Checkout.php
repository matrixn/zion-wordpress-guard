<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WooCommerce;

use Automattic\WooCommerce\StoreApi\Exceptions\RouteException;
use WP_Error;
use WP_REST_Request;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Integrations\WordPress\Registration;
use Zion\EmailGuard\Security\Guard;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Verification\CustomerIdentity;
use Zion\EmailGuard\Verification\Email;

final class Checkout implements Integration {
	private ?string $checkout_email          = null;
	private string $cart                     = '';
	private string $submission               = '';
	private ?WP_REST_Request $active_request = null;

	public function __construct(
		private readonly Guard $guard,
		private readonly ?Registration $accounts = null,
		private readonly Configuration $configuration = new Configuration(),
		private readonly ?CustomerIdentity $identity = null,
		private readonly ?Connection $connection = null
	) {}

	public function register(): void {
		add_action( 'before_woocommerce_init', array( $this, 'declare_hpos' ) );
		add_filter( 'woocommerce_registration_errors', array( $this, 'registration' ), PHP_INT_MAX, 3 );
		add_action( 'woocommerce_after_checkout_validation', array( $this, 'classic' ), PHP_INT_MAX, 2 );
		add_action( 'woocommerce_checkout_create_order', array( $this, 'classic_order' ), PHP_INT_MAX );
		add_action( 'woocommerce_checkout_order_processed', array( $this, 'classic_payment' ), PHP_INT_MAX, 3 );
		add_filter( 'rest_request_before_callbacks', array( $this, 'store_api' ), PHP_INT_MAX, 3 );
		add_filter( 'rest_request_after_callbacks', array( $this, 'clear_store_context' ), 0, 3 );
		add_action( 'woocommerce_store_api_checkout_update_customer_from_request', array( $this, 'store_customer' ), PHP_INT_MAX, 2 );
		add_action( 'woocommerce_store_api_checkout_update_order_from_request', array( $this, 'store_order' ), PHP_INT_MAX, 2 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( $this, 'store_payment' ), PHP_INT_MAX );
		add_action( 'woocommerce_before_order_object_save', array( $this, 'before_draft_save' ), PHP_INT_MAX );
	}

	public function declare_hpos(): void {
		if ( $this->configuration->supports_blocks() && class_exists( \Automattic\WooCommerce\Utilities\FeaturesUtil::class ) ) {
			\Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'custom_order_tables', ZION_EMAIL_GUARD_FILE, true );
		}
	}

	public static function normalize( mixed $email ): string {
		try {
			return is_string( $email ) ? Email::normalize( $email ) : '';
		} catch ( \InvalidArgumentException ) {
			return '';
		}
	}

	public static function cart_context(): string {
		return function_exists( 'WC' ) && WC()->session ? (string) WC()->session->get_customer_id() : '';
	}

	private function accepts( string $email, string $cart, string $submission = '', bool $claim = false ): bool {
		if ( ! Guard::same_origin() || '' === $email ) {
			return false;
		}
		if ( $this->identity && $this->identity->trusts( get_current_user_id(), $email ) ) {
			return ! $claim || $this->guard->record_remembered_checkout( $email );
		}
		if ( $this->identity && $this->identity->exempt( get_current_user_id(), $email ) ) {
			return ! $claim || $this->guard->provisioning_allowed( 'checkout' );
		}
		return $this->guard->allows( $email, 'checkout', false, $cart, false, $submission, $claim );
	}

	private function context( ?string $email, string $cart = '', string $submission = '' ): void {
		$this->checkout_email = $email;
		$this->cart           = $cart;
		$this->submission     = $submission;
		$this->accounts?->checkout_context( $email, $cart, $submission );
	}

	public function registration( WP_Error $errors, string $username, string $email ): WP_Error {
		if ( null === $this->checkout_email && ! $this->configuration->protected( 'registration' ) ) {
			return $errors;
		}
		$email   = self::normalize( $email );
		$allowed = null !== $this->checkout_email
			? $email === $this->checkout_email && $this->guard->allows( $email, 'checkout', false, $this->cart, false, $this->submission )
			: $this->guard->allows( $email, 'registration' );
		if ( ! $errors->has_errors() && ! $allowed ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
		}
		return $errors;
	}

	public function classic( array $data, WP_Error $errors ): void {
		$this->context( null );
		if ( ! $this->configuration->protected( 'checkout' ) || $errors->has_errors() ) {
			return;
		}
		$email = self::normalize( $data['billing_email'] ?? '' );
		$cart  = self::cart_context();
		if ( ! $this->accepts( $email, $cart ) || ! $this->claim_checkout_request( $cart ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
			return;
		}
		$submission = '' !== $cart ? bin2hex( random_bytes( 32 ) ) : '';
		if ( '' !== $submission && ! $this->accepts( $email, $cart, $submission, true ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
			return;
		}
		$this->context( $email, $cart, $submission );
	}

	private function claim_checkout_request( string $cart ): bool {
		if ( ! $this->connection ) {
			return true;
		}
		if ( '' === $cart ) {
			return false;
		}
		$db  = $this->connection->db;
		$key = 'zeg_co_' . substr( hash( 'sha256', $db->prefix . '|' . $cart ), 0, 48 );
		if ( '1' !== (string) $db->get_var( $db->prepare( 'SELECT GET_LOCK(%s,0)', $key ) ) ) {
			return false;
		}
		add_action(
			'shutdown',
			static function () use ( $db, $key ): void {
				$db->get_var( $db->prepare( 'SELECT RELEASE_LOCK(%s)', $key ) );
			},
			PHP_INT_MAX
		);
		return true;
	}

	public function classic_order( \WC_Order $order ): void {
		if ( ! $this->configuration->protected( 'checkout' ) && null === $this->checkout_email ) {
			return;
		}
		if ( null === $this->checkout_email || self::normalize( $order->get_billing_email() ) !== $this->checkout_email || ! $this->accepts( $this->checkout_email, $this->cart, $this->submission ) ) {
			throw new \RuntimeException( esc_html( ErrorHandler::error()->get_error_message() ) );
		}
	}

	public function classic_payment( int $order_id, array $data, \WC_Order $order ): void {
		$this->classic_order( $order );
		if ( null !== $this->checkout_email ) {
			$this->guard->associate( $this->checkout_email, 'checkout', (int) $order->get_customer_id(), $order_id, $this->submission );
		}
	}

	public function store_api( mixed $response, array $handler, WP_REST_Request $request ): mixed {
		if ( is_wp_error( $response ) || 'OPTIONS' === $request->get_method()
			|| ! preg_match( '#^/wc/store/v[0-9]+/checkout(?:/([0-9]+))?/?$#iD', $request->get_route(), $match ) ) {
			return $response;
		}
		if ( isset( $match[1] ) ) {
			$order = wc_get_order( (int) $match[1] );
			// WooCommerce retains its order key/customer permission checks for existing orders.
			return $order instanceof \WC_Order && ! $order->has_status( array( 'checkout-draft', 'draft', 'auto-draft' ) ) ? $response : ErrorHandler::error();
		}
		if ( ! $this->configuration->protected( 'checkout' ) ) {
			return $response;
		}
		if ( ! $this->configuration->supports_blocks() ) {
			return ErrorHandler::error();
		}
		$method = $request->get_method();
		if ( ! $this->configuration->strict_checkout() && 'POST' !== $method ) {
			return $response;
		}
		if ( '' !== (string) $request->get_header( 'Cart-Token' ) || ! empty( $_SERVER['HTTP_CART_TOKEN'] ) ) {
			return ErrorHandler::error();
		}
		if ( ! WC()->customer && did_action( 'woocommerce_init' ) ) {
			wc_load_cart();
		}
		$cart    = self::cart_context();
		$billing = $request->get_param( 'billing_address' );
		$email   = self::normalize(
			in_array( $method, array( 'GET', 'HEAD' ), true ) || ! is_array( $billing ) || ! array_key_exists( 'email', $billing )
			? ( WC()->customer ? WC()->customer->get_billing_email() : '' )
			: $billing['email']
		);
		if ( '' === $cart || ! $this->accepts( $email, $cart ) ) {
			return ErrorHandler::error();
		}
		$submission = 'POST' === $method ? bin2hex( random_bytes( 32 ) ) : '';
		if ( '' !== $submission && ( ! $this->claim_checkout_request( $cart ) || ! $this->accepts( $email, $cart, $submission, true ) ) ) {
			return ErrorHandler::error();
		}
		$this->active_request = $request;
		$this->context( $email, $cart, $submission );
		return $response;
	}

	public function before_draft_save( \WC_Order $order ): void {
		if ( $this->active_request && 'store-api' === $order->get_created_via() && $this->configuration->strict_checkout() ) {
			$this->assert_store_email( $order->get_billing_email() );
		}
	}

	public function clear_store_context( mixed $response, array $handler, WP_REST_Request $request ): mixed {
		if ( $request === $this->active_request ) {
			$this->active_request = null;
			$this->context( null );
		}
		return $response;
	}

	public function store_customer( \WC_Customer $customer, WP_REST_Request $request ): void {
		if ( $request === $this->active_request ) {
			$this->assert_store_email( $customer->get_billing_email() );
		}
	}

	public function store_order( \WC_Order $order, WP_REST_Request $request ): void {
		if ( $request === $this->active_request ) {
			$this->assert_store_email( $order->get_billing_email() );
		}
	}

	public function store_payment( \WC_Order $order ): void {
		if ( $this->active_request ) {
			$this->assert_store_email( $order->get_billing_email() );
			$this->guard->associate( $order->get_billing_email(), 'checkout', (int) $order->get_customer_id(), (int) $order->get_id(), $this->submission );
		}
	}

	private function assert_store_email( string $email ): void {
		if ( null === $this->checkout_email || self::normalize( $email ) !== $this->checkout_email || ! $this->accepts( $this->checkout_email, $this->cart, $this->submission ) ) {
			throw new RouteException( 'zeg_verification_required', esc_html( ErrorHandler::error()->get_error_message() ), 403 );
		}
	}
}

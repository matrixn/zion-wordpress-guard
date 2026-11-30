<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WooCommerce;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Security\Guard;

/** Stops Checkout's PHP render callback as well as its browser initialization until verification. */
final class BlocksGate implements Integration {
	public function __construct( private readonly Guard $guard, private readonly \Zion\EmailGuard\Settings\Configuration $configuration = new \Zion\EmailGuard\Settings\Configuration(), private readonly ?\Zion\EmailGuard\Verification\CustomerIdentity $identity = null ) {}

	public function register(): void {
		// Run after core's pre-render filters, which may otherwise replace an earlier short-circuit.
		add_filter( 'pre_render_block', array( $this, 'before_render' ), PHP_INT_MAX, 2 );
		add_action( 'wp', array( $this, 'prepare_checkout' ), 1 );
		add_action( 'woocommerce_blocks_checkout_block_registration', array( $this, 'register_blocks' ) );
		add_action( 'wp_enqueue_scripts', array( $this, 'classic_assets' ), 30 );
		add_action( 'woocommerce_after_checkout_billing_form', array( $this, 'classic_recovery' ) );
	}

	public function classic_recovery(): void {
		if ( $this->configuration->protected( 'checkout' ) ) {
			echo $this->recovery(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Recovery text escaped by renderer.
		}
	}

	private function recovery(): string {
		return '<p class="zeg-recovery">' . esc_html__( 'Email verification needs JavaScript. Enable it and reload this page. If the problem continues, contact the store.', 'zion-email-guard' ) . '</p>';
	}

	public function classic_assets(): void {
		if ( $this->configuration->protected( 'checkout' ) && is_checkout() && ! is_order_received_page() && ! is_wc_endpoint_url( 'order-pay' ) && ! has_block( 'woocommerce/checkout', get_post() ) ) {
			$this->assets( false, true );
		}
	}

	public function prepare_checkout(): void {
		if ( function_exists( 'is_checkout' ) && is_checkout() && ! is_order_received_page() ) {
			if ( ! defined( 'DONOTCACHEPAGE' ) ) {
				define( 'DONOTCACHEPAGE', true );
			}
			nocache_headers();
			if ( WC()->session && method_exists( WC()->session, 'set_customer_session_cookie' ) && ! headers_sent() ) {
				WC()->session->set_customer_session_cookie( true );
			}
		}
	}

	public function register_blocks( object $registry ): void {
		if ( $this->configuration->protected( 'checkout' ) ) {
			$registry->register( new BlocksIntegration( $this ) );
		}
	}

	public function before_render( ?string $content, array $block ): ?string {
		if ( ! $this->configuration->protected( 'checkout' ) ) {
			return $content;
		}
		if ( ! is_admin() && in_array( $block['blockName'] ?? '', array( 'woocommerce/checkout-express-payment-block', 'woocommerce/cart-express-payment-block' ), true ) ) {
			return '';
		}
		if ( 'woocommerce/checkout' !== ( $block['blockName'] ?? '' ) || is_admin() || ( function_exists( 'is_order_received_page' ) && is_order_received_page() ) ) {
			return $content;
		}
		if ( ! $this->configuration->supports_blocks() ) {
			$this->assets( false, true );
			return do_shortcode( '[woocommerce_checkout]' );
		}
		if ( ! $this->configuration->strict_checkout() || '' !== $this->verified_email() ) {
			return $content;
		}
		$this->assets( false );
		return '<div class="zeg-blocks-gate" role="region" aria-label="' . esc_attr__( 'Email verification', 'zion-email-guard' ) . '">' . $this->recovery() . '</div>';
	}

	public function verified_email(): string {
		$email = function_exists( 'WC' ) && WC()->customer ? WC()->customer->get_billing_email() : '';
		$email = Checkout::normalize( $email );
		$cart  = Checkout::cart_context();
		return '' !== $email && '' !== $cart && ( ( $this->identity && ( $this->identity->trusts( get_current_user_id(), $email ) || $this->identity->exempt( get_current_user_id(), $email ) ) ) || $this->guard->allows( $email, 'checkout', false, $cart ) ) ? $email : '';
	}

	public function assets( bool $native, bool $classic = false ): void {
		wp_enqueue_style( 'zeg-verification-ui' );
		$dependencies = array( 'zeg-verification-ui' );
		if ( $native ) {
			$dependencies = array_merge( $dependencies, array( 'wp-data', 'wc-blocks-checkout', 'wc-blocks-data-store' ) );
		}
		wp_register_script( 'zeg-checkout-blocks', plugins_url( 'assets/checkout-blocks.js', ZION_EMAIL_GUARD_FILE ), $dependencies, ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_add_inline_script( 'zeg-checkout-blocks', 'window.zionEmailGuardBlocks = ' . wp_json_encode( array_merge( $this->data( $native ), array( 'classic' => $classic ) ), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) . ';', 'before' );
		wp_set_script_translations( 'zeg-checkout-blocks', 'zion-email-guard', dirname( ZION_EMAIL_GUARD_FILE ) . '/languages' );
		if ( ! $native ) {
			wp_enqueue_script( 'zeg-checkout-blocks' );
		}
	}

	public function data( bool $native ): array {
		return array(
			'endpoint'         => rest_url( 'zion-email-guard/v1/' ),
			'customerEndpoint' => rest_url( 'wc/store/v1/cart/update-customer' ),
			'storeNonce'       => wp_create_nonce( 'wc_store_api' ),
			'restNonce'        => wp_create_nonce( 'wp_rest' ),
			'initialEmail'     => function_exists( 'WC' ) && WC()->customer ? WC()->customer->get_billing_email() : '',
			'native'           => $native,
			'locale'           => determine_locale(),
			'ui'               => $this->configuration->presentation(),
		);
	}
}

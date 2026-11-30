<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Frontend;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Settings\Configuration;

final class Widget implements Integration {
	public function __construct( private readonly Configuration $configuration = new Configuration() ) {}

	public function register(): void {
		add_shortcode( 'zion_email_guard', array( $this, 'shortcode' ) );
		add_action( 'register_form', array( $this, 'registration' ) );
		add_action( 'woocommerce_register_form', array( $this, 'registration' ) );
		add_action( 'login_form_register', static fn() => wp_enqueue_style( 'zeg-verification-ui' ) );
	}

	public function registration(): void {
		echo $this->shortcode( array( 'purpose' => 'registration' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped by renderer.
	}

	public function checkout(): void {
		echo $this->shortcode( array( 'purpose' => 'checkout' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped by renderer.
	}

	public function shortcode( array|string $attributes = array() ): string {
		$attributes = shortcode_atts( array( 'purpose' => 'registration' ), $attributes );
		$purpose    = 'checkout' === $attributes['purpose'] ? 'checkout' : 'registration';
		if ( ! $this->configuration->protected( $purpose ) ) {
			return '';
		}
		wp_enqueue_style( 'zeg-verification-ui' );
		wp_enqueue_script( 'zion-email-guard', plugins_url( 'assets/verification.js', ZION_EMAIL_GUARD_FILE ), array( 'zeg-verification-ui' ), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		$endpoint = rest_url( 'zion-email-guard/v1/' );
		$settings = (string) wp_json_encode( $this->configuration->presentation() );
		ob_start();
		require dirname( __DIR__, 2 ) . '/templates/verification.php';
		return (string) ob_get_clean();
	}
}

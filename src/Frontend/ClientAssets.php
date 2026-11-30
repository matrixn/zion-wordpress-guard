<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Frontend;

use Zion\EmailGuard\Contracts\Integration;

final class ClientAssets implements Integration {
	public function register(): void {
		add_action( 'init', array( $this, 'scripts' ), 1 );
	}

	public function scripts(): void {
		wp_register_script( 'zeg-turnstile-client', plugins_url( 'assets/turnstile.js', ZION_EMAIL_GUARD_FILE ), array(), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_register_script( 'zeg-verification-client', plugins_url( 'assets/verification-client.js', ZION_EMAIL_GUARD_FILE ), array( 'zeg-turnstile-client' ), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_register_script( 'zeg-verification-ui', plugins_url( 'assets/verification-ui.js', ZION_EMAIL_GUARD_FILE ), array( 'zeg-verification-client', 'wp-i18n' ), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		wp_set_script_translations( 'zeg-verification-ui', 'zion-email-guard', dirname( ZION_EMAIL_GUARD_FILE ) . '/languages' );
		wp_register_style( 'zeg-verification-ui', plugins_url( 'assets/checkout-blocks.css', ZION_EMAIL_GUARD_FILE ), array(), ZION_EMAIL_GUARD_ASSET_VERSION );
	}
}

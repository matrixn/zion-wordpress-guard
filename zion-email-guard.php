<?php
/**
 * Plugin Name: Zion Email Guard
 * Description: Verify first. Trust by design. Email ownership verification for WordPress and WooCommerce.
 * Version: 0.3.0
 * Requires PHP: 8.2
 * Author: Zion3D
 * Author URI: https://zion3d.ro
 * License: GPL-2.0-or-later
 * Text Domain: zion-email-guard
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'ZION_EMAIL_GUARD_VERSION', '0.3.0' );
define( 'ZION_EMAIL_GUARD_ASSET_VERSION', '0.3.0-public-api' );
define( 'ZION_EMAIL_GUARD_FILE', __FILE__ );

// A small PSR-4 fallback makes the distributed plugin independent of Composer installation.
spl_autoload_register(
	static function ( string $class_name ): void {
		$prefix = 'Zion\\EmailGuard\\';
		if ( str_starts_with( $class_name, $prefix ) ) {
			$file = __DIR__ . '/src/' . str_replace( '\\', '/', substr( $class_name, strlen( $prefix ) ) ) . '.php';
			if ( is_file( $file ) ) {
				require_once $file;
			}
		}
	}
);

register_activation_hook( __FILE__, array( Zion\EmailGuard\Core\Lifecycle::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( Zion\EmailGuard\Core\Lifecycle::class, 'deactivate' ) );
add_action(
	'before_woocommerce_init',
	static function (): void {
		if ( class_exists( Automattic\WooCommerce\Utilities\FeaturesUtil::class ) ) {
			Automattic\WooCommerce\Utilities\FeaturesUtil::declare_compatibility( 'cart_checkout_blocks', ZION_EMAIL_GUARD_FILE, true );
		}
	}
);
add_action( 'plugins_loaded', array( Zion\EmailGuard\Core\Plugin::class, 'boot' ) );

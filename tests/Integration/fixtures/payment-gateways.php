<?php
/** Register test gateway IDs before WooCommerce snapshots the Store API schema. */
declare(strict_types=1);

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	exit;
}

WP_CLI::add_wp_hook(
	'woocommerce_payment_gateways',
	static function ( array $gateways ): array {
		if ( home_url() !== 'https://zeg.test' ) {
			throw new RuntimeException( 'Disposable test site only.' );
		}
		foreach ( array( 'card', 'express' ) as $method ) {
			$gateways[] = new class( $method ) extends WC_Payment_Gateway {
				public function __construct( string $method ) {
					$this->id      = 'zeg_sandbox_' . $method;
					$this->title   = 'Isolated ' . $method . ' fixture';
					$this->enabled = 'yes';
				}
			};
		}
		return $gateways;
	}
);

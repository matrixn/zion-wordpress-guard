<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WooCommerce;

use Automattic\WooCommerce\Blocks\Integrations\IntegrationInterface;

/** Loaded only by WooCommerce's Checkout Blocks integration registry. */
final class BlocksIntegration implements IntegrationInterface {
	public function __construct( private readonly BlocksGate $gate ) {}

	public function get_name(): string {
		return 'zion-email-guard';
	}

	public function initialize(): void {
		$this->gate->assets( true );
	}

	public function get_script_handles(): array {
		return array( 'zeg-checkout-blocks' );
	}

	public function get_editor_script_handles(): array {
		return array();
	}

	public function get_script_data(): array {
		return array( 'version' => ZION_EMAIL_GUARD_VERSION );
	}
}

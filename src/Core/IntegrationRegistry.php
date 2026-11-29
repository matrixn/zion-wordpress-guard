<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Zion\EmailGuard\Contracts\Integration;

final class IntegrationRegistry {
	public function register( Integration ...$integrations ): void {
		foreach ( $integrations as $integration ) {
			$integration->register();
		}
	}
}

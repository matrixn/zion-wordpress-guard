<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Settings;

final class Configuration {
	public function retention_days(): int {
		return max( 1, min( 90, (int) get_option( 'zeg_retention_days', 30 ) ) );
	}

	public function strict_checkout(): bool {
		// Mandatory in the foundation; a weaker mode must not be enabled accidentally.
		return true;
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\CLI;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\HealthCheck;
use Zion\EmailGuard\Privacy\Retention;

final class Commands implements Integration {
	public function __construct( private readonly HealthCheck $health, private readonly Retention $retention ) {}

	public function register(): void {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::add_command(
				'zion-email-guard health',
				function (): void {
					\WP_CLI::line( (string) wp_json_encode( $this->health->inspect() ) );
				}
			);
			\WP_CLI::add_command( 'zion-email-guard cleanup', array( $this->retention, 'cleanup' ) );
		}
	}
}

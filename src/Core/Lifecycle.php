<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Throwable;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Database\Migrations;

final class Lifecycle {
	public static function activate( bool $network_wide = false ): void {
		if ( $network_wide || is_multisite() ) {
			wp_die( esc_html__( 'Multisite activation is not supported in this foundation release.', 'zion-email-guard' ) );
		}
		global $wpdb;
		try {
			( new Migrations( new Connection( $wpdb ) ) )->migrate();
			if ( ! wp_next_scheduled( 'zeg_cleanup' ) && ! wp_schedule_event( time() + 60, 'hourly', 'zeg_cleanup' ) ) {
				throw new \RuntimeException( 'Cleanup scheduling failed.' );
			}
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			wp_die( esc_html__( 'Zion Email Guard could not initialize security storage. Check database permissions and InnoDB support.', 'zion-email-guard' ) );
		}
	}

	public static function deactivate(): void {
		wp_clear_scheduled_hook( 'zeg_cleanup' );
	}
}

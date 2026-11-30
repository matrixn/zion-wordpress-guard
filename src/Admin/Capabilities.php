<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

final class Capabilities {
	public const ACCESS   = 'zeg_access_control_center';
	public const SETTINGS = 'zeg_manage_settings';
	public const LOGS     = 'zeg_view_logs';
	public const REVEAL   = 'zeg_disclose_recipients';
	public const EXPORT   = 'zeg_export_data';
	public const SECURITY = 'zeg_manage_security';
	public const ALL      = array( self::ACCESS, self::SETTINGS, self::LOGS, self::REVEAL, self::EXPORT, self::SECURITY );

	public static function install(): void {
		$role = get_role( 'administrator' );
		if ( $role && ! get_option( 'zeg_capabilities_installed' ) ) {
			foreach ( self::ALL as $capability ) {
				$role->add_cap( $capability );
			}
			add_option( 'zeg_capabilities_installed', true, '', false );
		}
	}

	public static function permits( string $capability ): bool {
		return current_user_can( self::ACCESS ) && current_user_can( $capability );
	}
}

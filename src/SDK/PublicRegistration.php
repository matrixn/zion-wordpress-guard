<?php
declare(strict_types=1);

namespace Zion\EmailGuard\SDK;

use WP_Error;

final class PublicRegistration {
	private static bool $active = false;

	/** Call after verifying the registration purpose, and after your own CSRF checks. */
	public static function create( string $login, string $email, #[\SensitiveParameter] string $password ): int|WP_Error {
		if ( self::$active || ! did_action( 'zeg_registration_ready' ) ) {
			return new WP_Error( 'zeg_unavailable', __( 'Verification is unavailable.', 'zion-email-guard' ) );
		}
		self::$active = true;
		try {
			return wp_insert_user(
				wp_slash(
					array(
						'user_login' => $login,
						'user_email' => $email,
						'user_pass'  => $password,
						'role'       => 'subscriber',
					)
				)
			);
		} finally {
			self::$active = false;
		}
	}

	public static function active(): bool {
		return self::$active;
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Throwable;
use WP_Error;

final class ErrorHandler {
	public static function error(): WP_Error {
		return new WP_Error( 'zeg_verification_required', __( 'Verify your email with Zion Email Guard before continuing.', 'zion-email-guard' ), array( 'status' => 403 ) );
	}

	public static function report( Throwable $error ): WP_Error {
		// Deliberately omit exception message/trace: mail plugins can include secrets in exceptions.
		if ( ( defined( 'WP_DEBUG' ) && WP_DEBUG ) || ( new \Zion\EmailGuard\Settings\Configuration() )->control()['debug'] ) {
			error_log( 'Zion Email Guard: protected operation failed (' . get_class( $error ) . ').' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		}
		return self::error();
	}
}

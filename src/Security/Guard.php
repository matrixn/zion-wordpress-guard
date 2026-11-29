<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

use Throwable;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Verification\VerificationService;

final class Guard {
	public function __construct( private readonly VerificationService $verification ) {}

	public function allows( string $email, string $purpose, bool $consume = false ): bool {
		try {
			if ( isset( $_SERVER['HTTP_ORIGIN'] ) && ( ! is_string( $_SERVER['HTTP_ORIGIN'] ) || ! OriginPolicy::allows( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) ) ) ) {
				return false;
			}
			return $this->verification->authorize( $email, $purpose, $consume );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return false;
		}
	}
}

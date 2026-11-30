<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

use Throwable;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Verification\VerificationService;

final class Guard {
	public function __construct( private readonly VerificationService $verification ) {}

	public function provisioning_allowed( string $purpose = 'registration' ): bool {
		try {
			$this->verification->record_provisioning( $purpose );
			return true;
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return false;
		}
	}

	public function associate( string $email, string $purpose, int $user_id, int $order_id, string $submission ): void {
		try {
			$this->verification->associate( $email, $purpose, $user_id, $order_id, $submission );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
		}
	}

	public function record_remembered_checkout( string $email ): bool {
		try {
			$this->verification->record_remembered_checkout( $email );
			return true;
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return false;
		}
	}

	public static function same_origin(): bool {
		return ! isset( $_SERVER['HTTP_ORIGIN'] ) || ( is_string( $_SERVER['HTTP_ORIGIN'] ) && OriginPolicy::allows( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ORIGIN'] ) ) ) );
	}

	public function allows( string $email, string $purpose, bool $consume = false, string $cart = '', bool $claim_account = false, string $submission = '', bool $claim_submission = false ): bool {
		try {
			if ( ! self::same_origin() ) {
				$this->verification->rejected( $purpose, 'origin' );
				return false;
			}
			return $this->verification->authorize( $email, $purpose, $consume, $cart, $claim_account, $submission, $claim_submission );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			try {
				$this->verification->rejected( $purpose, 'invalid' );
			} catch ( Throwable $audit_error ) {
				ErrorHandler::report( $audit_error );
			}
			return false;
		}
	}
}

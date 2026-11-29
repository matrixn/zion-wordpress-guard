<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WordPress;

use WP_Error;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Security\Guard;

final class Registration implements Integration {
	public function __construct( private readonly Guard $guard ) {}

	public function register(): void {
		add_filter( 'registration_errors', array( $this, 'validate' ), PHP_INT_MAX, 3 );
	}

	public function validate( WP_Error $errors, string $username, string $email ): WP_Error {
		if ( ! $errors->has_errors() && ! $this->guard->allows( $email, 'registration', true ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
		}
		return $errors;
	}
}

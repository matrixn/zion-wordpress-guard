<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Verification;

use InvalidArgumentException;

final class Email {
	public static function normalize( string $email ): string {
		$email = strtolower( trim( $email ) );
		if ( strlen( $email ) > 254 || ! filter_var( $email, FILTER_VALIDATE_EMAIL ) ) {
			throw new InvalidArgumentException( 'Invalid email address.' );
		}
		return $email;
	}

	public static function purpose( string $purpose ): string {
		if ( ! in_array( $purpose, array( 'registration', 'checkout' ), true ) ) {
			throw new InvalidArgumentException( 'Invalid verification purpose.' );
		}
		return $purpose;
	}
}

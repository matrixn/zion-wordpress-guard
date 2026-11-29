<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

use InvalidArgumentException;

final class Crypto {
	public function __construct( private readonly string $key ) {
		if ( strlen( $key ) < 32 ) {
			throw new InvalidArgumentException( 'A strong server key is required.' );
		}
	}

	public function digest( string $purpose, string $value ): string {
		return hash_hmac( 'sha256', $purpose . "\0" . $value, $this->key );
	}

	public function token(): string {
		return bin2hex( random_bytes( 32 ) );
	}

	public function otp(): string {
		return sprintf( '%06d', random_int( 0, 999999 ) );
	}

	public function matches( string $digest, string $purpose, string $value ): bool {
		return hash_equals( $digest, $this->digest( $purpose, $value ) );
	}
}

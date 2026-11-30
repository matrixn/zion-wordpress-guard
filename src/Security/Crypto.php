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

	public function seal( string $secret ): string {
		$iv     = random_bytes( 12 );
		$tag    = '';
		$cipher = openssl_encrypt( $secret, 'aes-256-gcm', hex2bin( $this->digest( 'secret-key', '' ) ), OPENSSL_RAW_DATA, $iv, $tag, 'zion-email-guard', 16 );
		if ( false === $cipher ) {
			throw new \RuntimeException( 'Secret encryption unavailable.' );
		}
		return bin2hex( $iv . $tag . $cipher );
	}

	public function open( string $cipher ): string {
		$raw = preg_match( '/^(?:[a-f0-9]{2})+$/D', $cipher ) ? hex2bin( $cipher ) : false;
		if ( false === $raw || strlen( $raw ) < 29 ) {
			throw new \RuntimeException( 'Secret configuration unavailable.' );
		}
		$secret = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', hex2bin( $this->digest( 'secret-key', '' ) ), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ), 'zion-email-guard' );
		if ( false === $secret ) {
			throw new \RuntimeException( 'Secret configuration unavailable.' );
		}
		return $secret;
	}

	public function otp( int $length = 6 ): string {
		if ( $length < 6 || $length > 8 ) {
			throw new InvalidArgumentException( 'Unsupported OTP length.' );
		}
		return str_pad( (string) random_int( 0, ( 10 ** $length ) - 1 ), $length, '0', STR_PAD_LEFT );
	}

	public function matches( string $digest, string $purpose, string $value ): bool {
		return hash_equals( $digest, $this->digest( $purpose, $value ) );
	}
}

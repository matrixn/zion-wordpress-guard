<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Verification;

use InvalidArgumentException;

final class Email {
	public static function normalize( string $email ): string {
		$email = trim( $email );
		$at    = strrpos( $email, '@' );
		if ( false !== $at ) {
			$domain = substr( $email, $at + 1 );
			if ( preg_match( '/[^\x00-\x7f]/', $domain ) ) {
				if ( ! function_exists( 'idn_to_ascii' ) ) {
					throw new InvalidArgumentException( 'Internationalized domains require PHP intl.' );
				}
				$info  = array();
				$ascii = idn_to_ascii( $domain, IDNA_DEFAULT | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46, $info );
				if ( false === $ascii || ! empty( $info['errors'] ) ) {
					throw new InvalidArgumentException( 'Invalid domain.' );
				}
				$email = substr( $email, 0, $at + 1 ) . $ascii;
			}
		}
		$email = strtolower( $email );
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

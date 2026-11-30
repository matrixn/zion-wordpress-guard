<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

use InvalidArgumentException;
use Zion\EmailGuard\Settings\Configuration;

final class ClientIp {
	public function __construct( private readonly Configuration $configuration ) {}

	public static function canonical( string $address ): string {
		$packed = filter_var( $address, FILTER_VALIDATE_IP ) ? inet_pton( $address ) : false;
		if ( false === $packed ) {
			throw new InvalidArgumentException( 'Invalid client IP.' );
		}
		if ( 16 === strlen( $packed ) && substr( $packed, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
			$packed = substr( $packed, 12 );
		}
		return (string) inet_ntop( $packed );
	}

	public static function contains( string $cidr, string $address ): bool {
		$parts = explode( '/', $cidr );
		try {
			$network = inet_pton( self::canonical( $parts[0] ) );
			$client  = inet_pton( self::canonical( $address ) );
		} catch ( InvalidArgumentException ) {
			return false;
		}
		$bits = isset( $parts[1] ) && ctype_digit( $parts[1] ) ? (int) $parts[1] : strlen( $network ) * 8;
		if ( count( $parts ) > 2 || ( isset( $parts[1] ) && ! ctype_digit( $parts[1] ) ) || strlen( $network ) !== strlen( $client ) || $bits > strlen( $network ) * 8 ) {
			return false;
		}
		$bytes = intdiv( $bits, 8 );
		$rest  = $bits % 8;
		return substr( $network, 0, $bytes ) === substr( $client, 0, $bytes ) && ( 0 === $rest || ( ord( $network[ $bytes ] ) & ( 255 << ( 8 - $rest ) ) ) === ( ord( $client[ $bytes ] ) & ( 255 << ( 8 - $rest ) ) ) );
	}

	public function extract( array $server ): string {
		$peer = self::canonical( is_string( $server['REMOTE_ADDR'] ?? null ) ? $server['REMOTE_ADDR'] : '' );
		if ( ! $this->trusted( $peer ) ) {
			return $peer;
		}
		$header = $this->configuration->security()['proxy_header'];
		$value  = $server[ 'cf-connecting-ip' === $header ? 'HTTP_CF_CONNECTING_IP' : 'HTTP_X_FORWARDED_FOR' ] ?? '';
		if ( ! is_string( $value ) || strlen( $value ) > 2048 ) {
			throw new InvalidArgumentException( 'Invalid proxy chain.' );
		}
		if ( '' === $value || 'none' === $header ) {
			return $peer;
		}
		if ( 'cf-connecting-ip' === $header ) {
			return self::canonical( trim( $value ) );
		}
		$chain = explode( ',', $value );
		if ( count( $chain ) > 20 ) {
			throw new InvalidArgumentException( 'Proxy chain too long.' );
		}
		$chain   = array_map( static fn( string $hop ): string => self::canonical( trim( $hop ) ), $chain );
		$current = $peer;
		foreach ( array_reverse( $chain ) as $hop ) {
			if ( ! $this->trusted( $current ) ) {
				break;
			}
			$current = $hop;
		}
		return $current;
	}

	public static function budget_key( string $address ): string {
		$packed = inet_pton( self::canonical( $address ) );
		// Group IPv6 privacy-address rotation by /64; IPv4 keeps its canonical address.
		return 16 === strlen( $packed ) ? bin2hex( substr( $packed, 0, 8 ) ) . '/64' : self::canonical( $address );
	}

	private function trusted( string $address ): bool {
		foreach ( $this->configuration->security()['trusted_proxies'] as $cidr ) {
			if ( self::contains( $cidr, $address ) ) {
				return true;
			}
		}
		return false;
	}
}

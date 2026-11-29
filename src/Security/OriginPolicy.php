<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

final class OriginPolicy {
	public static function allows( string $origin ): bool {
		$url      = home_url();
		$scheme   = wp_parse_url( $url, PHP_URL_SCHEME );
		$host     = wp_parse_url( $url, PHP_URL_HOST );
		$port     = wp_parse_url( $url, PHP_URL_PORT );
		$expected = $scheme . '://' . $host . ( $port ? ':' . $port : '' );
		return 'https' === $scheme && hash_equals( $expected, $origin );
	}
}

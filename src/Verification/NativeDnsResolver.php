<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Verification;

use Zion\EmailGuard\Contracts\DnsResolver;
use Zion\EmailGuard\Security\PublicFailure;

final class NativeDnsResolver implements DnsResolver {
	public function records( string $domain ): array {
		$warning = false;
		set_error_handler( // phpcs:ignore WordPress.PHP.DevelopmentFunctions -- Convert DNS warnings into a temporary failure, without leaking resolver details.
			static function () use ( &$warning ): bool {
				$warning = true;
				return true;
			}
		);
		try {
			$records = dns_get_record( $domain . '.', DNS_MX | DNS_A | DNS_AAAA | DNS_CNAME );
		} finally {
			restore_error_handler();
		}
		if ( false === $records || $warning ) {
			throw new PublicFailure( 'zeg_dns_unavailable', __( 'Email domain checks are temporarily unavailable. Try again shortly.', 'zion-email-guard' ), 503, 30 );
		}
		return $records;
	}
}

<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Verification;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\DnsResolver;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Settings\Configuration;

final class EmailScreening {
	public function __construct( private readonly Configuration $configuration, private readonly DnsResolver $dns, private readonly Logger $audit ) {}

	public function accept( string $email, string $session ): string {
		$email  = Email::normalize( $email );
		$p      = $this->configuration->security();
		$domain = substr( $email, strrpos( $email, '@' ) + 1 );
		$deny   = $p['deny_domains'];
		if ( $p['block_disposable'] ) {
			$local = file( dirname( __DIR__, 2 ) . '/assets/disposable-domains.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES );
			if ( false === $local ) {
				throw new \RuntimeException( 'Local domain policy unavailable.' );
			}
			$deny = array_merge( $deny, $p['disposable_domains'], $local );
		}
		if ( ( 'WordPress' === $p['syntax'] && ! is_email( $email ) ) || self::matches( $domain, $deny ) || ( $p['allow_domains'] && ! self::matches( $domain, $p['allow_domains'] ) ) ) {
			$this->reject( $session );
		}
		if ( $p['dns_check'] ) {
			try {
				if ( ! $this->deliverable_domain( $domain ) ) {
					$this->reject( $session );
				}
			} catch ( PublicFailure $error ) {
				if ( 503 === $error->status ) {
					$this->audit->record( 'dns_unavailable', $session );
				}
				throw $error;
			}
		}
		$this->audit->record( 'email_accepted', $session );
		return $email;
	}

	public static function matches( string $domain, array $domains ): bool {
		foreach ( $domains as $entry ) {
			if ( $domain === $entry || str_ends_with( $domain, '.' . $entry ) ) {
				return true;
			}
		}
		return false;
	}

	private function reject( string $session ): never {
		$this->audit->record( 'email_rejected', $session );
		throw new PublicFailure( 'zeg_email_not_accepted', __( 'This email address cannot be used for verification.', 'zion-email-guard' ), 422 );
	}

	private function deliverable_domain( string $domain ): bool {
		$seen = array();
		for ( $depth = 0; $depth < 5; ++$depth ) {
			if ( isset( $seen[ $domain ] ) ) {
				return false;
			}
			$seen[ $domain ] = true;
			$records         = $this->dns->records( $domain );
			$address         = false;
			$mx              = false;
			$next            = '';
			foreach ( $records as $record ) {
				if ( 'MX' === ( $record['type'] ?? '' ) ) {
					if ( '.' === ( $record['target'] ?? '' ) || '' === ( $record['target'] ?? '' ) ) {
						return false; // Explicit Null MX is not an invitation to use SMTP fallback.
					}
					$mx = true;
				}
				$address = $address || in_array( $record['type'] ?? '', array( 'A', 'AAAA' ), true );
				if ( 'CNAME' === ( $record['type'] ?? '' ) ) {
					$next = rtrim( (string) $record['target'], '.' );
				}
			}
			if ( $mx || $address ) {
				return true;
			}
			if ( '' === $next ) {
				return false;
			}
			$domain = substr( Email::normalize( 'dns@' . $next ), 4 );
		}
		return false;
	}
}

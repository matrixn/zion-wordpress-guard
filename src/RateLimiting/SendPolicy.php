<?php
declare(strict_types=1);

namespace Zion\EmailGuard\RateLimiting;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Settings\Configuration;

final class SendPolicy {
	public function __construct( private readonly Limiter $limiter, private readonly Configuration $configuration, private readonly Logger $audit ) {}

	public function reserve( string $email_hash, string $session, string $purpose, string $ip ): void {
		$p = $this->configuration->security();
		try {
			// Independent dimensions commit individually; rejected requests never roll a counter back.
			foreach ( array(
				array( 'ip:' . ClientIp::budget_key( $ip ), $p['ip_hour'], 3600 ),
				array( 'email-hour:' . $email_hash, $p['email_hour'], 3600 ),
				array( 'email-day:' . $email_hash, $p['email_day'], 86400 ),
				array( 'session:' . $session, $p['session_hour'], 3600 ),
				array( 'purpose:' . $purpose, $p['purpose_hour'], 3600 ),
				array( 'site-hour', $p['site_hour'], 3600 ),
				array( 'site-day', $p['site_day'], 86400 ),
				array( 'cooldown:' . $session . $email_hash, 1, $p['cooldown'] ),
			) as $limit ) {
				$this->limiter->enforce( ...$limit );
			}
			$this->limiter->distinct( $session, $email_hash, $p['distinct_hour'], 3600 );
		} catch ( PublicFailure $error ) {
			$this->limiter->allow( 'suspicious:' . $session, 100000, 900 );
			$this->audit->record( 'rate_limited', $session );
			throw $error;
		}
	}
}

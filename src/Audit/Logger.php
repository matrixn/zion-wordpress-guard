<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Audit;

use InvalidArgumentException;
use Zion\EmailGuard\Database\Connection;

final class Logger {
	public function __construct( private readonly Connection $connection ) {}

	public function record( string $event, string $subject_hash ): void {
		if ( ! in_array( $event, array( 'challenge_issued', 'verification_failed', 'verification_passed', 'proof_authorized', 'proof_denied', 'rate_limited', 'mail_failed', 'session_ready', 'session_created', 'session_replaced', 'request_denied', 'origin_denied', 'csrf_denied', 'payload_denied', 'handle_denied', 'email_accepted', 'email_rejected', 'dns_unavailable', 'turnstile_required', 'turnstile_accepted', 'turnstile_rejected', 'turnstile_unavailable', 'flow_cancelled', 'email_changed', 'policy_updated' ), true ) || ! preg_match( '/^[a-f0-9]{64}$/D', $subject_hash ) ) {
			throw new InvalidArgumentException( 'Invalid audit event.' );
		}
		$c     = $this->connection;
		$table = $c->table( 'audit' );
		$c->execute( $c->db->prepare( "INSERT INTO `$table` (event,subject_hash,created_at) VALUES (%s,%s,UTC_TIMESTAMP())", $event, $subject_hash ) );
	}
}

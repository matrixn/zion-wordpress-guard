<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Analytics;

use InvalidArgumentException;
use Zion\EmailGuard\Database\Connection;

/** Pseudonymous diagnostics only. These observations never authorize checkout. */
final class Journeys {
	private const COLUMNS = array(
		'cart'          => 'cart_at',
		'checkout'      => 'checkout_at',
		'email_entered' => 'email_at',
		'code_sent'     => 'code_at',
		'verified'      => 'verified_at',
		'submitted'     => 'submitted_at',
		'heartbeat'     => 'last_seen_at',
	);

	public function __construct( private readonly Connection $connection ) {}

	public function record( string $session, string $stage ): void {
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $session ) || ! isset( self::COLUMNS[ $stage ] ) ) {
			throw new InvalidArgumentException( 'Invalid journey observation.' );
		}
		$c      = $this->connection;
		$table  = $c->table( 'journeys' );
		$column = self::COLUMNS[ $stage ];
		// Atomic, idempotent first-touch milestones; concurrent tabs cannot erase progress.
		if ( 'heartbeat' === $stage ) {
			$c->execute( $c->db->prepare( "UPDATE `$table` SET last_seen_at=UTC_TIMESTAMP() WHERE session_hash=%s", $session ) );
			return;
		}
		$c->execute( $c->db->prepare( "INSERT INTO `$table` (session_hash,`$column`,created_at,last_seen_at) VALUES (%s,UTC_TIMESTAMP(),UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE `$column`=COALESCE(`$column`,VALUES(`$column`)),last_seen_at=UTC_TIMESTAMP()", $session ) );
	}

	public function recent(): array {
		$table = $this->connection->table( 'journeys' );
		$rows  = $this->connection->db->get_results( "SELECT cart_at,checkout_at,email_at,code_at,verified_at,submitted_at,created_at,last_seen_at,CASE WHEN submitted_at IS NOT NULL THEN 'submitted' WHEN last_seen_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 30 MINUTE) THEN 'inactive' ELSE 'active' END AS state FROM `$table` ORDER BY last_seen_at DESC LIMIT 100", ARRAY_A );
		if ( $this->connection->db->last_error ) {
			throw new \RuntimeException( 'Journey reporting unavailable.' );
		}
		return $rows;
	}
}

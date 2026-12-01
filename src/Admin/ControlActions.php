<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Audit\Recipients;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Privacy\Retention;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Security\Crypto;

final class ControlActions {
	public function __construct( private readonly Connection $connection, private readonly Logger $audit, private readonly ControlData $data, private readonly Recipients $recipients, private readonly Retention $retention, private readonly Crypto $crypto ) {}

	public function challenge( string $id, bool $revoke ): bool {
		$c      = $this->connection;
		$f      = $c->table( 'flows' );
		$s      = $c->table( 'sessions' );
		$t      = $c->table( 'challenges' );
		$p      = $c->table( 'proofs' );
		$target = $c->row( $c->db->prepare( "SELECT session_hash FROM `$f` WHERE id=%s", $id ) );
		if ( ! $target ) {
			return false;
		}
		return $c->transaction(
			function () use ( $c, $f, $s, $t, $p, $target, $id, $revoke ): bool {
				$c->row( $c->db->prepare( "SELECT token_hash FROM `$s` WHERE token_hash=%s FOR UPDATE", $target['session_hash'] ) );
				$flow = $c->row( $c->db->prepare( "SELECT purpose,email_hash,generation,cancelled,revoked,verified_at FROM `$f` WHERE id=%s FOR UPDATE", $id ) );
				if ( ! $flow || (int) $flow['revoked'] || (int) $flow['cancelled'] || ( ! $revoke && $flow['verified_at'] ) ) {
					return false;
				}
				if ( $revoke && 1 !== $c->execute( $c->db->prepare( "UPDATE `$p` SET consumed=1 WHERE flow_id=%s AND consumed=0 AND expires_at>UTC_TIMESTAMP() AND submission_hash=''", $id ) ) ) {
					return false;
				}
				if ( 1 !== $c->execute( $c->db->prepare( "UPDATE `$f` SET cancelled=1,revoked=%d WHERE id=%s", (int) $revoke, $id ) ) ) {
					throw new RuntimeException( 'Challenge update failed.' );
				}
				$c->execute( $c->db->prepare( "UPDATE `$t` SET consumed=1 WHERE flow_id=%s AND consumed IN (0,2)", $id ) );
				$this->audit->record(
					$revoke ? 'proof_revoked' : 'flow_cancelled',
					$this->data->actor(),
					array(
						'reason'         => 'manual',
						'flow_id'        => $id,
						'purpose'        => $flow['purpose'],
						'recipient_hash' => $flow['email_hash'],
						'generation'     => (int) $flow['generation'],
					)
				);
				return true;
			}
		);
	}

	public function reveal( string $id ): string {
		$c   = $this->connection;
		$f   = $c->table( 'flows' );
		$row = $c->row( $c->db->prepare( "SELECT email_hash FROM `$f` WHERE id=%s", $id ) );
		if ( $row ) {
			return $this->recipients->reveal( $row['email_hash'] );
		}
		// Dummy mail has a correlation reference but no verification flow.
		$deliveries = $c->table( 'deliveries' );
		$row        = $c->row( $c->db->prepare( "SELECT recipient_hash FROM `$deliveries` WHERE flow_id=%s AND recipient_hash<>'' ORDER BY id DESC LIMIT 1", $id ) );
		return $row ? $this->recipients->reveal( $row['recipient_hash'] ) : '';
	}

	public function clear_expired(): int {
		$c = $this->connection;
		$l = $c->table( 'limits' );
		$f = $c->table( 'flows' );
		return $c->transaction(
			function () use ( $c, $l, $f ): int {
				$count  = $c->execute( "DELETE FROM `$l` WHERE expires_at<=UTC_TIMESTAMP() LIMIT 500" );
				$count += $c->execute( "UPDATE `$f` SET lock_until=NULL WHERE lock_until<=UTC_TIMESTAMP() LIMIT 500" );
				$this->audit->record(
					'locks_cleared',
					$this->data->actor(),
					array(
						'reason'   => 'manual',
						'metadata' => array( 'count' => $count ),
					)
				);
				return $count;
			}
		);
	}

	public function cleanup(): void {
		$this->retention->run();
		$this->audit->record( 'configuration_changed', $this->data->actor(), array( 'reason' => 'retention' ) );
	}

	public function exemptions(): array {
		$c     = $this->connection;
		$table = $c->table( 'exemptions' );
		return $c->rows( "SELECT user_id,created_at,expires_at FROM `$table` ORDER BY expires_at DESC LIMIT 100" );
	}

	public function exemption( int $user, int $hours ): void {
		$account = $user > 0 ? get_userdata( $user ) : false;
		if ( ! $account || $hours < 0 || $hours > 168 ) {
			throw new PublicFailure( 'zeg_invalid_exemption', 'Select an existing WordPress user and a duration between 1 and 168 hours.', 400 ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
		}
		$hash  = $this->crypto->digest( 'exemption-account', strtolower( trim( $account->user_email ) ) );
		$c     = $this->connection;
		$table = $c->table( 'exemptions' );
		$c->transaction(
			function () use ( $c, $table, $user, $hours, $hash ): void {
				if ( $hours ) {
					$c->execute( $c->db->prepare( "INSERT INTO `$table` (user_id,account_hash,created_at,expires_at) VALUES (%d,%s,UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d HOUR)) ON DUPLICATE KEY UPDATE account_hash=VALUES(account_hash),created_at=VALUES(created_at),expires_at=VALUES(expires_at)", $user, $hash, $hours ) );
				} else {
					$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE user_id=%d", $user ) );
				}
				$this->audit->record(
					$hours ? 'exemption_granted' : 'exemption_removed',
					$this->data->actor(),
					array(
						'purpose'  => 'checkout',
						'reason'   => 'manual',
						'metadata' => array( 'target_user' => $user ),
					)
				);
			}
		);
	}
}

<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\RateLimiting;

use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;

final class Limiter {
	private int $retry_after = 1;
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto ) {}

	public function allow( string $subject, int $maximum, int $seconds ): bool {
		$c      = $this->connection;
		$table  = $c->table( 'limits' );
		$bucket = $this->crypto->digest( 'limit', $subject );
		return $c->transaction(
			function () use ( $c, $table, $bucket, $maximum, $seconds ): bool {
				$c->execute( $c->db->prepare( "INSERT INTO `$table` (bucket_hash,hits,expires_at) VALUES (%s,1,DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND)) ON DUPLICATE KEY UPDATE hits=IF(expires_at<=UTC_TIMESTAMP(),1,LEAST(hits+1,1000000)), expires_at=IF(expires_at<=UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND),expires_at)", $bucket, $seconds, $seconds ) );
				$row               = $c->row( $c->db->prepare( "SELECT hits,GREATEST(1,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(),expires_at)) AS retry_after FROM `$table` WHERE bucket_hash=%s FOR UPDATE", $bucket ) );
				$this->retry_after = $row ? (int) $row['retry_after'] : $seconds;
				return $row && (int) $row['hits'] <= $maximum;
			}
		);
	}

	public function enforce( string $subject, int $maximum, int $seconds ): void {
		if ( ! $this->allow( $subject, $maximum, $seconds ) ) {
			throw new PublicFailure( 'zeg_rate_limited', __( 'Too many verification requests. Please wait before trying again.', 'zion-email-guard' ), 429, $this->retry_after );
		}
	}

	public function hits( string $subject ): int {
		$table = $this->connection->table( 'limits' );
		$row   = $this->connection->row( $this->connection->db->prepare( "SELECT hits FROM `$table` WHERE bucket_hash=%s AND expires_at>UTC_TIMESTAMP()", $this->crypto->digest( 'limit', $subject ) ) );
		return $row ? (int) $row['hits'] : 0;
	}

	public function distinct( string $scope, string $value, int $maximum, int $seconds ): void {
		$c      = $this->connection;
		$table  = $c->table( 'limits' );
		$bucket = $this->crypto->digest( 'limit', 'distinct:' . $scope );
		$member = $this->crypto->digest( 'limit', 'member:' . $scope . ':' . $value );
		$result = $c->transaction(
			function () use ( $c, $table, $bucket, $member, $maximum, $seconds ): int {
				$c->execute( $c->db->prepare( "INSERT INTO `$table` (bucket_hash,hits,expires_at) VALUES (%s,0,DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND)) ON DUPLICATE KEY UPDATE hits=IF(expires_at<=UTC_TIMESTAMP(),0,hits),expires_at=IF(expires_at<=UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND),expires_at)", $bucket, $seconds, $seconds ) );
				$row = $c->row( $c->db->prepare( "SELECT hits,expires_at,GREATEST(1,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(),expires_at)) AS wait_time FROM `$table` WHERE bucket_hash=%s FOR UPDATE", $bucket ) );
				if ( $c->row( $c->db->prepare( "SELECT bucket_hash FROM `$table` WHERE bucket_hash=%s AND expires_at=%s AND expires_at>UTC_TIMESTAMP()", $member, $row['expires_at'] ) ) ) {
					return 0;
				}
				if ( (int) $row['hits'] >= $maximum ) {
					return (int) $row['wait_time'];
				}
				$c->execute( $c->db->prepare( "INSERT INTO `$table` (bucket_hash,hits,expires_at) VALUES (%s,1,%s) ON DUPLICATE KEY UPDATE hits=1,expires_at=VALUES(expires_at)", $member, $row['expires_at'] ) );
				$c->execute( $c->db->prepare( "UPDATE `$table` SET hits=hits+1 WHERE bucket_hash=%s", $bucket ) );
				return 0;
			}
		);
		if ( $result > 0 ) {
			throw new PublicFailure( 'zeg_rate_limited', __( 'Too many verification requests. Please wait before trying again.', 'zion-email-guard' ), 429, $result );
		}
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\RateLimiting;

use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;

final class Limiter {
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto ) {}

	public function allow( string $subject, int $maximum, int $seconds ): bool {
		$c      = $this->connection;
		$table  = $c->table( 'limits' );
		$bucket = $this->crypto->digest( 'limit', $subject );
		return $c->transaction(
			function () use ( $c, $table, $bucket, $maximum, $seconds ): bool {
				$c->execute( $c->db->prepare( "INSERT INTO `$table` (bucket_hash,hits,expires_at) VALUES (%s,1,DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND)) ON DUPLICATE KEY UPDATE hits=IF(expires_at<=UTC_TIMESTAMP(),1,LEAST(hits+1,1000000)), expires_at=IF(expires_at<=UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND),expires_at)", $bucket, $seconds, $seconds ) );
				$row = $c->row( $c->db->prepare( "SELECT hits FROM `$table` WHERE bucket_hash=%s FOR UPDATE", $bucket ) );
				return $row && (int) $row['hits'] <= $maximum;
			}
		);
	}
}

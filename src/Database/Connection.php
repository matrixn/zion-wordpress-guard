<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Database;

use RuntimeException;
use Throwable;
use wpdb;

final class Connection {
	public function __construct( public readonly wpdb $db ) {}

	public function table( string $name ): string {
		if ( ! in_array( $name, array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles' ), true ) ) {
			throw new RuntimeException( 'Unknown table.' );
		}
		return $this->db->prefix . 'zeg_' . $name;
	}

	public function execute( string $sql ): int {
		$result = $this->db->query( $sql );
		if ( false === $result ) {
			throw new RuntimeException( 'Security storage unavailable.' );
		}
		return (int) $result;
	}

	public function row( string $sql ): ?array {
		$row = $this->db->get_row( $sql, ARRAY_A );
		if ( $this->db->last_error ) {
			throw new RuntimeException( 'Security storage unavailable.' );
		}
		return $row;
	}

	public function transaction( callable $operation ): mixed {
		$this->execute( 'START TRANSACTION' );
		try {
			$result = $operation();
			$this->execute( 'COMMIT' );
			return $result;
		} catch ( Throwable $error ) {
			$this->db->query( 'ROLLBACK' );
			throw $error;
		}
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Database;

use RuntimeException;
use Throwable;
use wpdb;

final class Connection {
	private int $transaction_depth = 0;
	public function __construct( public readonly wpdb $db ) {}

	public function table( string $name ): string {
		if ( ! in_array( $name, array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles', 'recipients', 'audit_head', 'audit_counts', 'exemptions' ), true ) ) {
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

	/** Callers supply bounded, prepared queries. */
	public function rows( string $sql ): array {
		$rows = $this->db->get_results( $sql, ARRAY_A );
		if ( $this->db->last_error ) {
			throw new RuntimeException( 'Security storage unavailable.' );
		}
		return $rows ?? array();
	}

	public function transaction( callable $operation ): mixed {
		if ( $this->transaction_depth > 0 ) {
			return $operation(); // Nested services participate in the caller's atomic transaction.
		}
		$this->execute( 'START TRANSACTION' );
		++$this->transaction_depth;
		try {
			$result = $operation();
			$this->execute( 'COMMIT' );
			return $result;
		} catch ( Throwable $error ) {
			$this->db->query( 'ROLLBACK' );
			throw $error;
		} finally {
			--$this->transaction_depth;
		}
	}

	public function in_transaction(): bool {
		return $this->transaction_depth > 0;
	}
}

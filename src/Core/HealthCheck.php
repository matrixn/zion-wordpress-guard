<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Database\Migrations;

final class HealthCheck {
	public function __construct( private readonly Connection $connection ) {}

	public function inspect(): array {
		$checks = array(
			'php'    => version_compare( PHP_VERSION, '8.2', '>=' ),
			'https'  => 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME ),
			'schema' => (int) get_option( 'zeg_schema_version', 0 ) === Migrations::VERSION,
			'cron'   => (bool) wp_next_scheduled( 'zeg_cleanup' ),
		);
		foreach ( array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys' ) as $name ) {
			$checks[ 'table_' . $name ] = 'InnoDB' === $this->connection->db->get_var( $this->connection->db->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s', $this->connection->table( $name ) ) );
		}
		return $checks;
	}
}

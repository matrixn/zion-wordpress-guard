<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Database;

use RuntimeException;

final class Migrations {
	public const VERSION = 2;

	public function __construct( private readonly Connection $connection ) {}

	public function migrate(): void {
		$c    = $this->connection;
		$db   = $c->db;
		$lock = 'zeg_migrate_' . substr( hash( 'sha256', $db->prefix ), 0, 24 );
		if ( '1' !== (string) $db->get_var( $db->prepare( 'SELECT GET_LOCK(%s, 10)', $lock ) ) ) {
			throw new RuntimeException( 'Migration lock unavailable.' );
		}
		try {
			$charset     = $db->get_charset_collate();
			$definitions = array(
				'sessions'   => 'token_hash char(64) NOT NULL, expires_at datetime NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (token_hash), KEY expiry (expires_at)',
				'flows'      => 'id char(64) NOT NULL, session_hash char(64) NOT NULL, email_hash char(64) NOT NULL, purpose varchar(20) NOT NULL, generation int unsigned NOT NULL, created_at datetime NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (id), KEY binding (session_hash,email_hash,purpose), KEY expiry (expires_at)',
				'challenges' => 'flow_id char(64) NOT NULL, generation int unsigned NOT NULL, otp_hash char(64) NOT NULL, attempts tinyint unsigned NOT NULL DEFAULT 0, consumed tinyint unsigned NOT NULL DEFAULT 0, expires_at datetime NOT NULL, PRIMARY KEY (flow_id,generation), KEY expiry (expires_at)',
				'proofs'     => 'flow_id char(64) NOT NULL, session_hash char(64) NOT NULL, email_hash char(64) NOT NULL, purpose varchar(20) NOT NULL, expires_at datetime NOT NULL, consumed tinyint unsigned NOT NULL DEFAULT 0, PRIMARY KEY (flow_id), KEY binding (session_hash,email_hash,purpose), KEY expiry (expires_at)',
				'deliveries' => 'id bigint unsigned NOT NULL AUTO_INCREMENT, flow_id char(64) NOT NULL, status varchar(20) NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (id), KEY flow (flow_id), KEY created (created_at)',
				'audit'      => 'id bigint unsigned NOT NULL AUTO_INCREMENT, event varchar(40) NOT NULL, subject_hash char(64) NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (id), KEY created (created_at), KEY event (event,created_at)',
				'limits'     => 'bucket_hash char(64) NOT NULL, hits int unsigned NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (bucket_hash), KEY expiry (expires_at)',
				'journeys'   => 'session_hash char(64) NOT NULL, cart_at datetime NULL, checkout_at datetime NULL, email_at datetime NULL, code_at datetime NULL, verified_at datetime NULL, submitted_at datetime NULL, created_at datetime NOT NULL, last_seen_at datetime NOT NULL, PRIMARY KEY (session_hash), KEY activity (last_seen_at)',
			);
			foreach ( $definitions as $name => $definition ) {
				$table = $c->table( $name );
				$c->execute( "CREATE TABLE IF NOT EXISTS `$table` ($definition) ENGINE=InnoDB $charset" );
				$engine = $db->get_var( $db->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) );
				if ( 'InnoDB' !== $engine ) {
					throw new RuntimeException( 'Security tables require InnoDB.' );
				}
			}
			update_option( 'zeg_schema_version', self::VERSION, false );
			if ( (int) get_option( 'zeg_schema_version', 0 ) !== self::VERSION ) {
				throw new RuntimeException( 'Schema version could not be persisted.' );
			}
		} finally {
			$db->get_var( $db->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
		}
	}
}

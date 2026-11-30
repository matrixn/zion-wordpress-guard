<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Database;

use RuntimeException;

final class Migrations {
	public const VERSION = 6;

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
				'sessions'     => 'token_hash char(64) NOT NULL, expires_at datetime NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (token_hash), KEY expiry (expires_at)',
				'flows'        => 'id char(64) NOT NULL, session_hash char(64) NOT NULL, email_hash char(64) NOT NULL, purpose varchar(20) NOT NULL, generation int unsigned NOT NULL, created_at datetime NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (id), KEY binding (session_hash,email_hash,purpose), KEY expiry (expires_at)',
				'challenges'   => 'flow_id char(64) NOT NULL, generation int unsigned NOT NULL, otp_hash char(64) NOT NULL, attempts tinyint unsigned NOT NULL DEFAULT 0, consumed tinyint unsigned NOT NULL DEFAULT 0, expires_at datetime NOT NULL, PRIMARY KEY (flow_id,generation), KEY expiry (expires_at)',
				'proofs'       => 'flow_id char(64) NOT NULL, session_hash char(64) NOT NULL, email_hash char(64) NOT NULL, purpose varchar(20) NOT NULL, expires_at datetime NOT NULL, consumed tinyint unsigned NOT NULL DEFAULT 0, PRIMARY KEY (flow_id), KEY binding (session_hash,email_hash,purpose), KEY expiry (expires_at)',
				'deliveries'   => 'id bigint unsigned NOT NULL AUTO_INCREMENT, flow_id char(64) NOT NULL, status varchar(20) NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (id), KEY flow (flow_id), KEY created (created_at)',
				'audit'        => 'id bigint unsigned NOT NULL AUTO_INCREMENT, event varchar(40) NOT NULL, subject_hash char(64) NOT NULL, created_at datetime NOT NULL, PRIMARY KEY (id), KEY created (created_at), KEY event (event,created_at)',
				'limits'       => 'bucket_hash char(64) NOT NULL, hits int unsigned NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (bucket_hash), KEY expiry (expires_at)',
				'journeys'     => 'session_hash char(64) NOT NULL, cart_at datetime NULL, checkout_at datetime NULL, email_at datetime NULL, code_at datetime NULL, verified_at datetime NULL, submitted_at datetime NULL, created_at datetime NOT NULL, last_seen_at datetime NOT NULL, PRIMARY KEY (session_hash), KEY activity (last_seen_at)',
				'handles'      => 'handle_hash char(64) NOT NULL, flow_id char(64) NOT NULL, session_hash char(64) NOT NULL, generation int unsigned NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (handle_hash), KEY flow (flow_id), KEY expiry (expires_at)',
				'recipients'   => 'lookup_hash char(64) NOT NULL, ciphertext text NOT NULL, key_id varchar(32) NOT NULL, masked varchar(254) NOT NULL, updated_at datetime NOT NULL, PRIMARY KEY (lookup_hash), KEY updated (updated_at)',
				'audit_head'   => 'id tinyint unsigned NOT NULL, last_id bigint unsigned NOT NULL DEFAULT 0, last_hash char(64) NOT NULL, anchor_id bigint unsigned NOT NULL DEFAULT 0, anchor_hash char(64) NOT NULL, PRIMARY KEY (id)',
				'audit_counts' => 'bucket_hash char(64) NOT NULL, event_id bigint unsigned NOT NULL, hits bigint unsigned NOT NULL, expires_at datetime NOT NULL, mac char(64) NOT NULL, PRIMARY KEY (bucket_hash), UNIQUE KEY event (event_id), KEY expiry (expires_at)',
				'exemptions'   => 'user_id bigint unsigned NOT NULL, account_hash char(64) NOT NULL, created_at datetime NOT NULL, expires_at datetime NOT NULL, PRIMARY KEY (user_id), KEY expiry (expires_at)',
			);
			foreach ( $definitions as $name => $definition ) {
				$table = $c->table( $name );
				$c->execute( "CREATE TABLE IF NOT EXISTS `$table` ($definition) ENGINE=InnoDB $charset" );
				$engine = $db->get_var( $db->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) );
				if ( 'InnoDB' !== $engine ) {
					throw new RuntimeException( 'Security tables require InnoDB.' );
				}
			}
			// Explicit resumable v2 -> v3 ALTERs; CREATE IF NOT EXISTS cannot upgrade existing tables.
			$flows    = $c->table( 'flows' );
			$backfill = (int) get_option( 'zeg_schema_version', 0 ) < 3;
			foreach ( array( 'failed_attempts', 'resends', 'cancelled' ) as $column ) {
				$exists = $db->get_var( $db->prepare( 'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=%s', $flows, $column ) );
				if ( ! $exists ) {
					$c->execute( "ALTER TABLE `$flows` ADD COLUMN `$column` tinyint unsigned NOT NULL DEFAULT 0" );
					$backfill = true;
				}
			}
			if ( $backfill ) {
				$this->backfill_flow_budgets();
			}
			$this->upgrade_mail_audit();
			$this->upgrade_control_center();
			$table = $c->table( 'proofs' );
			foreach ( array(
				'cart_hash'       => "char(64) NOT NULL DEFAULT ''",
				'account_claimed' => 'tinyint unsigned NOT NULL DEFAULT 0',
				'submission_hash' => "char(64) NOT NULL DEFAULT ''",
			) as $column => $definition ) {
				if ( ! $db->get_var( $db->prepare( 'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=%s', $table, $column ) ) ) {
					$c->execute( "ALTER TABLE `$table` ADD COLUMN `$column` $definition" );
				}
			}
			add_option( 'zeg_security', array(), '', false );
			add_option( 'zeg_mail', array(), '', false );
			update_option( 'zeg_schema_version', self::VERSION, false );
			if ( (int) get_option( 'zeg_schema_version', 0 ) !== self::VERSION ) {
				throw new RuntimeException( 'Schema version could not be persisted.' );
			}
		} finally {
			$db->get_var( $db->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
		}
	}

	private function upgrade_control_center(): void {
		$c = $this->connection;
		foreach ( array(
			'flows'      => array(
				'verified_at'          => 'datetime NULL',
				'challenge_expires_at' => 'datetime NULL',
				'associated_user'      => 'bigint unsigned NOT NULL DEFAULT 0',
				'associated_order'     => 'bigint unsigned NOT NULL DEFAULT 0',
				'revoked'              => 'tinyint unsigned NOT NULL DEFAULT 0',
				'lock_until'           => 'datetime NULL',
			),
			'deliveries' => array(
				'template_key' => "varchar(30) NOT NULL DEFAULT ''",
				'subject_kind' => "varchar(20) NOT NULL DEFAULT ''",
			),
		) as $name => $columns ) {
			$table = $c->table( $name );
			foreach ( $columns as $column => $definition ) {
				if ( ! $c->db->get_var( $c->db->prepare( 'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=%s', $table, $column ) ) ) {
					$c->execute( "ALTER TABLE `$table` ADD COLUMN `$column` $definition" );
				}
			}
		}
		$table = $c->table( 'flows' );
		if ( ! $c->db->get_var( "SHOW INDEX FROM `$table` WHERE Key_name='monitor_created'" ) ) {
			$c->execute( "ALTER TABLE `$table` ADD KEY monitor_created (created_at,id)" );
		}
		if ( (int) get_option( 'zeg_schema_version', 0 ) < 6 ) {
			$this->backfill_monitor();
		}
	}

	private function backfill_monitor(): void {
		$c      = $this->connection;
		$f      = $c->table( 'flows' );
		$t      = $c->table( 'challenges' );
		$a      = $c->table( 'audit' );
		$cursor = '';
		do {
			$rows       = $c->rows( $c->db->prepare( "SELECT id,generation FROM `$f` WHERE id>%s ORDER BY id LIMIT 250", $cursor ) );
			$batch_size = count( $rows );
			foreach ( $rows as $record ) {
				$c->execute( $c->db->prepare( "UPDATE `$f` f LEFT JOIN `$t` t ON t.flow_id=f.id AND t.generation=f.generation SET f.challenge_expires_at=COALESCE(f.challenge_expires_at,t.expires_at),f.verified_at=COALESCE(f.verified_at,(SELECT e.created_at FROM `$a` e WHERE e.flow_id=f.id AND e.generation=f.generation AND e.event='verification_passed' ORDER BY e.id LIMIT 1)) WHERE f.id=%s AND f.generation=%d", $record['id'], $record['generation'] ) );
				$cursor = $record['id'];
			}
		} while ( 250 === $batch_size );
	}

	private function upgrade_mail_audit(): void {
		$c       = $this->connection;
		$columns = array(
			'deliveries' => array(
				'generation'     => 'int unsigned NOT NULL DEFAULT 0',
				'message_id'     => 'varchar(150) NULL',
				'recipient_hash' => "char(64) NOT NULL DEFAULT ''",
				'purpose'        => "varchar(20) NOT NULL DEFAULT ''",
				'updated_at'     => 'datetime NULL',
				'reason'         => "varchar(40) NOT NULL DEFAULT ''",
			),
			'audit'      => array(
				'severity'       => "varchar(10) NOT NULL DEFAULT 'info'",
				'reason'         => "varchar(40) NOT NULL DEFAULT 'legacy'",
				'correlation_id' => "varchar(150) NOT NULL DEFAULT ''",
				'flow_id'        => "char(64) NOT NULL DEFAULT ''",
				'generation'     => 'int unsigned NOT NULL DEFAULT 0',
				'purpose'        => "varchar(20) NOT NULL DEFAULT ''",
				'recipient_hash' => "char(64) NOT NULL DEFAULT ''",
				'actor_type'     => "varchar(12) NOT NULL DEFAULT 'system'",
				'user_id'        => 'bigint unsigned NOT NULL DEFAULT 0',
				'request_hash'   => "char(64) NOT NULL DEFAULT ''",
				'metadata'       => 'text NULL',
				'prev_hash'      => "char(64) NOT NULL DEFAULT ''",
				'entry_hash'     => "char(64) NOT NULL DEFAULT ''",
			),
		);
		foreach ( $columns as $name => $fields ) {
			$table = $c->table( $name );
			foreach ( $fields as $field => $definition ) {
				if ( ! $c->db->get_var( $c->db->prepare( 'SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND COLUMN_NAME=%s', $table, $field ) ) ) {
					$c->execute( "ALTER TABLE `$table` ADD COLUMN `$field` $definition" );
				}
			}
		}
		foreach ( array(
			'deliveries' => array(
				'message'   => 'UNIQUE KEY message (message_id)',
				'recipient' => 'KEY recipient (recipient_hash,created_at)',
			),
			'audit'      => array(
				'flow'        => 'KEY flow (flow_id,id)',
				'recipient'   => 'KEY recipient (recipient_hash,id)',
				'correlation' => 'KEY correlation (correlation_id,id)',
			),
		) as $name => $indexes ) {
			$table = $c->table( $name );
			foreach ( $indexes as $index => $definition ) {
				if ( ! $c->db->get_var( $c->db->prepare( "SHOW INDEX FROM `$table` WHERE Key_name=%s", $index ) ) ) {
					$c->execute( "ALTER TABLE `$table` ADD $definition" );
				}
			}
		}
		$table = $c->table( 'audit_head' );
		$zero  = str_repeat( '0', 64 );
		$c->execute( $c->db->prepare( "INSERT IGNORE INTO `$table` (id,last_hash,anchor_hash) VALUES (1,%s,%s)", $zero, $zero ) );
	}

	private function backfill_flow_budgets(): void {
		$c          = $this->connection;
		$flows      = $c->table( 'flows' );
		$challenges = $c->table( 'challenges' );
		$cursor     = '';
		do {
			$rows = $c->db->get_col( $c->db->prepare( "SELECT id FROM `$flows` WHERE id>%s ORDER BY id LIMIT 500", $cursor ) );
			if ( $c->db->last_error ) {
				throw new RuntimeException( 'Migration backfill unavailable.' );
			}
			$batch_size = count( $rows );
			foreach ( $rows as $id ) {
				$c->execute( $c->db->prepare( "UPDATE `$flows` SET resends=LEAST(255,GREATEST(generation-1,0)),failed_attempts=LEAST(255,COALESCE((SELECT SUM(GREATEST(attempts-IF(consumed=1 AND attempts>0,1,0),0)) FROM `$challenges` WHERE flow_id=%s),0)) WHERE id=%s", $id, $id ) );
				$cursor = $id;
			}
		} while ( 500 === $batch_size );
	}
}

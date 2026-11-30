<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Privacy;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;

final class PersonalData implements Integration {
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function register(): void {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'erasers' ) );
	}

	public function exporters( array $exporters ): array {
		$exporters['zion-email-guard'] = array(
			'exporter_friendly_name' => 'Zion Email Guard',
			'callback'               => array( $this, 'export' ),
		);
		return $exporters;
	}

	public function erasers( array $erasers ): array {
		$erasers['zion-email-guard'] = array(
			'eraser_friendly_name' => 'Zion Email Guard',
			'callback'             => array( $this, 'erase' ),
		);
		return $erasers;
	}

	public function export( string $email, int $page = 1 ): array {
		$c    = $this->connection;
		$hash = $this->crypto->digest( 'email', Email::normalize( $email ) );
		$d    = $c->table( 'deliveries' );
		$rows = $c->rows( $c->db->prepare( "SELECT id,created_at,status,purpose FROM `$d` WHERE recipient_hash=%s ORDER BY id LIMIT 100 OFFSET %d", $hash, ( max( 1, min( 10000, $page ) ) - 1 ) * 100 ) );
		$data = array();
		foreach ( $rows as $record ) {
			$data[] = array(
				'group_id'    => 'zion-email-guard',
				'group_label' => 'Zion Email Guard',
				'item_id'     => 'attempt-' . $record['id'],
				'data'        => array(
					array(
						'name'  => __( 'Date (UTC)', 'zion-email-guard' ),
						'value' => $record['created_at'],
					),
					array(
						'name'  => __( 'Context', 'zion-email-guard' ),
						'value' => $record['purpose'],
					),
					array(
						'name'  => __( 'Reported transport status', 'zion-email-guard' ),
						'value' => $record['status'],
					),
				),
			);
		}
		$this->audit->record(
			'logs_exported',
			$this->crypto->digest( 'admin', (string) get_current_user_id() ),
			array(
				'reason'   => 'manual',
				'metadata' => array( 'count' => count( $data ) ),
			)
		);
		return array(
			'data' => $data,
			'done' => count( $rows ) < 100 || $page >= 10000,
		);
	}

	public function erase( string $email, int $page = 1 ): array {
		$c                          = $this->connection;
		$r                          = $c->table( 'recipients' );
		$a                          = $c->table( 'audit' );
		$d                          = $c->table( 'deliveries' );
		$normalized                 = Email::normalize( $email );
		$hash                       = $this->crypto->digest( 'email', $normalized );
		list( $removed, $retained ) = $c->transaction(
			function () use ( $c, $r, $a, $d, $hash ): array {
				$count = $c->execute( $c->db->prepare( "DELETE FROM `$r` WHERE lookup_hash=%s", $hash ) );
				$kept  = $c->row( $c->db->prepare( "SELECT id FROM `$a` WHERE recipient_hash=%s LIMIT 1", $hash ) ) || $c->row( $c->db->prepare( "SELECT id FROM `$d` WHERE recipient_hash=%s LIMIT 1", $hash ) );
				$this->audit->record(
					'recipient_accessed',
					$this->crypto->digest( 'admin', (string) get_current_user_id() ),
					array(
						'reason'   => 'retention',
						'metadata' => array( 'count' => $count ),
					)
				);
				return array( $count > 0, $kept );
			}
		);
		$user                       = get_user_by( 'email', $normalized );
		if ( $user ) {
			$removed = delete_user_meta( $user->ID, '_zeg_verified_email_v1' ) || $removed;
			$table   = $c->table( 'exemptions' );
			$removed = $c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE user_id=%d", $user->ID ) ) > 0 || $removed;
		}
		return array(
			'items_removed'  => $removed,
			'items_retained' => $retained,
			'done'           => true,
			'messages'       => $retained ? array( __( 'Pseudonymous security records remain until the configured retention period to preserve the audit chain.', 'zion-email-guard' ) ) : array(),
		);
	}
}

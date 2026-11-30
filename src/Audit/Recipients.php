<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Audit;

use RuntimeException;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;

final class Recipients {
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function key_id(): string {
		$id = defined( 'ZEG_DATA_KEY_ID' ) ? (string) ZEG_DATA_KEY_ID : 'wp-salt-v1';
		if ( ! preg_match( '/^[a-zA-Z0-9_-]{1,32}$/D', $id ) ) {
			throw new RuntimeException( 'Invalid data key configuration.' );
		}
		return $id;
	}

	public function ready(): bool {
		try {
			return function_exists( 'openssl_encrypt' ) && in_array( 'aes-256-gcm', openssl_get_cipher_methods(), true ) && 32 === strlen( $this->key( $this->key_id() ) );
		} catch ( \Throwable ) {
			return false;
		}
	}

	private function key( string $id ): string {
		if ( 'wp-salt-v1' === $id ) {
			return (string) hex2bin( $this->crypto->digest( 'recipient-key', '' ) );
		}
		$keys = defined( 'ZEG_DATA_KEYS' ) ? ZEG_DATA_KEYS : array();
		$key  = is_array( $keys ) ? ( $keys[ $id ] ?? '' ) : '';
		if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) ) {
			throw new RuntimeException( 'Recipient key unavailable.' );
		}
		return (string) hex2bin( $key );
	}

	public function remember( string $email ): string {
		$email  = Email::normalize( $email );
		$lookup = $this->crypto->digest( 'email', $email );
		$id     = $this->key_id();
		$iv     = random_bytes( 12 );
		$tag    = '';
		$cipher = openssl_encrypt( $email, 'aes-256-gcm', $this->key( $id ), OPENSSL_RAW_DATA, $iv, $tag, 'zeg-recipient-v1|' . $id . '|' . $lookup, 16 );
		if ( false === $cipher ) {
			throw new RuntimeException( 'Recipient encryption unavailable.' );
		}
		$parts  = explode( '@', $email, 2 );
		$masked = substr( $parts[0], 0, 1 ) . '***@' . $parts[1];
		$c      = $this->connection;
		$table  = $c->table( 'recipients' );
		$c->execute( $c->db->prepare( "INSERT INTO `$table` (lookup_hash,ciphertext,key_id,masked,updated_at) VALUES (%s,%s,%s,%s,UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE ciphertext=VALUES(ciphertext),key_id=VALUES(key_id),masked=VALUES(masked),updated_at=VALUES(updated_at)", $lookup, bin2hex( $iv . $tag . $cipher ), $id, $masked ) );
		return $lookup;
	}

	private function decrypt( array $row ): string {
		$raw = preg_match( '/^(?:[a-f0-9]{2})+$/D', $row['ciphertext'] ) ? hex2bin( $row['ciphertext'] ) : false;
		if ( false === $raw || strlen( $raw ) < 29 ) {
			throw new RuntimeException( 'Recipient data unavailable.' );
		}
		$email = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', $this->key( $row['key_id'] ), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ), 'zeg-recipient-v1|' . $row['key_id'] . '|' . $row['lookup_hash'] );
		if ( false === $email || ! hash_equals( $row['lookup_hash'], $this->crypto->digest( 'email', $email ) ) ) {
			throw new RuntimeException( 'Recipient integrity failure.' );
		}
		return $email;
	}

	public function reveal( string $lookup ): string {
		if ( ! \Zion\EmailGuard\Admin\Capabilities::permits( \Zion\EmailGuard\Admin\Capabilities::REVEAL ) || ! preg_match( '/^[a-f0-9]{64}$/D', $lookup ) ) {
			throw new RuntimeException( 'Recipient access denied.' );
		}
		$c     = $this->connection;
		$table = $c->table( 'recipients' );
		$row   = $c->row( $c->db->prepare( "SELECT * FROM `$table` WHERE lookup_hash=%s", $lookup ) );
		if ( ! $row ) {
			throw new RuntimeException( 'Recipient unavailable.' );
		}
		$this->audit->record(
			'recipient_accessed',
			$this->crypto->digest( 'admin', (string) get_current_user_id() ),
			array(
				'recipient_hash' => $lookup,
				'reason'         => 'manual',
			)
		);
		return $this->decrypt( $row );
	}

	public function rotate( int $limit = 100 ): int {
		if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
			throw new RuntimeException( 'Key rotation requires CLI.' );
		}
		$c     = $this->connection;
		$table = $c->table( 'recipients' );
		$rows  = $c->db->get_results( $c->db->prepare( "SELECT * FROM `$table` WHERE key_id<>%s ORDER BY lookup_hash LIMIT %d", $this->key_id(), max( 1, min( 100, $limit ) ) ), ARRAY_A );
		if ( $c->db->last_error ) {
			throw new RuntimeException( 'Recipient key rotation unavailable.' );
		}
		foreach ( $rows as $row ) {
			$c->transaction(
				function () use ( $c, $table, $row ): void {
					$current = $c->row( $c->db->prepare( "SELECT * FROM `$table` WHERE lookup_hash=%s FOR UPDATE", $row['lookup_hash'] ) );
					if ( $current && $current['key_id'] !== $this->key_id() ) {
							$this->remember( $this->decrypt( $current ) );
							$c->execute( $c->db->prepare( "UPDATE `$table` SET updated_at=%s WHERE lookup_hash=%s", $current['updated_at'], $current['lookup_hash'] ) );
					}
				}
			);
		}
		$this->audit->record(
			'key_rotation',
			$this->crypto->digest( 'system', 'keys' ),
			array(
				'reason'   => 'key_changed',
				'metadata' => array( 'count' => count( $rows ) ),
			)
		);
		return count( $rows );
	}
}

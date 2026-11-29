<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Sessions;

use RuntimeException;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;

final class SessionManager {
	private const COOKIE   = '__Host-zeg_session';
	private ?string $token = null;

	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto ) {}

	public function current( bool $create = false ): string {
		$token = $this->token ?? ( isset( $_COOKIE[ self::COOKIE ] ) && is_string( $_COOKIE[ self::COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE ] ) ) : '' );
		$c     = $this->connection;
		$table = $c->table( 'sessions' );
		if ( preg_match( '/^[a-f0-9]{64}$/D', $token ) ) {
			$hash = $this->crypto->digest( 'session', $token );
			if ( $c->row( $c->db->prepare( "SELECT token_hash FROM `$table` WHERE token_hash=%s AND expires_at>UTC_TIMESTAMP()", $hash ) ) ) {
				$this->token = $token;
				return $hash;
			}
		}
		if ( ! $create || ! is_ssl() || headers_sent() ) {
			throw new RuntimeException( 'A secure verification session is required.' );
		}
		$token = $this->crypto->token();
		$hash  = $this->crypto->digest( 'session', $token );
		$c->execute( $c->db->prepare( "INSERT INTO `$table` (token_hash,expires_at,created_at) VALUES (%s,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 HOUR),UTC_TIMESTAMP())", $hash ) );
		if ( ! setcookie(
			self::COOKIE,
			$token,
			array(
				'expires'  => time() + 3600,
				'path'     => '/',
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Strict',
			)
		) ) {
			throw new RuntimeException( 'Unable to establish session.' );
		}
		$this->token = $token;
		return $hash;
	}

	public function csrf(): string {
		$this->current();
		return $this->crypto->digest( 'csrf', (string) $this->token );
	}

	public function validate( string $csrf ): bool {
		return hash_equals( $this->csrf(), $csrf );
	}
}

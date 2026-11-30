<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Sessions;

use RuntimeException;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Audit\Logger;

final class SessionManager {
	private const COOKIE   = '__Host-zeg_session';
	private ?string $token = null;

	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit ) {}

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
			throw new PublicFailure( 'zeg_session_required', __( 'Reload this page to establish a secure verification session.', 'zion-email-guard' ) );
		}
		if ( '' !== $token ) {
			$this->audit->record( 'session_replaced', $this->crypto->digest( 'session', $token ) );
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
		$this->audit->record( 'session_created', $hash );
		return $hash;
	}

	public function csrf(): string {
		$this->current();
		return $this->crypto->digest( 'csrf', (string) $this->token );
	}

	public function validate( string $csrf ): bool {
		return 1 === preg_match( '/^[a-f0-9]{64}$/D', $csrf ) && hash_equals( $this->csrf(), $csrf );
	}

	public function remaining(): int {
		$c     = $this->connection;
		$table = $c->table( 'sessions' );
		$row   = $c->row( $c->db->prepare( "SELECT GREATEST(0,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(),expires_at)) AS remaining FROM `$table` WHERE token_hash=%s", $this->current() ) );
		return $row ? (int) $row['remaining'] : 0;
	}
}

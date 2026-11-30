<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Verification;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Sessions\SessionManager;

/** Public references are not database IDs or proof credentials; every lookup requires its session. */
final class PublicFlows {
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly SessionManager $sessions, private readonly Logger $audit ) {}

	public function create( string $flow_id, int $generation ): string {
		$c        = $this->connection;
		$flows    = $c->table( 'flows' );
		$table    = $c->table( 'handles' );
		$session  = $this->sessions->current();
		$handle   = $this->crypto->token();
		$affected = $c->execute( $c->db->prepare( "INSERT INTO `$table` (handle_hash,flow_id,session_hash,generation,expires_at) SELECT %s,id,session_hash,generation,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 25 MINUTE) FROM `$flows` WHERE id=%s AND session_hash=%s AND generation=%d AND cancelled=0 AND expires_at>UTC_TIMESTAMP()", $this->crypto->digest( 'public-flow', $handle ), $flow_id, $session, $generation ) );
		if ( 1 !== $affected ) {
			throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
		}
		return $handle;
	}

	public function resolve( string $handle ): array {
		$c       = $this->connection;
		$flows   = $c->table( 'flows' );
		$table   = $c->table( 'handles' );
		$session = $this->sessions->current();
		$flow    = preg_match( '/^[a-f0-9]{64}$/D', $handle ) ? $c->row( $c->db->prepare( "SELECT f.* FROM `$table` h INNER JOIN `$flows` f ON f.id=h.flow_id AND f.generation=h.generation WHERE h.handle_hash=%s AND h.session_hash=%s AND f.session_hash=%s AND f.cancelled=0 AND h.expires_at>UTC_TIMESTAMP() AND f.expires_at>UTC_TIMESTAMP()", $this->crypto->digest( 'public-flow', $handle ), $session, $session ) ) : null;
		if ( ! $flow ) {
			$this->audit->record( 'handle_denied', $session );
			throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
		}
		return $flow;
	}
}

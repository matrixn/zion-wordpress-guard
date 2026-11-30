<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Verification;

use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\EmailSender;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Sessions\SessionManager;

final class VerificationService {
	public function __construct(
		private readonly Connection $connection,
		private readonly Crypto $crypto,
		private readonly SessionManager $sessions,
		private readonly Limiter $limiter,
		private readonly EmailSender $mailer,
		private readonly Logger $audit
	) {}

	public function issue( string $email, string $purpose, string $ip ): string {
		$email      = Email::normalize( $email );
		$purpose    = Email::purpose( $purpose );
		$session    = $this->sessions->current();
		$email_hash = $this->crypto->digest( 'email', $email );
		foreach ( array( array( 'ip:' . $ip, 20, 3600 ), array( 'email:' . $email_hash, 5, 3600 ), array( 'session:' . $session, 10, 3600 ), array( 'cooldown:' . $session . $email_hash, 1, 60 ) ) as $limit ) {
			if ( ! $this->limiter->allow( $limit[0], $limit[1], $limit[2] ) ) {
				$this->audit->record( 'rate_limited', $session );
				throw new RuntimeException( 'Verification request cannot be processed.' );
			}
		}
		$c                                     = $this->connection;
		$db                                    = $c->db;
		$flows                                 = $c->table( 'flows' );
		$challenges                            = $c->table( 'challenges' );
		$proofs                                = $c->table( 'proofs' );
		$deliveries                            = $c->table( 'deliveries' );
		$otp                                   = $this->crypto->otp();
		$result                                = $c->transaction(
			function () use ( $c, $db, $flows, $challenges, $proofs, $deliveries, $email_hash, $session, $purpose, $otp ): array {
				$this->lock_session( $session );
				$flow       = $c->row( $db->prepare( "SELECT id,generation FROM `$flows` WHERE session_hash=%s AND email_hash=%s AND purpose=%s ORDER BY created_at DESC LIMIT 1 FOR UPDATE", $session, $email_hash, $purpose ) );
				$id         = $flow ? $flow['id'] : $this->crypto->token();
				$generation = $flow ? (int) $flow['generation'] + 1 : 1;
				$c->execute( $db->prepare( "INSERT INTO `$flows` (id,session_hash,email_hash,purpose,generation,created_at,expires_at) VALUES (%s,%s,%s,%s,%d,UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE)) ON DUPLICATE KEY UPDATE generation=VALUES(generation),expires_at=VALUES(expires_at)", $id, $session, $email_hash, $purpose, $generation ) );
				$c->execute( $db->prepare( "DELETE FROM `$proofs` WHERE flow_id=%s", $id ) );
				$c->execute( $db->prepare( "INSERT INTO `$challenges` (flow_id,generation,otp_hash,expires_at,consumed) VALUES (%s,%d,%s,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE),2)", $id, $generation, $this->crypto->digest( 'otp:' . $id . ':' . $generation, $otp ) ) );
				$c->execute( $db->prepare( "INSERT INTO `$deliveries` (flow_id,status,created_at) VALUES (%s,'pending',UTC_TIMESTAMP())", $id ) );
				return array( $id, $generation, (int) $db->insert_id );
			}
		);
		list( $id, $generation, $delivery_id ) = $result;
		$sent                                  = false;
		try {
			$sent = $this->mailer->send( $email, $otp );
		} finally {
			unset( $otp );
			$c->transaction(
				function () use ( $c, $db, $deliveries, $challenges, $delivery_id, $id, $generation, $sent ): void {
					$c->execute( $db->prepare( "UPDATE `$deliveries` SET status=%s WHERE id=%d", $sent ? 'accepted' : 'failed', $delivery_id ) );
					$c->execute( $db->prepare( "UPDATE `$challenges` SET consumed=%d WHERE flow_id=%s AND generation=%d", $sent ? 0 : 1, $id, $generation ) );
				}
			);
		}
		$this->audit->record( $sent ? 'challenge_issued' : 'mail_failed', $session );
		if ( ! $sent ) {
			throw new RuntimeException( 'Verification request cannot be processed.' );
		}
		if ( 'checkout' === $purpose ) {
			do_action( 'zeg_checkout_code_sent', $session );
		}
		return $id;
	}

	public function verify( string $id, string $otp ): bool {
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! preg_match( '/^[0-9]{6}$/D', $otp ) ) {
			return false;
		}
		$session = $this->sessions->current();
		if ( ! $this->limiter->allow( 'verify:' . $session, 30, 600 ) ) {
			return false;
		}
		$c          = $this->connection;
		$db         = $c->db;
		$flows      = $c->table( 'flows' );
		$challenges = $c->table( 'challenges' );
		$proofs     = $c->table( 'proofs' );
		$valid      = $c->transaction(
			function () use ( $c, $db, $flows, $challenges, $proofs, $id, $otp, $session ): bool {
				$this->lock_session( $session );
				$flow = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE id=%s AND session_hash=%s AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $session ) );
				if ( ! $flow ) {
					return false;
				}
				$challenge = $c->row( $db->prepare( "SELECT * FROM `$challenges` WHERE flow_id=%s AND generation=%d AND consumed=0 AND attempts<5 AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $flow['generation'] ) );
				if ( ! $challenge ) {
					return false;
				}
				$match = $this->crypto->matches( $challenge['otp_hash'], 'otp:' . $id . ':' . $flow['generation'], $otp );
				$c->execute( $db->prepare( "UPDATE `$challenges` SET attempts=attempts+1,consumed=%d WHERE flow_id=%s AND generation=%d", $match ? 1 : 0, $id, $flow['generation'] ) );
				if ( $match ) {
					$c->execute( $db->prepare( "INSERT INTO `$proofs` (flow_id,session_hash,email_hash,purpose,expires_at) VALUES (%s,%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE))", $id, $session, $flow['email_hash'], $flow['purpose'] ) );
				}
				return $match;
			}
		);
		$this->audit->record( $valid ? 'verification_passed' : 'verification_failed', $session );
		if ( $valid ) {
			$flow = $c->row( $db->prepare( "SELECT purpose FROM `$flows` WHERE id=%s AND session_hash=%s", $id, $session ) );
			if ( $flow && 'checkout' === $flow['purpose'] ) {
				do_action( 'zeg_checkout_verified', $session );
			}
		}
		return $valid;
	}

	public function authorize( string $email, string $purpose, bool $consume = false ): bool {
		$email_hash = $this->crypto->digest( 'email', Email::normalize( $email ) );
		$purpose    = Email::purpose( $purpose );
		$session    = $this->sessions->current();
		$c          = $this->connection;
		$db         = $c->db;
		$table      = $c->table( 'proofs' );
		return $c->transaction(
			function () use ( $c, $db, $table, $email_hash, $session, $purpose, $consume ): bool {
				$this->lock_session( $session );
				$proof = $c->row( $db->prepare( "SELECT flow_id FROM `$table` WHERE session_hash=%s AND email_hash=%s AND purpose=%s AND consumed=0 AND expires_at>UTC_TIMESTAMP() LIMIT 1 FOR UPDATE", $session, $email_hash, $purpose ) );
				if ( ! $proof ) {
					$this->audit->record( 'proof_denied', $session );
					return false;
				}
				if ( $consume ) {
					$c->execute( $db->prepare( "UPDATE `$table` SET consumed=1 WHERE flow_id=%s AND consumed=0", $proof['flow_id'] ) );
				}
				$this->audit->record( 'proof_authorized', $session );
				return true;
			}
		);
	}

	private function lock_session( string $session ): void {
		$c     = $this->connection;
		$table = $c->table( 'sessions' );
		if ( ! $c->row( $c->db->prepare( "SELECT token_hash FROM `$table` WHERE token_hash=%s AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $session ) ) ) {
			throw new RuntimeException( 'Verification session expired.' );
		}
	}
}

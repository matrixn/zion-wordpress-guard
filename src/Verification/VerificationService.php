<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Verification;

use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\EmailSender;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\RateLimiting\SendPolicy;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Sessions\SessionManager;

final class VerificationService {
	public function __construct(
		private readonly Connection $connection,
		private readonly Crypto $crypto,
		private readonly SessionManager $sessions,
		private readonly Limiter $limiter,
		private readonly EmailSender $mailer,
		private readonly Logger $audit,
		private readonly Configuration $configuration,
		private readonly SendPolicy $send_policy,
		private readonly EmailScreening $screening
	) {}

	public function issue( string $email, string $purpose, string $ip, ?array $expected = null ): string {
		$purpose    = Email::purpose( $purpose );
		$session    = $this->sessions->current();
		$email      = $this->screening->accept( $email, $session );
		$email_hash = $this->crypto->digest( 'email', $email );
		$this->send_policy->reserve( $email_hash, $session, $purpose, $ip );
		$c                                     = $this->connection;
		$db                                    = $c->db;
		$flows                                 = $c->table( 'flows' );
		$challenges                            = $c->table( 'challenges' );
		$proofs                                = $c->table( 'proofs' );
		$deliveries                            = $c->table( 'deliveries' );
		$otp                                   = $this->crypto->otp();
		$result                                = $c->transaction(
			function () use ( $c, $db, $flows, $challenges, $proofs, $deliveries, $email_hash, $session, $purpose, $otp, $expected ): array {
				$this->lock_session( $session );
				$flow = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE session_hash=%s AND email_hash=%s AND purpose=%s AND cancelled=0 AND expires_at>UTC_TIMESTAMP() ORDER BY created_at DESC LIMIT 1 FOR UPDATE", $session, $email_hash, $purpose ) );
				$p    = $this->configuration->security();
				if ( $expected && ( ! $flow || $flow['id'] !== $expected['id'] || (int) $flow['generation'] !== (int) $expected['generation'] ) ) {
					throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
				}
				if ( $flow && ( (int) $flow['resends'] >= $p['resends'] || (int) $flow['failed_attempts'] >= $p['failures'] ) ) {
					throw new PublicFailure( 'zeg_flow_limited', __( 'This verification cannot send another code. Please wait and start again.', 'zion-email-guard' ), 429, 600 );
				}
				$id         = $flow ? $flow['id'] : $this->crypto->token();
				$generation = $flow ? (int) $flow['generation'] + 1 : 1;
				$c->execute( $db->prepare( "INSERT INTO `$flows` (id,session_hash,email_hash,purpose,generation,created_at,expires_at) VALUES (%s,%s,%s,%s,%d,UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE)) ON DUPLICATE KEY UPDATE generation=VALUES(generation),resends=resends+1,expires_at=VALUES(expires_at)", $id, $session, $email_hash, $purpose, $generation ) );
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

	public function verify( string $id, string $otp, ?int $generation = null ): bool {
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! preg_match( '/^[0-9]{6}$/D', $otp ) ) {
			return false;
		}
		$session = $this->sessions->current();
		$this->limiter->enforce( 'verify:' . $session, $this->configuration->security()['verify_session_window'], 600 );
		$c          = $this->connection;
		$db         = $c->db;
		$flows      = $c->table( 'flows' );
		$challenges = $c->table( 'challenges' );
		$proofs     = $c->table( 'proofs' );
		$valid      = $c->transaction(
			function () use ( $c, $db, $flows, $challenges, $proofs, $id, $otp, $session, $generation ): bool {
				$this->lock_session( $session );
				$flow = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE id=%s AND session_hash=%s AND cancelled=0 AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $session ) );
				if ( ! $flow || ( null !== $generation && (int) $flow['generation'] !== $generation ) || (int) $flow['failed_attempts'] >= $this->configuration->security()['failures'] ) {
					return false;
				}
				$challenge = $c->row( $db->prepare( "SELECT * FROM `$challenges` WHERE flow_id=%s AND generation=%d AND consumed=0 AND attempts<5 AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $flow['generation'] ) );
				if ( ! $challenge ) {
					return false;
				}
				$match = $this->crypto->matches( $challenge['otp_hash'], 'otp:' . $id . ':' . $flow['generation'], $otp );
				$c->execute( $db->prepare( "UPDATE `$challenges` SET attempts=attempts+1,consumed=%d WHERE flow_id=%s AND generation=%d", $match ? 1 : 0, $id, $flow['generation'] ) );
				if ( $match ) {
					$c->execute( $db->prepare( "UPDATE `$flows` SET expires_at=DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE) WHERE id=%s", $id ) );
					$c->execute( $db->prepare( "INSERT INTO `$proofs` (flow_id,session_hash,email_hash,purpose,expires_at) VALUES (%s,%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 15 MINUTE))", $id, $session, $flow['email_hash'], $flow['purpose'] ) );
				} else {
					$c->execute( $db->prepare( "UPDATE `$flows` SET failed_attempts=LEAST(failed_attempts+1,255) WHERE id=%s", $id ) );
				}
				return $match;
			}
		);
		$this->audit->record( $valid ? 'verification_passed' : 'verification_failed', $session );
		if ( ! $valid ) {
			$this->limiter->allow( 'failed:' . $session, 100000, 3600 );
		}
		if ( $valid ) {
			$flow = $c->row( $db->prepare( "SELECT purpose FROM `$flows` WHERE id=%s AND session_hash=%s", $id, $session ) );
			if ( $flow && 'checkout' === $flow['purpose'] ) {
				do_action( 'zeg_checkout_verified', $session );
			}
		}
		return $valid;
	}

	public function resend( array $flow, string $email, string $ip ): string {
		if ( ! hash_equals( $flow['email_hash'], $this->crypto->digest( 'email', Email::normalize( $email ) ) ) ) {
			throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
		}
		return $this->issue( $email, $flow['purpose'], $ip, $flow );
	}

	public function cancel( string $id, ?int $generation = null ): void {
		$session = $this->sessions->current();
		$c       = $this->connection;
		$c->transaction(
			function () use ( $c, $session, $id, $generation ): void {
				$this->lock_session( $session );
				$flows      = $c->table( 'flows' );
				$proofs     = $c->table( 'proofs' );
				$challenges = $c->table( 'challenges' );
				$condition  = null === $generation ? '' : $c->db->prepare( ' AND generation=%d', $generation );
				if ( 1 !== $c->execute( $c->db->prepare( "UPDATE `$flows` SET cancelled=1 WHERE id=%s AND session_hash=%s AND cancelled=0 $condition", $id, $session ) ) ) {
						throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
				}
				$c->execute( $c->db->prepare( "DELETE FROM `$proofs` WHERE flow_id=%s AND session_hash=%s", $id, $session ) );
				$c->execute( $c->db->prepare( "UPDATE `$challenges` SET consumed=1 WHERE flow_id=%s", $id ) );
			}
		);
		$this->audit->record( 'flow_cancelled', $session );
	}

	public function change_email( array $flow, string $email, string $ip ): string {
		$session = $this->sessions->current();
		$this->limiter->enforce( 'changes:' . $session, $this->configuration->security()['changes_hour'], 3600 );
		$this->cancel( $flow['id'], (int) $flow['generation'] );
		$this->audit->record( 'email_changed', $session );
		return $this->issue( $email, $flow['purpose'], $ip );
	}

	public function flow_verified( array $flow ): bool {
		$c     = $this->connection;
		$table = $c->table( 'proofs' );
		return null !== $c->row( $c->db->prepare( "SELECT flow_id FROM `$table` WHERE flow_id=%s AND session_hash=%s AND email_hash=%s AND purpose=%s AND consumed=0 AND expires_at>UTC_TIMESTAMP()", $flow['id'], $this->sessions->current(), $flow['email_hash'], $flow['purpose'] ) );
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

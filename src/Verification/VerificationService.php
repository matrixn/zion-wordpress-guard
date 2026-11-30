<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Verification;

use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Mail\DeliveryEngine;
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
		private readonly DeliveryEngine $mailer,
		private readonly Logger $audit,
		private readonly Configuration $configuration,
		private readonly SendPolicy $send_policy,
		private readonly EmailScreening $screening
	) {}

	/** @param-out array{generation: int, otp_length: int, resend_at: int} $generation_info */
	public function issue( string $email, string $purpose, string $ip, ?array $expected = null, ?array &$generation_info = null ): string {
		$purpose    = Email::purpose( $purpose );
		$session    = $this->sessions->current();
		$email      = $this->screening->accept( $email, $session );
		$email_hash = $this->crypto->digest( 'email', $email );
		$this->send_policy->reserve( $email_hash, $session, $purpose, $ip );
		$c          = $this->connection;
		$db         = $c->db;
		$flows      = $c->table( 'flows' );
		$challenges = $c->table( 'challenges' );
		$proofs     = $c->table( 'proofs' );
		$otp        = '';
		$length     = $this->configuration->otp_length();
		$result     = $c->transaction(
			function () use ( $c, $db, $flows, $challenges, $proofs, $email_hash, $email, $session, $purpose, &$otp, $expected, $length ): array {
				$this->lock_session( $session );
				$flow   = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE session_hash=%s AND email_hash=%s AND purpose=%s AND ((cancelled=0 AND expires_at>UTC_TIMESTAMP()) OR lock_until>UTC_TIMESTAMP()) ORDER BY created_at DESC LIMIT 1 FOR UPDATE", $session, $email_hash, $purpose ) );
				$p      = $this->configuration->security();
				$limits = $this->configuration->control();
				if ( $expected && ( ! $flow || $flow['id'] !== $expected['id'] || (int) $flow['generation'] !== (int) $expected['generation'] ) ) {
					throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
				}
				if ( $flow && ( ( $flow['lock_until'] && $flow['lock_until'] > gmdate( 'Y-m-d H:i:s' ) ) || (int) $flow['resends'] >= $p['resends'] || (int) $flow['failed_attempts'] >= $p['failures'] ) ) {
					$until = $flow['lock_until'] ?? $flow['expires_at'];
					throw new PublicFailure( 'zeg_flow_limited', __( 'This verification cannot send another code. Please wait and start again.', 'zion-email-guard' ), 429, max( 1, (int) strtotime( $until . ' UTC' ) - time() ) );
				}
				$id         = $flow ? $flow['id'] : $this->crypto->token();
				$otp        = $this->crypto->otp( $length );
				$generation = $flow ? (int) $flow['generation'] + 1 : 1;
				$origin     = $flow ? (int) strtotime( $flow['created_at'] . ' UTC' ) : time();
				$expiry     = min( $origin + $limits['flow_lifetime'], time() + $limits['otp_expiry'] );
				if ( $expiry <= time() + 15 ) {
					throw new PublicFailure( 'zeg_flow_unavailable', __( 'This verification has reached its maximum lifetime. Start again with a fresh code.', 'zion-email-guard' ) );
				}
				$deadline = gmdate( 'Y-m-d H:i:s', $expiry );
				$c->execute( $db->prepare( "INSERT INTO `$flows` (id,session_hash,email_hash,purpose,generation,created_at,expires_at,challenge_expires_at) VALUES (%s,%s,%s,%s,%d,UTC_TIMESTAMP(),%s,%s) ON DUPLICATE KEY UPDATE generation=VALUES(generation),resends=resends+1,expires_at=VALUES(expires_at),challenge_expires_at=VALUES(challenge_expires_at),verified_at=NULL", $id, $session, $email_hash, $purpose, $generation, $deadline, $deadline ) );
				$c->execute( $db->prepare( "DELETE FROM `$proofs` WHERE flow_id=%s", $id ) );
				$c->execute( $db->prepare( "INSERT INTO `$challenges` (flow_id,generation,otp_hash,expires_at,consumed) VALUES (%s,%d,%s,%s,2)", $id, $generation, $this->crypto->digest( 'otp:' . $id . ':' . $generation, $otp ), $deadline ) );
				$delivery = $this->mailer->reserve( $id, $generation, $purpose, $email );
				$context  = $this->mailer->context( $delivery );
				$this->audit->record( 'verification_requested', $session, $context );
				$this->audit->record( 'otp_generated', $session, $context );
				if ( $flow ) {
					$this->audit->record( 'otp_resend', $session, $context );
					$this->audit->record( 'otp_invalidated', $session, array_replace( $context, array( 'generation' => $generation - 1 ) ) );
				}
				return array( $id, $generation, (int) $delivery['id'], $context, time() + $p['cooldown'] );
			}
		);
		list( $id, $generation, $delivery_id, $context, $resend_at ) = $result;
		if ( ! is_int( $generation ) || ! is_int( $resend_at ) ) {
			throw new RuntimeException( 'Challenge generation unavailable.' );
		}
		$sent = false;
		try {
			$sent = 'accepted' === $this->mailer->dispatch( $delivery_id, $email, $otp )->status;
		} finally {
			unset( $otp );
			$c->transaction(
				function () use ( $c, $db, $flows, $session, $challenges, $id, $generation, $sent ): void {
					$this->lock_session( $session );
					$current  = $c->row( $db->prepare( "SELECT generation,cancelled FROM `$flows` WHERE id=%s FOR UPDATE", $id ) );
					$activate = $sent && $current && ! (int) $current['cancelled'] && (int) $current['generation'] === $generation;
					$c->execute( $db->prepare( "UPDATE `$challenges` SET consumed=%d WHERE flow_id=%s AND generation=%d AND consumed=2", $activate ? 0 : 1, $id, $generation ) );
				}
			);
		}
		$this->audit->record( $sent ? 'challenge_issued' : 'request_denied', $session, $context );
		if ( ! $sent ) {
			throw new PublicFailure( 'zeg_mail_unavailable', __( 'We could not send your code. Please wait and try again.', 'zion-email-guard' ), 503, $this->configuration->security()['cooldown'] );
		}
		if ( 'checkout' === $purpose ) {
			do_action( 'zeg_checkout_code_sent', $session );
		}
		$generation_info = array(
			'generation' => $generation,
			'otp_length' => $length,
			'resend_at'  => $resend_at,
		);
		return $id;
	}

	public function verify( string $id, string $otp, ?int $generation = null ): bool {
		if ( ! preg_match( '/^[a-f0-9]{64}$/D', $id ) || ! preg_match( '/^[0-9]{6,8}$/D', $otp ) ) {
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
				$flow    = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE id=%s AND session_hash=%s AND cancelled=0 AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $session ) );
				$context = $flow ? $this->audit_context( $flow ) : array( 'flow_id' => $id );
				$this->audit->record( 'otp_entered', $session, $context );
				if ( ! $flow || ( null !== $generation && (int) $flow['generation'] !== $generation ) || ( $flow['lock_until'] && $flow['lock_until'] > gmdate( 'Y-m-d H:i:s' ) ) || (int) $flow['failed_attempts'] >= $this->configuration->security()['failures'] ) {
					$known = $c->row( $db->prepare( "SELECT session_hash,expires_at FROM `$flows` WHERE id=%s", $id ) );
					$event = $known && ! hash_equals( $known['session_hash'], $session ) ? 'session_mismatch' : ( $known && $known['expires_at'] <= gmdate( 'Y-m-d H:i:s' ) ? 'otp_expired' : 'replay_attempt' );
					$this->audit->record( $event, $session, $context );
					return false;
				}
				$challenge = $c->row( $db->prepare( "SELECT * FROM `$challenges` WHERE flow_id=%s AND generation=%d AND consumed=0 AND attempts<5 AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $id, $flow['generation'] ) );
				if ( ! $challenge ) {
					$this->audit->record( 'replay_attempt', $session, $context );
					return false;
				}
				$match = $this->crypto->matches( $challenge['otp_hash'], 'otp:' . $id . ':' . $flow['generation'], $otp );
				$c->execute( $db->prepare( "UPDATE `$challenges` SET attempts=attempts+1,consumed=%d WHERE flow_id=%s AND generation=%d", $match ? 1 : 0, $id, $flow['generation'] ) );
				if ( $match ) {
					$lifetime = $this->configuration->control()['proof_lifetime'];
					$c->execute( $db->prepare( "UPDATE `$flows` SET verified_at=UTC_TIMESTAMP(),associated_user=%d,expires_at=DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND) WHERE id=%s", get_current_user_id(), $lifetime, $id ) );
					$c->execute( $db->prepare( "INSERT INTO `$proofs` (flow_id,session_hash,email_hash,purpose,expires_at) VALUES (%s,%s,%s,%s,DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND))", $id, $session, $flow['email_hash'], $flow['purpose'], $lifetime ) );
				} else {
					$c->execute( $db->prepare( "UPDATE `$flows` SET failed_attempts=LEAST(failed_attempts+1,255) WHERE id=%s", $id ) );
					if ( (int) $flow['failed_attempts'] + 1 >= $this->configuration->security()['failures'] ) {
						$c->execute( $db->prepare( "UPDATE `$flows` SET lock_until=GREATEST(expires_at,DATE_ADD(UTC_TIMESTAMP(),INTERVAL %d SECOND)) WHERE id=%s", $this->configuration->control()['lockout'], $id ) );
					}
				}
				$this->audit->record( $match ? 'verification_passed' : 'verification_failed', $session, $context );
				return $match;
			}
		);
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

	public function resend( array $flow, string $email, string $ip, ?array &$generation_info = null ): string {
		if ( ! hash_equals( $flow['email_hash'], $this->crypto->digest( 'email', Email::normalize( $email ) ) ) ) {
			throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
		}
		return $this->issue( $email, $flow['purpose'], $ip, $flow, $generation_info );
	}

	public function cancel( string $id, ?int $generation = null ): void {
		$session = $this->sessions->current();
		$c       = $this->connection;
		$flows   = $c->table( 'flows' );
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
		$flow = $c->row( $c->db->prepare( "SELECT * FROM `$flows` WHERE id=%s AND session_hash=%s", $id, $session ) );
		$this->audit->record( 'flow_cancelled', $session, $flow ? $this->audit_context( $flow ) : array( 'flow_id' => $id ) );
	}

	public function change_email( array $flow, string $email, string $ip, ?array &$generation_info = null ): string {
		$this->abandon_hash( $flow['email_hash'], $flow['purpose'], $flow );
		return $this->issue( $email, $flow['purpose'], $ip, null, $generation_info );
	}

	/** Invalidate the previous address without sending mail, even after a page reload. */
	public function abandon_email( string $email, string $purpose ): void {
		$this->abandon_hash( $this->crypto->digest( 'email', Email::normalize( $email ) ), Email::purpose( $purpose ) );
	}

	private function abandon_hash( string $hash, string $purpose, ?array $expected = null ): void {
		$session = $this->sessions->current();
		$c       = $this->connection;
		$flows   = $c->table( 'flows' );
		$proofs  = $c->table( 'proofs' );
		$codes   = $c->table( 'challenges' );
		$ui      = $this->configuration->frontend();
		try {
			$this->audit->record( 'email_change_requested', $session, array( 'purpose' => $purpose ) );
			$this->limiter->enforce( 'changes:' . $session, max( 1, min( $ui['max_changes'], $this->configuration->security()['changes_hour'] ) ), 3600 );
			$c->transaction(
				function () use ( $c, $flows, $proofs, $codes, $session, $hash, $purpose, $ui, $expected ): void {
					$this->lock_session( $session );
					$flow = $c->row( $c->db->prepare( "SELECT * FROM `$flows` WHERE session_hash=%s AND email_hash=%s AND purpose=%s AND cancelled=0 ORDER BY created_at DESC LIMIT 1 FOR UPDATE", $session, $hash, $purpose ) );
					if ( $expected && ( ! $flow || $flow['id'] !== $expected['id'] || (int) $flow['generation'] !== (int) $expected['generation'] ) ) {
						throw new PublicFailure( 'zeg_flow_unavailable', __( 'Verification is unavailable or has expired. Request a new code.', 'zion-email-guard' ) );
					}
					$phase = ! $flow ? 'before' : ( $flow['expires_at'] <= gmdate( 'Y-m-d H:i:s' ) ? 'expired' : ( $this->flow_verified( $flow ) ? 'verified' : 'active' ) );
					if ( ! $ui['max_changes'] || ! $ui[ 'change_' . $phase ] ) {
						throw new PublicFailure( 'zeg_change_denied', __( 'You cannot change this email address at this stage.', 'zion-email-guard' ) );
					}
					if ( $flow ) {
						$c->execute( $c->db->prepare( "UPDATE `$flows` SET cancelled=1 WHERE id=%s", $flow['id'] ) );
						$c->execute( $c->db->prepare( "DELETE FROM `$proofs` WHERE flow_id=%s AND session_hash=%s AND submission_hash=''", $flow['id'], $session ) );
						$c->execute( $c->db->prepare( "UPDATE `$codes` SET consumed=1 WHERE flow_id=%s", $flow['id'] ) );
					}
					$this->audit->record( 'email_changed', $session, array( 'purpose' => $purpose ) );
				}
			);
		} catch ( \Throwable $error ) {
			$this->audit->record( 'email_change_denied', $session, array( 'purpose' => $purpose ) );
			throw $error;
		}
	}

	public function flow_verified( array $flow ): bool {
		$c     = $this->connection;
		$table = $c->table( 'proofs' );
		return null !== $c->row( $c->db->prepare( "SELECT flow_id FROM `$table` WHERE flow_id=%s AND session_hash=%s AND email_hash=%s AND purpose=%s AND consumed=0 AND submission_hash='' AND expires_at>UTC_TIMESTAMP()", $flow['id'], $this->sessions->current(), $flow['email_hash'], $flow['purpose'] ) );
	}

	public function authorize( string $email, string $purpose, bool $consume = false, string $cart = '', bool $claim_account = false, string $submission = '', bool $claim_submission = false ): bool {
		$email_hash = $this->crypto->digest( 'email', Email::normalize( $email ) );
		$purpose    = Email::purpose( $purpose );
		$session    = $this->sessions->current();
		$c          = $this->connection;
		$db         = $c->db;
		$table      = $c->table( 'proofs' );
		return $c->transaction(
			function () use ( $c, $db, $table, $email_hash, $session, $purpose, $consume, $cart, $claim_account, $submission, $claim_submission ): bool {
				$this->lock_session( $session );
				$proof           = $c->row( $db->prepare( "SELECT flow_id,cart_hash,account_claimed,submission_hash FROM `$table` WHERE session_hash=%s AND email_hash=%s AND purpose=%s AND consumed=0 AND expires_at>UTC_TIMESTAMP() LIMIT 1 FOR UPDATE", $session, $email_hash, $purpose ) );
				$cart_hash       = '' === $cart ? '' : $this->crypto->digest( 'checkout-cart', $cart );
				$submission_hash = '' === $submission ? '' : $this->crypto->digest( 'checkout-submit', $submission );
				if ( ! $proof || ( '' !== $proof['submission_hash'] && ! hash_equals( $proof['submission_hash'], $submission_hash ) ) || ( '' !== $cart_hash && '' !== $proof['cart_hash'] && ! hash_equals( $proof['cart_hash'], $cart_hash ) ) || ( $claim_account && (int) $proof['account_claimed'] ) ) {
					$this->audit->record(
						'proof_denied',
						$session,
						array(
							'purpose'        => $purpose,
							'recipient_hash' => $email_hash,
							'reason'         => 'unverified',
						)
					);
					$this->audit->record(
						$purpose . '_blocked',
						$session,
						array(
							'purpose'        => $purpose,
							'recipient_hash' => $email_hash,
							'reason'         => 'unverified',
						)
					);
					return false;
				}
				if ( '' !== $cart_hash && '' === $proof['cart_hash'] ) {
					$c->execute( $db->prepare( "UPDATE `$table` SET cart_hash=%s WHERE flow_id=%s", $cart_hash, $proof['flow_id'] ) );
				}
				if ( $claim_submission && '' !== $submission_hash && '' === $proof['submission_hash'] ) {
					$c->execute( $db->prepare( "UPDATE `$table` SET submission_hash=%s WHERE flow_id=%s", $submission_hash, $proof['flow_id'] ) );
				}
				if ( $claim_account ) {
					$c->execute( $db->prepare( "UPDATE `$table` SET account_claimed=1 WHERE flow_id=%s", $proof['flow_id'] ) );
				}
				$flows   = $c->table( 'flows' );
				$flow    = $c->row( $db->prepare( "SELECT * FROM `$flows` WHERE id=%s", $proof['flow_id'] ) );
				$context = $flow ? $this->audit_context( $flow ) : array(
					'flow_id'        => $proof['flow_id'],
					'purpose'        => $purpose,
					'recipient_hash' => $email_hash,
				);
				$this->audit->record( 'proof_reserved', $session, $context );
				if ( $consume ) {
					if ( 1 !== $c->execute( $db->prepare( "UPDATE `$table` SET consumed=1 WHERE flow_id=%s AND consumed=0", $proof['flow_id'] ) ) ) {
						throw new RuntimeException( 'Proof consumption unavailable.' );
					}
					$this->audit->record( 'proof_consumed', $session, $context );
				}
				$this->audit->record( 'proof_authorized', $session, $context );
				$this->audit->record( $purpose . '_allowed', $session, $context );
				return true;
			}
		);
	}

	private function audit_context( array $flow ): array {
		$c     = $this->connection;
		$table = $c->table( 'deliveries' );
		$row   = $c->row( $c->db->prepare( "SELECT * FROM `$table` WHERE flow_id=%s AND generation=%d ORDER BY id DESC LIMIT 1", $flow['id'], $flow['generation'] ) );
		return $row && $row['message_id'] ? $this->mailer->context( $row ) : array(
			'flow_id'        => $flow['id'],
			'generation'     => (int) $flow['generation'],
			'purpose'        => $flow['purpose'],
			'recipient_hash' => $flow['email_hash'],
		);
	}

	public function record_remembered_checkout( string $email ): void {
		$this->audit->record(
			'checkout_allowed',
			$this->crypto->digest( 'identity-checkout', (string) get_current_user_id() ),
			array(
				'purpose'        => 'checkout',
				'recipient_hash' => $this->crypto->digest( 'email', Email::normalize( $email ) ),
				'reason'         => 'accepted',
			)
		);
	}

	public function record_provisioning( string $purpose ): void {
		$this->audit->record(
			'administrative_bypass',
			$this->crypto->digest( 'provisioning', (string) get_current_user_id() ),
			array(
				'purpose' => $purpose,
				'reason'  => 'manual',
			)
		);
	}

	public function associate( string $email, string $purpose, int $user_id, int $order_id, string $submission ): void {
		$c       = $this->connection;
		$f       = $c->table( 'flows' );
		$p       = $c->table( 'proofs' );
		$claimed = '' === $submission ? '' : $this->crypto->digest( 'checkout-submit', $submission );
		$c->execute( $c->db->prepare( "UPDATE `$f` f JOIN `$p` p ON p.flow_id=f.id SET f.associated_user=IF(%d>0,%d,f.associated_user),f.associated_order=IF(%d>0,%d,f.associated_order) WHERE p.session_hash=%s AND p.email_hash=%s AND p.purpose=%s AND p.submission_hash=%s AND p.expires_at>UTC_TIMESTAMP() AND (p.consumed=1 OR p.submission_hash<>'')", $user_id, $user_id, $order_id, $order_id, $this->sessions->current(), $this->crypto->digest( 'email', Email::normalize( $email ) ), $purpose, $claimed ) );
	}

	public function rejected( string $purpose, string $reason ): void {
		$purpose = Email::purpose( $purpose );
		try {
			$subject = $this->sessions->current();
		} catch ( \Throwable ) {
			$subject = $this->crypto->digest( 'system', 'unbound-request' );
		}
		$this->audit->record(
			$purpose . '_blocked',
			$subject,
			array(
				'purpose' => $purpose,
				'reason'  => $reason,
			)
		);
		if ( 'origin' === $reason ) {
			$this->audit->record(
				'origin_denied',
				$subject,
				array(
					'purpose' => $purpose,
					'reason'  => $reason,
				)
			);
		}
	}

	private function lock_session( string $session ): void {
		$c     = $this->connection;
		$table = $c->table( 'sessions' );
		if ( ! $c->row( $c->db->prepare( "SELECT token_hash FROM `$table` WHERE token_hash=%s AND expires_at>UTC_TIMESTAMP() FOR UPDATE", $session ) ) ) {
			throw new RuntimeException( 'Verification session expired.' );
		}
	}
}

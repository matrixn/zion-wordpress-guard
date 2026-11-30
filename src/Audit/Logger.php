<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Audit;

use InvalidArgumentException;
use RuntimeException;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Settings\Configuration;

final class Logger {
	public const EVENTS      = array( 'challenge_issued', 'verification_failed', 'verification_passed', 'proof_authorized', 'proof_denied', 'rate_limited', 'mail_failed', 'session_ready', 'session_created', 'session_replaced', 'request_denied', 'origin_denied', 'csrf_denied', 'payload_denied', 'handle_denied', 'email_accepted', 'email_rejected', 'dns_unavailable', 'turnstile_required', 'turnstile_accepted', 'turnstile_rejected', 'turnstile_unavailable', 'flow_cancelled', 'email_changed', 'policy_updated', 'verification_requested', 'otp_generated', 'mail_attempted', 'mail_accepted', 'mail_uncertain', 'mail_delivered', 'mail_bounced', 'mail_deferred', 'otp_entered', 'otp_expired', 'otp_resend', 'otp_invalidated', 'proof_reserved', 'proof_consumed', 'email_change_requested', 'email_change_denied', 'session_mismatch', 'replay_attempt', 'suspicious_request', 'registration_allowed', 'registration_blocked', 'checkout_allowed', 'checkout_blocked', 'administrative_bypass', 'configuration_changed', 'logs_exported', 'recipient_accessed', 'retention_cleanup', 'key_rotation', 'template_preview', 'test_email_requested' );
	private const AGGREGATED = array( 'proof_reserved', 'proof_denied', 'proof_authorized', 'rate_limited', 'request_denied', 'origin_denied', 'csrf_denied', 'payload_denied', 'handle_denied', 'session_mismatch', 'replay_attempt', 'suspicious_request', 'registration_blocked', 'checkout_blocked', 'checkout_allowed', 'otp_expired', 'session_ready', 'admin_access_denied' );
	public function __construct( private readonly Connection $connection ) {}

	private function crypto(): Crypto {
		return new Crypto( wp_salt( 'auth' ) );
	}

	public function record( string $event, string $subject_hash, array $context = array() ): void {
		if ( ! in_array( $event, self::events(), true ) || ! preg_match( '/^[a-f0-9]{64}$/D', $subject_hash ) ) {
			throw new InvalidArgumentException( 'Invalid audit event.' );
		}
		if ( array_diff( array_keys( $context ), array( 'reason', 'correlation_id', 'flow_id', 'generation', 'purpose', 'recipient_hash', 'metadata' ) ) ) {
			throw new InvalidArgumentException( 'Unsupported audit context.' );
		}
		$reason = $context['reason'] ?? match ( $event ) {
			'csrf_denied' => 'csrf', 'origin_denied' => 'origin', 'rate_limited' => 'limit',
			'verification_failed', 'payload_denied', 'request_denied' => 'invalid',
			'session_mismatch' => 'mismatch', 'replay_attempt' => 'consumed', 'otp_expired' => 'expired',
			default => 'none',
		};
		if ( ! in_array( $reason, array( 'none', 'transport_false', 'transport_exception', 'interrupted', 'stale_generation', 'expired', 'mismatch', 'invalid', 'consumed', 'changed', 'retention', 'manual', 'provider_confirmed', 'key_changed', 'limit', 'origin', 'csrf', 'unverified', 'accepted', 'test' ), true ) ) {
			throw new InvalidArgumentException( 'Unsupported audit reason.' );
		}
		foreach ( array( 'flow_id', 'recipient_hash' ) as $key ) {
			if ( isset( $context[ $key ] ) && ( ! is_string( $context[ $key ] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $context[ $key ] ) ) ) {
				throw new InvalidArgumentException( 'Invalid audit reference.' );
			}
		}
		if ( isset( $context['correlation_id'] ) && ( ! is_string( $context['correlation_id'] ) || ! preg_match( '/^[a-zA-Z0-9@.<>_-]{1,150}$/D', $context['correlation_id'] ) ) ) {
			throw new InvalidArgumentException( 'Invalid correlation.' );
		}
		if ( isset( $context['purpose'] ) && ! in_array( $context['purpose'], array( 'registration', 'checkout', 'test' ), true ) ) {
			throw new InvalidArgumentException( 'Invalid audit purpose.' );
		}
		$metadata = $context['metadata'] ?? array();
		if ( ! is_array( $metadata ) || array_diff( array_keys( $metadata ), array( 'count', 'delivery_id', 'from_id', 'to_id', 'target_user' ) ) ) {
			throw new InvalidArgumentException( 'Unsupported audit metadata.' );
		}
		foreach ( $metadata as $value ) {
			if ( ! is_int( $value ) || $value < 0 ) {
				throw new InvalidArgumentException( 'Invalid audit metadata.' );
			}
		}
		$user_id = get_current_user_id();
		try {
			$ip = ( new ClientIp( new Configuration() ) )->extract( $_SERVER );
		} catch ( \Throwable ) {
			$ip = 'unavailable';
		}
		$row = array(
			'event'          => $event,
			'subject_hash'   => $subject_hash,
			'created_at'     => gmdate( 'Y-m-d H:i:s' ),
			'severity'       => match ( $event ) {
				'integrity_failed' => 'critical',
				'exemption_granted', 'administrative_bypass', 'replay_attempt', 'session_mismatch' => 'high',
				'configuration_changed', 'logs_exported', 'recipient_accessed', 'locks_cleared', 'flow_cancelled', 'proof_revoked', 'exemption_removed' => 'notice',
				default => preg_match( '/failed|denied|blocked|uncertain|suspicious|limited|unavailable|bounced/', $event ) ? 'warning' : 'info',
			},
			'reason'         => $reason,
			'correlation_id' => $context['correlation_id'] ?? '',
			'flow_id'        => $context['flow_id'] ?? '',
			'generation'     => max( 0, min( 2147483647, (int) ( $context['generation'] ?? 0 ) ) ),
			'purpose'        => $context['purpose'] ?? '',
			'recipient_hash' => $context['recipient_hash'] ?? '',
			'actor_type'     => $user_id ? ( current_user_can( 'manage_options' ) ? 'admin' : 'user' ) : ( defined( 'WP_CLI' ) && WP_CLI ? 'system' : 'guest' ),
			'user_id'        => $user_id,
			'request_hash'   => $this->crypto()->digest( 'audit-ip', $ip ),
			'metadata'       => (string) wp_json_encode( $metadata ),
		);
		$c = $this->connection;
		$c->transaction(
			function () use ( $c, $row, $event, $reason ): void {
				$heads = $c->table( 'audit_head' );
				$head  = $c->row( "SELECT * FROM `$heads` WHERE id=1 FOR UPDATE" );
				if ( ! $head ) {
						throw new RuntimeException( 'Audit integrity state unavailable.' );
				}
				$bucket  = $this->crypto()->digest( 'audit-bucket', $event . '|' . $reason . '|' . $row['purpose'] . '|' . gmdate( 'YmdHi' ) );
				$counts  = $c->table( 'audit_counts' );
				$counter = in_array( $event, self::AGGREGATED, true ) ? $c->row( $c->db->prepare( "SELECT * FROM `$counts` WHERE bucket_hash=%s FOR UPDATE", $bucket ) ) : null;
				if ( $counter ) {
					if ( ! hash_equals( $counter['mac'], $this->counter_mac( $counter ) ) ) {
						throw new RuntimeException( 'Audit counter integrity failure.' );
					}
					++$counter['hits'];
					$c->execute( $c->db->prepare( "UPDATE `$counts` SET hits=%d,mac=%s WHERE bucket_hash=%s", $counter['hits'], $this->counter_mac( $counter ), $bucket ) );
					return;
				}
				$row['prev_hash']  = $head['last_hash'];
				$row['entry_hash'] = $this->entry_mac( $row );
				if ( false === $c->db->insert( $c->table( 'audit' ), $row ) ) {
					throw new RuntimeException( 'Audit storage unavailable.' );
				}
				$id = (int) $c->db->insert_id;
				$c->execute( $c->db->prepare( "UPDATE `$heads` SET last_id=%d,last_hash=%s WHERE id=1", $id, $row['entry_hash'] ) );
				if ( in_array( $event, self::AGGREGATED, true ) ) {
					$counter        = array(
						'bucket_hash' => $bucket,
						'event_id'    => $id,
						'hits'        => 1,
						'expires_at'  => gmdate( 'Y-m-d H:i:s', time() + 90 * DAY_IN_SECONDS ),
					);
					$counter['mac'] = $this->counter_mac( $counter );
					if ( false === $c->db->insert( $counts, $counter ) ) {
						throw new RuntimeException( 'Audit counter storage unavailable.' );
					}
				}
			}
		);
	}

	public static function events(): array {
		return array_merge( self::EVENTS, array( 'proof_revoked', 'locks_cleared', 'exemption_granted', 'exemption_removed', 'integrity_failed', 'admin_access_denied' ) );
	}

	private function counter_mac( array $row ): string {
		return $this->crypto()->digest( 'audit-counter', implode( '|', array( $row['bucket_hash'], $row['event_id'], $row['hits'], $row['expires_at'] ) ) );
	}

	private function entry_mac( array $row ): string {
		unset( $row['id'], $row['entry_hash'] );
		ksort( $row );
		return $this->crypto()->digest( 'audit-entry-v1', (string) wp_json_encode( array_map( 'strval', $row ) ) );
	}

	/** Bounded segment check; continue with cursor until complete. Legacy unsigned rows are excluded. */
	public function integrity( int $after = 0, int $limit = 500 ): array {
		$c     = $this->connection;
		$table = $c->table( 'audit' );
		$heads = $c->table( 'audit_head' );
		return $c->transaction(
			function () use ( $c, $table, $heads, $after, $limit ): array {
				$head = $c->row( "SELECT * FROM `$heads` WHERE id=1 FOR UPDATE" );
				if ( ! $head ) {
						throw new RuntimeException( 'Audit head unavailable.' );
				}
				$previous     = $after > 0 ? $c->row( $c->db->prepare( "SELECT entry_hash FROM `$table` WHERE id=%d", $after ) ) : null;
				$hash         = $previous['entry_hash'] ?? $head['anchor_hash'];
				$cursor       = max( $after, (int) $head['anchor_id'] );
				$rows         = $c->rows( $c->db->prepare( "SELECT * FROM `$table` WHERE id>%d ORDER BY id LIMIT %d", $cursor, max( 1, min( 500, $limit ) ) ) );
				$counts_table = $c->table( 'audit_counts' );
				$last         = $rows ? (int) end( $rows )['id'] : $cursor;
				$counters     = $c->rows( $c->db->prepare( "SELECT * FROM `$counts_table` WHERE event_id>%d AND event_id<=%d ORDER BY event_id LIMIT 500", $cursor, $last ) );
				$counters     = array_column( $counters, null, 'event_id' );
				foreach ( $rows as $row ) {
					if ( '' !== $row['entry_hash'] && in_array( $row['event'], self::AGGREGATED, true ) && ( ! isset( $counters[ $row['id'] ] ) || ! hash_equals( $counters[ $row['id'] ]['mac'], $this->counter_mac( $counters[ $row['id'] ] ) ) ) ) {
						return array(
							'valid'    => false,
							'cursor'   => $cursor,
							'complete' => false,
						);
					}
					if ( '' !== $row['entry_hash'] && ( ! hash_equals( $hash, $row['prev_hash'] ) || ! hash_equals( $row['entry_hash'], $this->entry_mac( $row ) ) ) ) {
						return array(
							'valid'    => false,
							'cursor'   => $cursor,
							'complete' => false,
						);
					}
					$hash   = '' !== $row['entry_hash'] ? $row['entry_hash'] : $hash;
					$cursor = (int) $row['id'];
				}
				$complete = $cursor >= (int) $head['last_id'];
				return array(
					'valid'    => $complete ? hash_equals( $hash, $head['last_hash'] ) : count( $rows ) === max( 1, min( 500, $limit ) ),
					'cursor'   => $cursor,
					'complete' => $complete,
				);
			}
		);
	}

	public function cleanup( int $days ): int {
		$c = $this->connection;
		return $c->transaction(
			function () use ( $c, $days ): int {
				$table = $c->table( 'audit' );
				$heads = $c->table( 'audit_head' );
				$c->row( "SELECT * FROM `$heads` WHERE id=1 FOR UPDATE" );
				if ( ! $this->integrity()['valid'] ) {
					throw new RuntimeException( 'Audit retention stopped after integrity failure.' );
				}
				$rows  = $c->rows( $c->db->prepare( "SELECT id,created_at,entry_hash FROM `$table` ORDER BY id LIMIT 500" ) );
				$count = 0;
				foreach ( $rows as $row ) {
					if ( $row['created_at'] >= gmdate( 'Y-m-d H:i:s', time() - max( 1, min( 90, $days ) ) * DAY_IN_SECONDS ) ) {
						break;
					}
					if ( '' !== $row['entry_hash'] ) {
						$c->execute( $c->db->prepare( "UPDATE `$heads` SET anchor_id=%d,anchor_hash=%s WHERE id=1", $row['id'], $row['entry_hash'] ) );
					}
					$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE id=%d", $row['id'] ) );
					$counts = $c->table( 'audit_counts' );
					$c->execute( $c->db->prepare( "DELETE FROM `$counts` WHERE event_id=%d", $row['id'] ) );
					++$count;
				}
				return $count;
			}
		);
	}
}

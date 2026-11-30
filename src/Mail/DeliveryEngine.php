<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Audit\Recipients;
use Zion\EmailGuard\Contracts\EmailSender;
use Zion\EmailGuard\Contracts\DeliveryReceiptVerifier;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;

final class DeliveryEngine {
	public function __construct( private readonly Connection $connection, private readonly EmailSender $sender, private readonly Crypto $crypto, private readonly Logger $audit, private readonly Recipients $recipients ) {}

	/** Reserve inside the flow transaction. No OTP, subject or message body enters storage. */
	public function reserve( string $flow, int $generation, string $purpose, string $email ): array {
		$recipient = $this->recipients->remember( $email );
		$host      = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$host      = preg_match( '/^[a-z0-9.-]+$/D', $host ) ? $host : 'site.invalid';
		$row       = array(
			'flow_id'        => $flow,
			'generation'     => $generation,
			'purpose'        => $purpose,
			'recipient_hash' => $recipient,
			'message_id'     => $this->crypto->token() . '@' . $host,
			'status'         => 'pending',
			'reason'         => 'none',
			'template_key'   => 'test' === $purpose ? 'dummy-otp' : 'verification-otp',
			'subject_kind'   => '' !== ( new EmailTemplate() )->settings()['subject'] ? 'custom' : 'default',
			'created_at'     => gmdate( 'Y-m-d H:i:s' ),
			'updated_at'     => gmdate( 'Y-m-d H:i:s' ),
		);
		if ( false === $this->connection->db->insert( $this->connection->table( 'deliveries' ), $row ) ) {
			throw new RuntimeException( 'Mail reservation unavailable.' );
		}
		$row['id'] = (int) $this->connection->db->insert_id;
		return $row;
	}

	public function context( array $row, string $reason = 'none' ): array {
		return array(
			'flow_id'        => $row['flow_id'],
			'generation'     => (int) $row['generation'],
			'purpose'        => $row['purpose'],
			'recipient_hash' => $row['recipient_hash'],
			'correlation_id' => $row['message_id'],
			'reason'         => $reason,
			'metadata'       => array( 'delivery_id' => (int) $row['id'] ),
		);
	}

	public function dispatch( int $id, string $email, string $otp ): TransportResult {
		$c = $this->connection;
		if ( $c->in_transaction() ) {
			throw new RuntimeException( 'Mail transport cannot run inside a transaction.' );
		}
		$table = $c->table( 'deliveries' );
		$row   = $c->transaction(
			function () use ( $c, $table, $id, $email ): ?array {
				$row = $c->row( $c->db->prepare( "SELECT * FROM `$table` WHERE id=%d FOR UPDATE", $id ) );
				if ( ! $row || 'pending' !== $row['status'] || ! hash_equals( $row['recipient_hash'], $this->crypto->digest( 'email', \Zion\EmailGuard\Verification\Email::normalize( $email ) ) ) ) {
						return null;
				}
				if ( 1 !== $c->execute( $c->db->prepare( "UPDATE `$table` SET status='sending',updated_at=UTC_TIMESTAMP() WHERE id=%d AND status='pending'", $id ) ) ) {
					throw new RuntimeException( 'Mail claim unavailable.' );
				}
				$this->audit->record( 'mail_attempted', $row['recipient_hash'], $this->context( $row ) );
				return $row;
			}
		);
		if ( ! $row ) {
			return new TransportResult( 'uncertain', 'interrupted' ); // Never send an already claimed reservation twice.
		}
		try {
			$result = $this->sender->send( $email, $otp, $row['message_id'] );
		} catch ( \Throwable ) {
			$result = new TransportResult( 'uncertain', 'transport_exception' );
		} finally {
			unset( $otp );
		}
		$c->transaction(
			function () use ( $c, $table, $row, $result ): void {
				if ( 1 !== $c->execute( $c->db->prepare( "UPDATE `$table` SET status=%s,reason=%s,updated_at=UTC_TIMESTAMP() WHERE id=%d AND status='sending'", $result->status, $result->reason, $row['id'] ) ) ) {
						throw new RuntimeException( 'Mail outcome unavailable.' );
				}
				$this->audit->record( 'mail_' . ( 'failed' === $result->status ? 'failed' : $result->status ), $row['recipient_hash'], $this->context( $row, $result->reason ) );
			}
		);
		return $result;
	}

	/** No public webhook: only a configured, signature-validating trusted PHP adapter may call this. */
	public function receipt( DeliveryReceiptVerifier $verifier, array $payload, string $signature ): bool {
		$receipt = $verifier->verify( $payload, $signature );
		if ( ! $receipt || ! in_array( $receipt['status'] ?? '', array( 'delivered', 'bounced', 'deferred' ), true ) || ! is_string( $receipt['message_id'] ?? null ) || strlen( $receipt['message_id'] ) > 150 ) {
			return false;
		}
		$c     = $this->connection;
		$table = $c->table( 'deliveries' );
		return $c->transaction(
			function () use ( $c, $table, $receipt ): bool {
				$row = $c->row( $c->db->prepare( "SELECT * FROM `$table` WHERE message_id=%s FOR UPDATE", $receipt['message_id'] ) );
				if ( ! $row || ! in_array( $row['status'], array( 'accepted', 'uncertain', 'deferred' ), true ) || $row['status'] === $receipt['status'] ) {
						return false;
				}
				$c->execute( $c->db->prepare( "UPDATE `$table` SET status=%s,reason='provider_confirmed',updated_at=UTC_TIMESTAMP() WHERE id=%d", $receipt['status'], $row['id'] ) );
				$this->audit->record( 'mail_' . $receipt['status'], $row['recipient_hash'], $this->context( $row, 'provider_confirmed' ) );
				return true;
			}
		);
	}

	public function recover(): int {
		$c          = $this->connection;
		$table      = $c->table( 'deliveries' );
		$challenges = $c->table( 'challenges' );
		return $c->transaction(
			function () use ( $c, $table, $challenges ): int {
				$rows = $c->db->get_results( "SELECT * FROM `$table` WHERE status IN ('pending','sending') AND created_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL 15 MINUTE) ORDER BY id LIMIT 100 FOR UPDATE", ARRAY_A );
				if ( $c->db->last_error ) {
						throw new RuntimeException( 'Mail recovery unavailable.' );
				}
				foreach ( $rows as $row ) {
					$c->execute( $c->db->prepare( "UPDATE `$table` SET status='uncertain',reason='interrupted',updated_at=UTC_TIMESTAMP() WHERE id=%d", $row['id'] ) );
					$c->execute( $c->db->prepare( "UPDATE `$challenges` SET consumed=1 WHERE flow_id=%s AND generation=%d AND consumed=2", $row['flow_id'], $row['generation'] ) );
					if ( '' !== $row['recipient_hash'] && '' !== (string) $row['message_id'] ) {
						$this->audit->record( 'mail_uncertain', $row['recipient_hash'], $this->context( $row, 'interrupted' ) );
					}
				}
				return count( $rows );
			}
		);
	}
}

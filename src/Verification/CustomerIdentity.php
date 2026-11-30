<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Verification;

use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Settings\Configuration;

final class CustomerIdentity {
	private const META = '_zeg_verified_email_v1';

	public function __construct( private readonly Crypto $crypto, private readonly Configuration $configuration, private readonly ?\Zion\EmailGuard\Database\Connection $connection = null ) {}

	public function register(): void {
		add_action( 'profile_update', array( $this, 'invalidate_changed_email' ), 10, 2 );
	}

	public function invalidate_changed_email( int $user_id, \WP_User $previous ): void {
		$user = get_userdata( $user_id );
		if ( $user && strcasecmp( $previous->user_email, $user->user_email ) !== 0 ) {
			delete_user_meta( $user_id, self::META );
		}
	}

	public function remember( int $user_id, string $email, string $purpose = 'registration' ): void {
		$this->remember_verified_hash( $user_id, $this->crypto->digest( 'email', Email::normalize( $email ) ), $purpose );
	}

	public function remember_verified_hash( int $user_id, string $email_hash, string $purpose = 'checkout' ): void {
		$user = get_userdata( $user_id );
		if ( ! $user || '' === $user->user_email ) {
			return;
		}
		$record        = array(
			'version' => 1,
			'email'   => $email_hash,
			'account' => $this->account( $user ),
			'at'      => time(),
			'purpose' => Email::purpose( $purpose ),
		);
		$record['mac'] = $this->sign( $user_id, $record );
		update_user_meta( $user_id, self::META, $record );
	}

	public function trusts( int $user_id, string $email ): bool {
		$mode = $this->configuration->identity_mode();
		$days = 'every' === $mode ? 0 : $this->configuration->identity_days();
		$user = $user_id > 0 && $days > 0 ? get_userdata( $user_id ) : false;
		if ( ! $user ) {
			return false;
		}
		$record = get_user_meta( $user_id, self::META, true );
		if ( ! is_array( $record ) || ! in_array( $record['purpose'] ?? '', array( 'registration', 'checkout' ), true ) || ( 'first' === $mode && 'checkout' !== $record['purpose'] ) || 1 !== ( $record['version'] ?? null ) || ! is_string( $record['email'] ?? null ) || ! is_string( $record['account'] ?? null ) || ! is_int( $record['at'] ?? null ) || $record['at'] > time() || $record['at'] <= time() - $days * DAY_IN_SECONDS ) {
			return false;
		}
		return is_string( $record['mac'] ?? null ) && hash_equals( $this->sign( $user_id, $record ), $record['mac'] )
			&& hash_equals( $this->account( $user ), $record['account'] )
			&& hash_equals( $this->crypto->digest( 'email', Email::normalize( $email ) ), $record['email'] );
	}

	private function account( \WP_User $user ): string {
		return $this->crypto->digest( 'identity-account', strtolower( trim( $user->user_email ) ) );
	}

	public function exempt( int $user_id, string $email ): bool {
		$user = $user_id > 0 && $this->connection ? get_userdata( $user_id ) : false;
		if ( ! $user || ! $this->connection || strtolower( trim( $user->user_email ) ) !== Email::normalize( $email ) ) {
			return false;
		}
		$c     = $this->connection;
		$table = $c->table( 'exemptions' );
		$row   = $c->row( $c->db->prepare( "SELECT account_hash FROM `$table` WHERE user_id=%d AND expires_at>UTC_TIMESTAMP()", $user_id ) );
		return $row && hash_equals( $row['account_hash'], $this->crypto->digest( 'exemption-account', strtolower( trim( $user->user_email ) ) ) );
	}

	private function sign( int $user_id, array $record ): string {
		return $this->crypto->digest( 'identity-v1', implode( '|', array( $user_id, $record['email'], $record['account'], $record['at'], $record['purpose'] ) ) );
	}
}

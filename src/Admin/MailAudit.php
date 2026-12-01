<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Throwable;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Mail\DeliveryEngine;
use Zion\EmailGuard\Mail\EmailTemplate;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\RateLimiting\SendPolicy;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;

final class MailAudit implements Integration {
	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit, private readonly DeliveryEngine $delivery, private readonly Limiter $limiter, private readonly SendPolicy $send_policy ) {}

	public function register(): void {
		add_action(
			'updated_option',
			function ( string $option ): void {
				if ( in_array( $option, array( 'zeg_mail', 'zeg_retention_days', 'zeg_journeys_enabled', 'zeg_checkout_mode', 'zeg_identity_days', 'zeg_identity_mode' ), true ) ) {
					$this->audit->record( 'configuration_changed', $this->actor(), array( 'reason' => 'changed' ) );
				}
			}
		);
	}

	private function actor(): string {
		return $this->crypto->digest( 'admin', (string) get_current_user_id() );
	}

	public function sanitize( mixed $input ): array {
		$old = ( new EmailTemplate() )->settings();
		if ( ! is_array( $input ) ) {
			return $old;
		}
		$result = array();
		foreach ( array( 'brand', 'subject', 'sender_name', 'sender_email', 'logo_url', 'locale', 'header', 'footer' ) as $key ) {
			$value          = is_string( $input[ $key ] ?? null ) ? $input[ $key ] : '';
			$result[ $key ] = substr( sanitize_text_field( $value ), 0, 'logo_url' === $key ? 2048 : 200 );
		}
		try {
			EmailTemplate::subject( $result['subject'], 'Site', 'Zion Email Guard' );
		} catch ( Throwable ) {
			$result['subject'] = $old['subject'];
			add_settings_error( 'zeg_mail', 'subject', __( 'Subject permits only {site_name} and {brand}.', 'zion-email-guard' ) );
		}
		if ( '' !== $result['sender_email'] && ! is_email( $result['sender_email'] ) ) {
			$result['sender_email'] = $old['sender_email'];
			add_settings_error( 'zeg_mail', 'sender', __( 'Enter a valid sender address.', 'zion-email-guard' ) );
		}
		$result['logo_url'] = 'https' === wp_parse_url( $result['logo_url'], PHP_URL_SCHEME ) ? esc_url_raw( $result['logo_url'], array( 'https' ) ) : '';
		$result['locale']   = in_array( $result['locale'], array( 'ro', 'en' ), true ) ? $result['locale'] : '';
		return $result;
	}

	public function send_test( string $input ): string {
		$email = Email::normalize( $input );
		$this->limiter->enforce( 'admin-mail:' . get_current_user_id(), 3, 3600 );
		$this->send_policy->reserve( $this->crypto->digest( 'email', $email ), $this->actor(), 'test', ( new \Zion\EmailGuard\Security\ClientIp( new \Zion\EmailGuard\Settings\Configuration() ) )->extract( $_SERVER ) );
		$row = $this->connection->transaction( fn(): array => $this->delivery->reserve( $this->crypto->token(), 0, 'test', $email ) );
		$this->audit->record( 'test_email_requested', $this->actor(), $this->delivery->context( $row, 'test' ) );
		$result = $this->delivery->dispatch( (int) $row['id'], $email, '123456' );
		return 'accepted' === $result->status ? __( 'Test accepted by transport. Inbox delivery is not confirmed. The dummy code grants no verification.', 'zion-email-guard' ) : __( 'Test failed or its transport result is uncertain. Inspect the delivery record.', 'zion-email-guard' );
	}
}

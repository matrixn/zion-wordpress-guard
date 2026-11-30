<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Database\Migrations;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Security\Crypto;

final class HealthCheck {
	public function __construct( private readonly Connection $connection, private readonly Configuration $configuration, private readonly Crypto $crypto ) {}

	public function inspect(): array {
		$config = $this->configuration;
		$policy = $config->security();
		$checks = array(
			'recipient_crypto' => ( new \Zion\EmailGuard\Audit\Recipients( $this->connection, $this->crypto, new \Zion\EmailGuard\Audit\Logger( $this->connection ) ) )->ready(),
			'php'              => version_compare( PHP_VERSION, '8.2', '>=' ),
			'https'            => 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME ),
			'schema'           => (int) get_option( 'zeg_schema_version', 0 ) === Migrations::VERSION,
			'cron'             => (bool) wp_next_scheduled( 'zeg_cleanup' ),
			'dns_config'       => ! $policy['dns_check'] || function_exists( 'dns_get_record' ),
			'turnstile_config' => 'disabled' === $policy['turnstile_mode'] || ( '' !== $policy['turnstile_site_key'] && $this->secret_available() ),
		);
		foreach ( array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles', 'recipients', 'audit_head', 'audit_counts', 'exemptions' ) as $name ) {
			$checks[ 'table_' . $name ] = 'InnoDB' === $this->connection->db->get_var( $this->connection->db->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s', $this->connection->table( $name ) ) );
		}
		return $checks;
	}

	public function warnings(): array {
		$warnings = array();
		if ( class_exists( 'WooCommerce' ) ) {
			$warnings[] = __( 'Review third-party express gateways before enabling them. Zion hides WooCommerce express blocks and protects native checkout routes. Disable standalone gateway endpoints unless the gateway explicitly integrates verification.', 'zion-email-guard' );
			if ( ! $this->configuration->supports_blocks() ) {
				$warnings[] = __( 'This WooCommerce version is outside the tested Blocks integration. Zion serves classic checkout in its place and blocks the new-order Store API. Use the classic checkout shortcode until compatibility is qualified.', 'zion-email-guard' );
			}
		}
		foreach ( array_merge( (array) get_option( 'active_plugins', array() ), array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) ) as $plugin ) {
			if ( preg_match( '#(?:wp-mail-logging|email-log|post-smtp|wp-mail-smtp|fluent-smtp|fluentmail|check-email|smtp-mailer)/#i', $plugin ) ) {
				$warnings[] = __( 'An SMTP or mail-logging integration is active. Inspect its logging/debug/queue settings: verification bodies contain transient OTPs. Exclude messages carrying X-Zeg-Message-ID from body logging and persistent queues. Detection does not mean logging is enabled; other plugins may also capture mail. Do not disable SMTP transport.', 'zion-email-guard' );
				break;
			}
		}
		if ( 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) || ! is_ssl() ) {
			$warnings[] = __( 'Configure the site and WordPress HTTPS detection behind your trusted TLS terminator. Verification cookies and public requests require HTTPS; forwarded scheme headers are never trusted automatically.', 'zion-email-guard' );
		}
		if ( ! function_exists( 'idn_to_ascii' ) ) {
			$warnings[] = __( 'Install PHP intl to accept internationalized email domains; ASCII and punycode domains remain available.', 'zion-email-guard' );
		}
		if ( ! $this->inspect()['turnstile_config'] ) {
			$warnings[] = __( 'Complete the Turnstile site/secret configuration or disable that optional policy. Required security checks fail closed while it is incomplete.', 'zion-email-guard' );
		}
		if ( $this->configuration->security()['dns_check'] && ! function_exists( 'dns_get_record' ) ) {
			$warnings[] = __( 'Enable PHP DNS record lookup support or turn off optional DNS screening. Domain checks currently fail closed.', 'zion-email-guard' );
		}
		return $warnings;
	}

	private function secret_available(): bool {
		if ( defined( 'ZEG_TURNSTILE_SECRET' ) ) {
			return '' !== (string) ZEG_TURNSTILE_SECRET;
		}
		try {
			return '' !== $this->crypto->open( $this->configuration->secret_cipher() );
		} catch ( \Throwable ) {
			return false;
		}
	}
}

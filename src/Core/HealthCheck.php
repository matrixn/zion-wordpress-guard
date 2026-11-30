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
			'php'              => version_compare( PHP_VERSION, '8.2', '>=' ),
			'https'            => 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME ),
			'schema'           => (int) get_option( 'zeg_schema_version', 0 ) === Migrations::VERSION,
			'cron'             => (bool) wp_next_scheduled( 'zeg_cleanup' ),
			'dns_config'       => ! $policy['dns_check'] || function_exists( 'dns_get_record' ),
			'turnstile_config' => 'disabled' === $policy['turnstile_mode'] || ( '' !== $policy['turnstile_site_key'] && $this->secret_available() ),
		);
		foreach ( array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles' ) as $name ) {
			$checks[ 'table_' . $name ] = 'InnoDB' === $this->connection->db->get_var( $this->connection->db->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s', $this->connection->table( $name ) ) );
		}
		return $checks;
	}

	public function warnings(): array {
		$warnings = array();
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

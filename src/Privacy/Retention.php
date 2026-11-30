<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Privacy;

use Throwable;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Settings\Configuration;

final class Retention implements Integration {
	public function __construct( private readonly Connection $connection, private readonly Configuration $configuration ) {}

	public function register(): void {
		add_action( 'zeg_cleanup', array( $this, 'cleanup' ) );
		add_action( 'admin_init', array( $this, 'privacy_notice' ) );
	}

	public function privacy_notice(): void {
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content( 'Zion Email Guard — optional screening', '<p>' . esc_html__( 'Verification uses pseudonymous database-backed abuse counters and session-specific CSRF protection. The site can optionally enable DNS checks (domain names are sent to its DNS resolver) and Cloudflare Turnstile (the browser contacts Cloudflare and the server submits the challenge token and client IP to Siteverify). These external checks are disabled by default and never receive an OTP or email value from the plugin. Turnstile does not prove email ownership. The site controls whether these optional integrations are enabled and how they fit its privacy and consent policy.', 'zion-email-guard' ) . '</p>' );
			wp_add_privacy_policy_content( 'Zion Email Guard — checkout diagnostics', '<p>' . esc_html__( 'When enabled, cart and checkout diagnostics record timestamps linked to the hashed one-hour verification session: page reached, email entered (a flag only), code sent, email verified and order submitted. Email values, IP addresses, cart contents and payment details are not stored in these diagnostics. Inactivity after 30 minutes is an estimate of possible abandonment. Diagnostic records follow the configured retention period (30 days by default); administrators can disable new collection in plugin settings. Review this processing and any consent requirements for your site.', 'zion-email-guard' ) . '</p>' );
			wp_add_privacy_policy_content( 'Zion Email Guard', '<p>' . esc_html__( 'Email verification processes your email address and sends a one-time code through the site mail service. The plugin stores encrypted recipient addresses for investigating its own verification messages, masked addresses, separate keyed lookup identifiers, pseudonymous request/session references and security events. Authorized administrators can reveal addresses through an audited action. OTPs and message bodies are never persisted by this plugin. Verification records expire automatically; audit, delivery and encrypted recipient records follow the configured retention (30 days by default, bounded scheduled cleanup). The secure verification cookie lasts one hour. SMTP infrastructure and third-party email logging plugins may independently retain message contents; exclude verification messages from those logs.', 'zion-email-guard' ) . '</p>' );
		}
	}

	public function cleanup(): void {
		try {
			$this->run();
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
		}
	}

	public function run(): void {
			$c = $this->connection;
		foreach ( array( 'proofs', 'limits', 'sessions', 'handles', 'exemptions' ) as $name ) {
			$table = $c->table( $name );
			$c->execute( "DELETE FROM `$table` WHERE expires_at<UTC_TIMESTAMP() LIMIT 500" );
		}
		foreach ( array( 'challenges', 'flows' ) as $name ) {
			$table = $c->table( $name );
			$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE expires_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL %d DAY) LIMIT 500", $this->configuration->retention_days() ) );
		}
		$challenges = $c->table( 'challenges' );
		$c->execute( "UPDATE `$challenges` SET otp_hash='' WHERE otp_hash<>'' AND expires_at<=UTC_TIMESTAMP() LIMIT 500" );
			$audit   = new \Zion\EmailGuard\Audit\Logger( $c );
			$removed = $audit->cleanup( $this->configuration->retention_days() );
		foreach ( array( 'deliveries' ) as $name ) {
			$table = $c->table( $name );
			$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE created_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL %d DAY) LIMIT 500", $this->configuration->retention_days() ) );
		}
			$table = $c->table( 'recipients' );
			$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE updated_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL %d DAY) LIMIT 500", $this->configuration->retention_days() ) );
			$audit->record(
				'retention_cleanup',
				( new \Zion\EmailGuard\Security\Crypto( wp_salt( 'auth' ) ) )->digest( 'system', 'retention' ),
				array(
					'reason'   => 'retention',
					'metadata' => array( 'count' => $removed ),
				)
			);
			$table = $c->table( 'journeys' );
			$c->execute( $c->db->prepare( "DELETE FROM `$table` WHERE last_seen_at<DATE_SUB(UTC_TIMESTAMP(),INTERVAL %d DAY) LIMIT 500", $this->configuration->retention_days() ) );
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\HealthCheck;
use Zion\EmailGuard\Database\Connection;

final class Dashboard implements Integration {
	public function __construct( private readonly Connection $connection, private readonly HealthCheck $health ) {}

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_init', array( $this, 'settings' ) );
		add_filter( 'site_status_tests', array( $this, 'site_health' ) );
	}

	public function settings(): void {
		register_setting(
			'zeg_frontend_settings',
			'zeg_frontend',
			array( 'sanitize_callback' => array( \Zion\EmailGuard\Settings\Configuration::class, 'frontend_values' ) )
		);
		register_setting(
			'zeg_settings',
			'zeg_identity_mode',
			array(
				'type'              => 'string',
				'sanitize_callback' => static fn( $value ): string => in_array( $value, array( 'first', 'remember' ), true ) ? $value : 'every',
			)
		);
		register_setting(
			'zeg_settings',
			'zeg_checkout_mode',
			array(
				'type'              => 'string',
				'sanitize_callback' => static fn( $value ): string => 'standard' === $value ? 'standard' : 'strict',
			)
		);
		register_setting(
			'zeg_settings',
			'zeg_identity_days',
			array(
				'type'              => 'integer',
				'sanitize_callback' => static fn( $value ): int => max( 0, min( 365, (int) $value ) ),
			)
		);
		register_setting(
			'zeg_settings',
			'zeg_journeys_enabled',
			array(
				'type'              => 'integer',
				'default'           => 1,
				'sanitize_callback' => static fn( $value ): int => (int) (bool) $value,
			)
		);
		register_setting(
			'zeg_settings',
			'zeg_retention_days',
			array(
				'type'              => 'integer',
				'default'           => 30,
				'sanitize_callback' => static fn( $value ): int => max( 1, min( 90, (int) $value ) ),
			)
		);
	}

	public function menu(): void {
		add_options_page( 'Zion Email Guard', 'Zion Email Guard', 'manage_options', 'zion-email-guard', array( $this, 'render' ) );
		add_options_page( __( 'Verification interface', 'zion-email-guard' ), __( 'Zion Verification Interface', 'zion-email-guard' ), 'manage_options', 'zion-email-guard-interface', array( $this, 'interface_settings' ) );
	}

	public function interface_settings(): void {
		if ( ! Capabilities::permits( Capabilities::SETTINGS ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		$config = ( new \Zion\EmailGuard\Settings\Configuration() )->frontend();
		require dirname( __DIR__, 2 ) . '/templates/interface-settings.php';
	}

	public function site_health( array $tests ): array {
		$tests['direct']['zeg_health'] = array(
			'label' => 'Zion Email Guard',
			'test'  => array( $this, 'health_result' ),
		);
		return $tests;
	}

	public function health_result(): array {
		$warnings = $this->health->warnings();
		$critical = in_array( false, $this->health->inspect(), true );
		$ok       = ! $critical && ! $warnings;
		return array(
			'label'       => 'Zion Email Guard',
			'status'      => $critical ? 'critical' : ( $warnings ? 'recommended' : 'good' ),
			'badge'       => array(
				'label' => 'Security',
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html( $ok ? __( 'Security storage and prerequisites are available.', 'zion-email-guard' ) : __( 'Check HTTPS, schema, storage engine and scheduled cleanup.', 'zion-email-guard' ) ) . '</p><p>' . esc_html( implode( ' ', $warnings ) ) . '</p>',
			'actions'     => '',
			'test'        => 'zeg_health',
		);
	}

	public function render(): void {
		if ( ! Capabilities::permits( Capabilities::LOGS ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		$c      = $this->connection;
		$table  = $c->table( 'audit' );
		$events = $c->db->get_results( "SELECT event,created_at FROM `$table` ORDER BY id DESC LIMIT 50", ARRAY_A );
		echo '<div class="wrap"><h1>Zion Email Guard</h1><p>Verify first. Trust by design.</p><p>' . esc_html( sprintf( /* translators: %s: Plugin version. */ __( 'Version %s — review the checkout and verified identity policies below.', 'zion-email-guard' ), ZION_EMAIL_GUARD_VERSION ) ) . '</p><p><a href="' . esc_url( admin_url( 'options-general.php?page=zion-email-guard-interface' ) ) . '">' . esc_html__( 'Verification interface settings', 'zion-email-guard' ) . '</a></p><h2>' . esc_html__( 'Health', 'zion-email-guard' ) . '</h2><ul>';
		foreach ( $this->health->inspect() as $name => $ok ) {
			echo '<li>' . esc_html( $name ) . ': ' . esc_html( $ok ? 'OK' : 'FAIL' ) . '</li>';
		}
		foreach ( $this->health->warnings() as $warning ) {
			echo '<li>' . esc_html( $warning ) . '</li>';
		}
		echo '</ul><form method="post" action="options.php">';
		settings_fields( 'zeg_settings' );
		$config = new \Zion\EmailGuard\Settings\Configuration();
		echo '<p><label>' . esc_html__( 'Checkout Blocks policy', 'zion-email-guard' ) . ' <select name="zeg_checkout_mode"><option value="strict"' . selected( $config->strict_checkout(), true, false ) . '>' . esc_html__( 'Strict — verify before checkout initialization or draft mutation', 'zion-email-guard' ) . '</option><option value="standard"' . selected( $config->strict_checkout(), false, false ) . '>' . esc_html__( 'Standard — permit internal drafts, verify before submission', 'zion-email-guard' ) . '</option></select></label></p>';
		$mode = $config->identity_mode();
		echo '<p><label>' . esc_html__( 'Authenticated checkout verification', 'zion-email-guard' ) . ' <select name="zeg_identity_mode"><option value="every"' . selected( $mode, 'every', false ) . '>' . esc_html__( 'Verify every submission', 'zion-email-guard' ) . '</option><option value="first"' . selected( $mode, 'first', false ) . '>' . esc_html__( 'Verify first checkout, then trust for the configured period', 'zion-email-guard' ) . '</option><option value="remember"' . selected( $mode, 'remember', false ) . '>' . esc_html__( 'Trust a matching registration or checkout verification', 'zion-email-guard' ) . '</option></select></label></p>';
		echo '<p><label>' . esc_html__( 'Verified identity trust period in days (0 requires a fresh code)', 'zion-email-guard' ) . ' <input type="number" min="0" max="365" name="zeg_identity_days" value="' . esc_attr( (string) $config->identity_days() ) . '"></label></p>';
		echo '<label for="zeg-retention">' . esc_html__( 'Audit and session retention days (1–90)', 'zion-email-guard' ) . '</label> <input id="zeg-retention" type="number" min="1" max="90" name="zeg_retention_days" value="' . esc_attr( (string) get_option( 'zeg_retention_days', 30 ) ) . '">';
		echo '<p><input type="hidden" name="zeg_journeys_enabled" value="0"><label><input type="checkbox" name="zeg_journeys_enabled" value="1" ' . checked( (bool) get_option( 'zeg_journeys_enabled', true ), true, false ) . '> ' . esc_html__( 'Record pseudonymous cart and checkout session diagnostics', 'zion-email-guard' ) . '</label></p><p><a href="' . esc_url( admin_url( 'options-general.php?page=zion-email-guard-journeys' ) ) . '">' . esc_html__( 'View cart and checkout sessions', 'zion-email-guard' ) . '</a></p>';
		submit_button();
		echo '</form><h2>' . esc_html__( 'Latest security events (UTC)', 'zion-email-guard' ) . '</h2><table class="widefat"><thead><tr><th>' . esc_html__( 'Event', 'zion-email-guard' ) . '</th><th>UTC</th></tr></thead><tbody>';
		foreach ( $events as $event ) {
			echo '<tr><td>' . esc_html( $event['event'] ) . '</td><td>' . esc_html( $event['created_at'] ) . '</td></tr>';
		}
		echo '</tbody></table></div>';
	}
}

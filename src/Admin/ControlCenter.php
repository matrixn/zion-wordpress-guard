<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\Integration;

final class ControlCenter implements Integration {
	private const PAGES  = array(
		'overview' => array( 'Overview', Capabilities::ACCESS ),
		'monitor'  => array( 'Live Verification Monitor', Capabilities::LOGS ),
		'email'    => array( 'Email Logs', Capabilities::LOGS ),
		'events'   => array( 'Security Events', Capabilities::LOGS ),
		'settings' => array( 'Settings', Capabilities::SETTINGS ),
	);
	private const SLUG   = 'zion-email-guard-control';
	private array $hooks = array();

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		foreach ( array( 'zeg_settings', 'zeg_frontend_settings', 'zeg_security_settings', 'zeg_mail_settings' ) as $group ) {
			add_filter( 'option_page_capability_' . $group, static fn(): string => Capabilities::permits( Capabilities::SETTINGS ) && Capabilities::permits( Capabilities::SECURITY ) ? Capabilities::SETTINGS : 'do_not_allow' );
		}
	}

	public function menu(): void {
		$root = add_menu_page( 'Zion Email Guard Control Center', 'Zion Email Guard', Capabilities::ACCESS, self::SLUG, fn() => $this->render( 'overview' ), 'dashicons-shield-alt' );
		if ( $root ) {
			$this->hooks[ $root ] = 'overview';
		}
		foreach ( self::PAGES as $key => list( $label, $capability ) ) {
			$hook = add_submenu_page( self::SLUG, $label . ' — Zion Email Guard', $label, $capability, $this->slug( $key ), 'overview' === $key ? '' : fn() => $this->render( $key ) );
			if ( $hook ) {
				$this->hooks[ $hook ] = $key;
			}
		}
	}

	private function slug( string $page ): string {
		return self::SLUG . ( 'overview' === $page ? '' : '-' . $page );
	}

	public function assets( string $hook ): void {
		if ( ! isset( $this->hooks[ $hook ] ) ) {
			return;
		}
		wp_enqueue_style( 'zeg-control-center', plugins_url( 'assets/control-center.css', ZION_EMAIL_GUARD_FILE ), array(), ZION_EMAIL_GUARD_ASSET_VERSION );
		wp_enqueue_script( 'zeg-control-center', plugins_url( 'assets/control-center.js', ZION_EMAIL_GUARD_FILE ), array(), ZION_EMAIL_GUARD_ASSET_VERSION, true );
		$data = array(
			'api'         => rest_url( ControlApi::NAMESPACE . '/' ),
			'nonce'       => wp_create_nonce( 'wp_rest' ),
			'view'        => $this->hooks[ $hook ],
			'tabs'        => ControlSettings::TABS,
			'events'      => Logger::events(),
			'states'      => ControlData::STATES,
			'deliveries'  => ControlData::DELIVERY,
			'severities'  => ControlData::SEVERITY,
			'permissions' => array(
				'settings' => Capabilities::permits( Capabilities::SETTINGS ),
				'security' => Capabilities::permits( Capabilities::SECURITY ),
				'export'   => Capabilities::permits( Capabilities::EXPORT ),
				'reveal'   => Capabilities::permits( Capabilities::REVEAL ),
			),
			'privacy'     => array(
				'export' => current_user_can( 'export_others_personal_data' ) ? admin_url( 'export-personal-data.php' ) : '',
				'erase'  => current_user_can( 'erase_others_personal_data' ) ? admin_url( 'erase-personal-data.php' ) : '',
			),
		);
		wp_add_inline_script( 'zeg-control-center', 'window.zegControlCenter=' . wp_json_encode( $data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) . ';', 'before' );
	}

	public function render( string $page ): void {
		if ( ! Capabilities::permits( self::PAGES[ $page ][1] ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ), '', array( 'response' => 403 ) );
		}
		echo '<main class="wrap zeg-control"><header class="zeg-control-header"><div><p>Zion Email Guard</p><h1>Control Center</h1></div><span class="zeg-version">' . esc_html( ZION_EMAIL_GUARD_VERSION ) . '</span></header>';
		echo '<nav class="zeg-control-nav" aria-label="Control Center">';
		foreach ( self::PAGES as $key => list( $label, $capability ) ) {
			if ( Capabilities::permits( $capability ) ) {
				echo '<a href="' . esc_url( add_query_arg( 'page', $this->slug( $key ), admin_url( 'admin.php' ) ) ) . '"' . ( $page === $key ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . '</a>';
			}
		}
		echo '</nav><div id="zeg-control-feedback" role="status" aria-live="polite"></div><div id="zeg-control-app" aria-busy="true"><p>Loading Control Center…</p></div><noscript><p>Enable JavaScript and reload to use Control Center.</p></noscript></main>';
	}
}

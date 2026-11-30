<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Settings;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Core\ErrorHandler;

final class SecuritySettings implements Integration {
	public function __construct( private readonly Configuration $configuration, private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function register(): void {
		add_action( 'admin_init', array( $this, 'settings' ) );
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'updated_option', array( $this, 'record_update' ), 10, 1 );
	}

	public function record_update( string $option ): void {
		if ( ! in_array( $option, array( 'zeg_security', 'zeg_frontend' ), true ) ) {
			return;
		}
		try {
			$this->audit->record( 'policy_updated', $this->crypto->digest( 'admin', (string) get_current_user_id() ) );
		} catch ( \Throwable $error ) {
			ErrorHandler::report( $error );
		}
	}

	private function label( string $key ): string {
		$labels = array(
			'email_hour'            => __( 'Recipient send attempts per hour', 'zion-email-guard' ),
			'email_day'             => __( 'Recipient send attempts per day', 'zion-email-guard' ),
			'ip_hour'               => __( 'Send requests per IP or IPv6 /64 per hour', 'zion-email-guard' ),
			'session_hour'          => __( 'Send attempts per session per hour', 'zion-email-guard' ),
			'distinct_hour'         => __( 'Distinct recipients per session per hour', 'zion-email-guard' ),
			'purpose_hour'          => __( 'Site send attempts per purpose per hour', 'zion-email-guard' ),
			'site_hour'             => __( 'Site-wide send attempts per hour', 'zion-email-guard' ),
			'site_day'              => __( 'Site-wide send attempts per day', 'zion-email-guard' ),
			'resends'               => __( 'Maximum resends per flow', 'zion-email-guard' ),
			'cooldown'              => __( 'Resend cooldown in seconds', 'zion-email-guard' ),
			'failures'              => __( 'Invalid codes per flow (at most five)', 'zion-email-guard' ),
			'changes_hour'          => __( 'Email changes per session per hour', 'zion-email-guard' ),
			'turnstile_threshold'   => __( 'Failures before requiring Turnstile', 'zion-email-guard' ),
			'bootstrap_hour'        => __( 'Session bootstrap requests per IP per hour', 'zion-email-guard' ),
			'bootstrap_site_hour'   => __( 'Site-wide session bootstraps per hour', 'zion-email-guard' ),
			'public_ip_window'      => __( 'Public API requests per IP per ten minutes', 'zion-email-guard' ),
			'public_session_window' => __( 'Public API requests per session per ten minutes', 'zion-email-guard' ),
			'verify_ip_window'      => __( 'OTP checks per IP per ten minutes', 'zion-email-guard' ),
			'verify_session_window' => __( 'OTP checks per session per ten minutes', 'zion-email-guard' ),
			'status_session_window' => __( 'Status checks per session per ten minutes', 'zion-email-guard' ),
			'trusted_proxies'       => __( 'Trusted proxy addresses or CIDRs', 'zion-email-guard' ),
			'allow_domains'         => __( 'Allowed domains (empty allows all)', 'zion-email-guard' ),
			'deny_domains'          => __( 'Denied domains', 'zion-email-guard' ),
			'disposable_domains'    => __( 'Additional disposable domains', 'zion-email-guard' ),
			'proxy_header'          => __( 'Header supplied by trusted proxies', 'zion-email-guard' ),
			'syntax'                => __( 'Email syntax validation', 'zion-email-guard' ),
			'turnstile_mode'        => __( 'Turnstile policy', 'zion-email-guard' ),
			'dns_check'             => __( 'Enable optional DNS routing checks', 'zion-email-guard' ),
			'block_disposable'      => __( 'Block locally listed disposable domains', 'zion-email-guard' ),
		);
		return $labels[ $key ] ?? $key;
	}

	public function settings(): void {
		register_setting(
			'zeg_security_settings',
			'zeg_security',
			array(
				'type'              => 'array',
				'sanitize_callback' => array( $this, 'sanitize' ),
				'show_in_rest'      => false,
			)
		);
	}

	public function menu(): void {
		add_submenu_page( 'options-general.php', 'Zion — Verification security', 'Zion — Verification security', 'manage_options', 'zion-email-guard-security', array( $this, 'render' ) );
	}

	public function sanitize( mixed $input ): array {
		$old = get_option( 'zeg_security', array() );
		$old = is_array( $old ) ? $old : array();
		if ( ! is_array( $input ) ) {
			return $old;
		}
		$result = array();
		foreach ( Configuration::LIMITS as $key => $default ) {
			$result[ $key ] = max( 1, min( in_array( $key, array( 'failures', 'resends' ), true ) ? $default : 100000, (int) ( $input[ $key ] ?? $default ) ) );
		}
		foreach ( array( 'allow_domains', 'deny_domains', 'disposable_domains', 'trusted_proxies' ) as $key ) {
			$values         = is_string( $input[ $key ] ?? null ) ? preg_split( '/[\s,]+/', trim( $input[ $key ] ) ) : (array) ( $input[ $key ] ?? array() );
			$result[ $key ] = array();
			foreach ( array_slice( $values ? $values : array(), 0, 500 ) as $value ) {
				if ( ! is_string( $value ) || '' === $value ) {
					continue;
				}
				try {
					if ( 'trusted_proxies' === $key ) {
						$address = explode( '/', $value )[0];
						if ( ! ClientIp::contains( $value, $address ) || str_ends_with( $value, '/0' ) ) {
							throw new \InvalidArgumentException( 'Invalid trusted proxy.' );
						}
						$result[ $key ][] = $value;
					} else {
						$result[ $key ][] = substr( Email::normalize( 'list@' . $value ), 5 );
					}
				} catch ( \InvalidArgumentException ) {
					add_settings_error( 'zeg_security', 'zeg_invalid_policy', __( 'Invalid domain or proxy entry. Previous security settings were preserved.', 'zion-email-guard' ) );
					return $old;
				}
			}
		}
		foreach ( array( 'dns_check', 'block_disposable' ) as $key ) {
			$result[ $key ] = ! empty( $input[ $key ] );
		}
		$result['syntax']             = 'WordPress' === ( $input['syntax'] ?? '' ) ? 'WordPress' : 'php';
		$result['proxy_header']       = in_array( $input['proxy_header'] ?? '', array( 'x-forwarded-for', 'cf-connecting-ip' ), true ) ? $input['proxy_header'] : 'none';
		$result['turnstile_mode']     = in_array( $input['turnstile_mode'] ?? '', array( 'always', 'suspicious', 'failures' ), true ) ? $input['turnstile_mode'] : 'disabled';
		$result['turnstile_contexts'] = array_values( array_intersect( array( 'checkout', 'registration' ), (array) ( $input['turnstile_contexts'] ?? array() ) ) );
		$result['turnstile_site_key'] = is_string( $input['turnstile_site_key'] ?? null ) ? substr( sanitize_text_field( $input['turnstile_site_key'] ), 0, 128 ) : '';
		$result['_turnstile_secret']  = $old['_turnstile_secret'] ?? '';
		if ( ! empty( $input['turnstile_secret'] ) && is_string( $input['turnstile_secret'] ) ) {
			try {
				$result['_turnstile_secret'] = $this->crypto->seal( substr( trim( $input['turnstile_secret'] ), 0, 256 ) );
			} catch ( \Throwable ) {
				add_settings_error( 'zeg_security', 'zeg_secret_storage', __( 'Secret encryption unavailable; previous settings preserved.', 'zion-email-guard' ) );
				return $old;
			}
		}
		return $result;
	}

	public function render(): void {
		if ( ! \Zion\EmailGuard\Admin\Capabilities::permits( \Zion\EmailGuard\Admin\Capabilities::SECURITY ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		$p = $this->configuration->security();
		echo '<div class="wrap"><h1>Zion — Verification security</h1><p>' . esc_html__( 'Limits are independent attempt budgets. IPv6 uses /64 groups; shared IPv4 networks share an IP budget. Trusted proxies must sanitize the selected header. DNS checks do not prove mailbox ownership. Turnstile is optional and never replaces OTP.', 'zion-email-guard' ) . '</p><form method="post" action="options.php">';
		settings_fields( 'zeg_security_settings' );
		echo '<table class="form-table">';
		foreach ( Configuration::LIMITS as $key => $default ) {
			echo '<tr><th><label for="zeg-' . esc_attr( $key ) . '">' . esc_html( $this->label( $key ) ) . '</label></th><td><input type="number" min="1" max="' . esc_attr( (string) ( in_array( $key, array( 'failures', 'resends' ), true ) ? $default : 100000 ) ) . '" id="zeg-' . esc_attr( $key ) . '" name="zeg_security[' . esc_attr( $key ) . ']" value="' . esc_attr( (string) $p[ $key ] ) . '"></td></tr>';
		}
		foreach ( array( 'trusted_proxies', 'allow_domains', 'deny_domains', 'disposable_domains' ) as $key ) {
			echo '<tr><th>' . esc_html( $this->label( $key ) ) . '</th><td><textarea name="zeg_security[' . esc_attr( $key ) . ']" rows="4" cols="50">' . esc_textarea( implode( "\n", $p[ $key ] ) ) . '</textarea></td></tr>';
		}
		foreach ( array(
			'proxy_header'   => array( 'none', 'x-forwarded-for', 'cf-connecting-ip' ),
			'syntax'         => array( 'php', 'wordpress' ),
			'turnstile_mode' => array( 'disabled', 'always', 'suspicious', 'failures' ),
		) as $key => $choices ) {
			echo '<tr><th>' . esc_html( $this->label( $key ) ) . '</th><td><select name="zeg_security[' . esc_attr( $key ) . ']">';
			foreach ( $choices as $choice ) {
				echo '<option value="' . esc_attr( $choice ) . '" ' . selected( $p[ $key ], $choice, false ) . '>' . esc_html( $choice ) . '</option>';
			}
			echo '</select></td></tr>';
		}
		foreach ( array( 'dns_check', 'block_disposable' ) as $key ) {
			echo '<tr><th>' . esc_html( $this->label( $key ) ) . '</th><td><input type="checkbox" name="zeg_security[' . esc_attr( $key ) . ']" value="1" ' . checked( $p[ $key ], true, false ) . '></td></tr>';
		}
		echo '<tr><th>Turnstile site key</th><td><input name="zeg_security[turnstile_site_key]" value="' . esc_attr( $p['turnstile_site_key'] ) . '" autocomplete="off"></td></tr><tr><th>Turnstile secret key</th><td><input type="password" name="zeg_security[turnstile_secret]" value="" autocomplete="new-password"><p>' . esc_html__( 'Leave blank to retain the encrypted secret. ZEG_TURNSTILE_SECRET in wp-config.php overrides stored secrets.', 'zion-email-guard' ) . '</p></td></tr><tr><th>Turnstile contexts</th><td>';
		foreach ( array( 'checkout', 'registration' ) as $purpose ) {
			echo '<label><input type="checkbox" name="zeg_security[turnstile_contexts][]" value="' . esc_attr( $purpose ) . '" ' . checked( in_array( $purpose, $p['turnstile_contexts'], true ), true, false ) . '> ' . esc_html( $purpose ) . '</label> ';
		}
		echo '</td></tr></table>';
		submit_button();
		echo '</form></div>';
	}
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Settings;

final class Configuration {
	public const CONTROL = array(
		'enabled'                => true,
		'registration'           => true,
		'checkout'               => true,
		'guest'                  => true,
		'authenticated'          => true,
		'otp_expiry'             => 600,
		'flow_lifetime'          => 1800,
		'lockout'                => 600,
		'proof_lifetime'         => 900,
		'expiring_soon'          => 120,
		'erase_uninstall'        => false,
		'debug'                  => false,
		'appearance_logo'        => 0,
		'primary_color'          => '',
		'accent_color'           => '',
		'button_color'           => '',
		'border_radius'          => 20,
		'overlay_opacity'        => 72,
		'animation'              => 'normal',
		'public_prompt'          => '',
		'public_success'         => '',
		'public_cancel'          => true,
		'recipient_display'      => 'masked',
		'show_request_reference' => true,
	);

	public function control(): array {
		$value = get_option( 'zeg_control', array() );
		return array_replace( self::CONTROL, array_intersect_key( is_array( $value ) ? $value : array(), self::CONTROL ) );
	}

	public function checkout_signup(): bool {
		return class_exists( 'WooCommerce' ) && 'yes' === get_option( 'woocommerce_enable_signup_and_login_from_checkout' );
	}

	public function protected( string $purpose ): bool {
		$p = $this->control();
		if ( false === $p['enabled'] ) {
			return false;
		}
		if ( 'registration' === $purpose ) {
			return false !== $p['registration'];
		}
		if ( ! is_user_logged_in() && $p['registration'] && $this->checkout_signup() ) {
			return true;
		}
		return false !== $p['checkout'] && false !== ( is_user_logged_in() ? $p['authenticated'] : $p['guest'] );
	}

	public function presentation(): array {
		$p              = $this->control();
		$keys           = array( 'primary_color', 'accent_color', 'button_color', 'border_radius', 'overlay_opacity', 'animation', 'public_prompt', 'public_success' );
		$result         = array_intersect_key( $p, array_flip( $keys ) );
		$result['logo'] = $p['appearance_logo'] ? (string) wp_get_attachment_image_url( (int) $p['appearance_logo'], 'thumbnail' ) : '';
		return array_merge( $this->frontend(), $result );
	}

	public const FRONTEND = array(
		'mode'            => 'modal',
		'theme'           => 'auto',
		'trigger'         => 'blur',
		'debounce'        => 700,
		'otp_length'      => 6,
		'max_changes'     => 3,
		'escape'          => true,
		'backdrop'        => false,
		'close_button'    => true,
		'auto_close'      => true,
		'auto_verify'     => false,
		'show_attempts'   => false,
		'change_before'   => true,
		'change_active'   => true,
		'change_expired'  => true,
		'change_verified' => true,
		'confirm_abandon' => false,
	);

	public function frontend(): array {
		return self::frontend_values( get_option( 'zeg_frontend', array() ) );
	}

	public function otp_length(): int {
		return $this->frontend()['otp_length'];
	}

	public static function frontend_values( mixed $input ): array {
		$input  = is_array( $input ) ? $input : array();
		$result = self::FRONTEND;
		foreach ( array(
			'mode'    => array( 'modal', 'inline', 'page' ),
			'theme'   => array( 'auto', 'light', 'dark' ),
			'trigger' => array( 'blur', 'debounce', 'manual', 'submit' ),
		) as $key => $choices ) {
			if ( in_array( $input[ $key ] ?? null, $choices, true ) ) {
				$result[ $key ] = $input[ $key ];
			}
		}
		foreach ( array(
			'debounce'    => array( 300, 3000 ),
			'otp_length'  => array( 6, 8 ),
			'max_changes' => array( 0, 20 ),
		) as $key => $range ) {
			$result[ $key ] = max( $range[0], min( $range[1], is_numeric( $input[ $key ] ?? null ) ? (int) $input[ $key ] : $result[ $key ] ) );
		}
		foreach ( self::FRONTEND as $key => $default ) {
			if ( is_bool( $default ) && isset( $input[ $key ] ) ) {
				$result[ $key ] = in_array( $input[ $key ], array( true, 1, '1' ), true );
			}
		}
		if ( ! $result['escape'] && ! $result['close_button'] ) {
			$result['close_button'] = true;
		}
		return $result;
	}

	public const LIMITS = array(
		'email_hour'            => 5,
		'email_day'             => 10,
		'ip_hour'               => 20,
		'session_hour'          => 10,
		'distinct_hour'         => 5,
		'purpose_hour'          => 500,
		'site_hour'             => 500,
		'site_day'              => 2000,
		'resends'               => 3,
		'cooldown'              => 60,
		'failures'              => 5,
		'changes_hour'          => 3,
		'turnstile_threshold'   => 3,
		'bootstrap_hour'        => 30,
		'bootstrap_site_hour'   => 5000,
		'public_ip_window'      => 240,
		'public_session_window' => 240,
		'verify_ip_window'      => 100,
		'verify_session_window' => 30,
		'status_session_window' => 120,
	);

	public function security(): array {
		$stored = get_option( 'zeg_security', array() );
		$stored = is_array( $stored ) ? $stored : array();
		$result = self::LIMITS;
		foreach ( self::LIMITS as $key => $default ) {
			$result[ $key ] = max( 1, min( in_array( $key, array( 'failures', 'resends' ), true ) ? $default : 100000, (int) ( $stored[ $key ] ?? $default ) ) );
		}
		foreach ( array( 'trusted_proxies', 'allow_domains', 'deny_domains', 'disposable_domains' ) as $key ) {
			$result[ $key ] = array_slice( array_filter( (array) ( $stored[ $key ] ?? array() ), 'is_string' ), 0, 500 );
		}
		$result['proxy_header'] = in_array( $stored['proxy_header'] ?? '', array( 'none', 'x-forwarded-for', 'cf-connecting-ip' ), true ) ? $stored['proxy_header'] : 'none';
		$result['syntax']       = 'WordPress' === ( $stored['syntax'] ?? '' ) ? 'WordPress' : 'php';
		foreach ( array( 'dns_check', 'block_disposable' ) as $key ) {
			$result[ $key ] = ! empty( $stored[ $key ] );
		}
		$result['turnstile_mode']     = in_array( $stored['turnstile_mode'] ?? '', array( 'always', 'suspicious', 'failures' ), true ) ? $stored['turnstile_mode'] : 'disabled';
		$result['turnstile_contexts'] = array_values( array_intersect( array( 'checkout', 'registration' ), (array) ( $stored['turnstile_contexts'] ?? array( 'checkout', 'registration' ) ) ) );
		$result['turnstile_site_key'] = is_string( $stored['turnstile_site_key'] ?? null ) ? $stored['turnstile_site_key'] : '';
		return $result;
	}

	public function secret_cipher(): string {
		$stored = get_option( 'zeg_security', array() );
		return is_array( $stored ) && is_string( $stored['_turnstile_secret'] ?? null ) ? $stored['_turnstile_secret'] : '';
	}
	public function journeys_enabled(): bool {
		return (bool) get_option( 'zeg_journeys_enabled', true );
	}

	public function retention_days(): int {
		return max( 1, min( 90, (int) get_option( 'zeg_retention_days', 30 ) ) );
	}

	public function strict_checkout(): bool {
		return 'standard' !== get_option( 'zeg_checkout_mode', 'strict' );
	}

	public function supports_blocks(): bool {
		return function_exists( 'WC' ) && version_compare( WC()->version, '11.3.1', '==' );
	}

	public function identity_mode(): string {
		$mode = get_option( 'zeg_identity_mode', 'every' );
		return in_array( $mode, array( 'first', 'remember' ), true ) ? $mode : 'every';
	}

	public function identity_days(): int {
		return max( 0, min( 365, (int) get_option( 'zeg_identity_days', 0 ) ) );
	}
}

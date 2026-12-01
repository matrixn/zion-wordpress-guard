<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use InvalidArgumentException;
use RuntimeException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Mail\EmailTemplate;
use Zion\EmailGuard\Settings\Configuration;
use Zion\EmailGuard\Settings\SecuritySettings;

final class ControlSettings {
	public const TABS = array(
		'general'      => 'General',
		'otp'          => 'OTP Configuration',
		'change'       => 'Email Change Policy',
		'abuse'        => 'Abuse Prevention',
		'appearance'   => 'Appearance',
		'mail'         => 'Email Templates',
		'integrations' => 'Integrations',
		'privacy'      => 'Privacy and Data',
		'advanced'     => 'Advanced',
	);

	public function __construct( private readonly Configuration $configuration, private readonly SecuritySettings $security, private readonly MailAudit $mail, private readonly Logger $audit, private readonly ControlData $data ) {}

	/** Field tuple: label, storage, type, optional bound/choices. */
	public function fields( string $tab ): array {
		return match ( $tab ) {
			'general' => array(
				'enabled'       => array( 'Enable protection', 'control', 'bool' ),
				'registration'  => array( 'Protect public registration', 'control', 'bool' ),
				'checkout'      => array( 'Protect WooCommerce checkout', 'control', 'bool' ),
				'guest'         => array( 'Require guest checkout verification', 'control', 'bool' ),
				'authenticated' => array( 'Require authenticated checkout verification', 'control', 'bool' ),
				'checkout_mode' => array( 'Checkout Blocks policy', 'option', 'enum', array( 'strict', 'standard' ) ),
				'identity_mode' => array( 'Existing user policy', 'option', 'enum', array( 'every', 'first', 'remember' ) ),
				'identity_days' => array( 'Reverification interval in days (0 = every submission)', 'option', 'number', array( 0, 365 ) ),
			),
			'otp' => array(
				'otp_length'     => array( 'Code length', 'frontend', 'number', array( 6, 8 ) ),
				'otp_expiry'     => array( 'Code expiration in seconds', 'control', 'number', array( 120, 600 ) ),
				'failures'       => array( 'Maximum failed attempts', 'security', 'number', array( 1, 5 ) ),
				'resends'        => array( 'Maximum resends', 'security', 'number', array( 1, 3 ) ),
				'cooldown'       => array( 'Resend cooldown in seconds', 'security', 'number', array( 30, 120 ) ),
				'flow_lifetime'  => array( 'Maximum flow lifetime in seconds', 'control', 'number', array( 300, 1800 ) ),
				'lockout'        => array( 'Minimum lockout duration in seconds', 'control', 'number', array( 60, 1800 ) ),
				'proof_lifetime' => array( 'Proof lifetime in seconds', 'control', 'number', array( 120, 900 ) ),
				'identity_days'  => array( 'Reverification interval in days', 'option', 'number', array( 0, 365 ) ),
				'auto_verify'    => array( 'Submit complete OTP automatically', 'frontend', 'bool' ),
				'show_attempts'  => array( 'Show remaining attempts', 'frontend', 'bool' ),
			),
			'change' => array(
				'change_before'   => array( 'Allow change before sending', 'frontend', 'bool' ),
				'change_active'   => array( 'Allow change during active code', 'frontend', 'bool' ),
				'change_expired'  => array( 'Allow change after expiration', 'frontend', 'bool' ),
				'change_verified' => array( 'Allow change after verification', 'frontend', 'bool' ),
				'max_changes'     => array( 'Maximum address changes', 'frontend', 'number', array( 0, 20 ) ),
				'confirm_abandon' => array( 'Confirm before cancelling during an address change', 'frontend', 'bool' ),
				'public_cancel'   => array( 'Allow the public API to cancel its own challenge', 'control', 'bool' ),
			),
			'abuse' => $this->abuse_fields(),
			'appearance' => array(
				'mode'            => array( 'Display mode', 'frontend', 'enum', array( 'modal', 'inline', 'page' ) ),
				'trigger'         => array( 'Open verification', 'frontend', 'enum', array( 'blur', 'debounce', 'manual', 'submit' ) ),
				'debounce'        => array( 'Typing pause in milliseconds', 'frontend', 'number', array( 300, 3000 ) ),
				'theme'           => array( 'Color mode', 'frontend', 'enum', array( 'auto', 'light', 'dark' ) ),
				'appearance_logo' => array( 'Logo attachment ID (same site)', 'control', 'number', array( 0, 2147483647 ) ),
				'primary_color'   => array( 'Primary text color', 'control', 'color' ),
				'accent_color'    => array( 'Accent color', 'control', 'color' ),
				'button_color'    => array( 'Primary button color', 'control', 'color' ),
				'border_radius'   => array( 'Border radius in pixels', 'control', 'number', array( 6, 32 ) ),
				'overlay_opacity' => array( 'Overlay opacity percent', 'control', 'number', array( 35, 90 ) ),
				'animation'       => array( 'Animation', 'control', 'enum', array( 'normal', 'subtle', 'none' ) ),
				'public_prompt'   => array( 'Confirmation message (optional)', 'control', 'text' ),
				'public_success'  => array( 'Success message (optional)', 'control', 'text' ),
				'escape'          => array( 'Allow Escape to close', 'frontend', 'bool' ),
				'close_button'    => array( 'Show close button', 'frontend', 'bool' ),
				'backdrop'        => array( 'Close on backdrop click', 'frontend', 'bool' ),
				'auto_close'      => array( 'Close after verification', 'frontend', 'bool' ),
			),
			'mail' => array(
				'brand'        => array( 'Brand', 'mail', 'text' ),
				'sender_name'  => array( 'Sender name', 'mail', 'text' ),
				'sender_email' => array( 'Sender address', 'mail', 'email' ),
				'subject'      => array( 'Subject template', 'mail', 'text' ),
				'header'       => array( 'Email header text', 'mail', 'text' ),
				'footer'       => array( 'Email footer text', 'mail', 'text' ),
				'logo_url'     => array( 'Logo URL (HTTPS)', 'mail', 'url' ),
				'locale'       => array( 'Language (blank follows site)', 'mail', 'enum', array( '', 'en', 'ro' ) ),
			),
			'integrations' => array(
				'turnstile_mode'         => array( 'Cloudflare Turnstile policy', 'security', 'enum', array( 'disabled', 'always', 'suspicious', 'failures' ) ),
				'turnstile_site_key'     => array( 'Public site key', 'security', 'text' ),
				'turnstile_secret'       => array( 'Secret key (blank keeps existing key)', 'security', 'secret' ),
				'turnstile_checkout'     => array( 'Turnstile at checkout', 'virtual', 'bool' ),
				'turnstile_registration' => array( 'Turnstile for registration', 'virtual', 'bool' ),
			),
			'privacy' => array(
				'retention_days'         => array( 'Retention in days', 'option', 'number', array( 1, 90 ) ),
				'journeys_enabled'       => array( 'Collect pseudonymous checkout diagnostics', 'option', 'bool' ),
				'erase_uninstall'        => array( 'Permanently remove plugin data on uninstall', 'control', 'bool' ),
				'recipient_display'      => array( 'Recipient display in lists', 'control', 'enum', array( 'masked', 'hidden' ) ),
				'show_request_reference' => array( 'Show short pseudonymous request references', 'control', 'bool' ),
			),
			'advanced' => array(
				'expiring_soon' => array( 'Expiring soon threshold in seconds', 'control', 'number', array( 30, 900 ) ),
				'debug'         => array( 'Include safe diagnostic category in local PHP error log', 'control', 'bool' ),
			),
			default => throw new InvalidArgumentException( 'Unknown settings section.' ),
		};
	}

	private function abuse_fields(): array {
		$fields = array();
		foreach ( Configuration::LIMITS as $key => $default ) {
			if ( in_array( $key, array( 'failures', 'resends', 'cooldown' ), true ) ) {
				continue;
			}
			$fields[ $key ] = array( ucfirst( str_replace( '_', ' ', $key ) ), 'security', 'number', array( 1, min( 100000, max( 20, $default * 10 ) ) ) );
		}
		foreach ( array( 'trusted_proxies', 'allow_domains', 'deny_domains', 'disposable_domains' ) as $key ) {
			$fields[ $key ] = array( ucfirst( str_replace( '_', ' ', $key ) ), 'security', 'list' );
		}
		$fields['proxy_header']     = array( 'Trusted proxy header', 'security', 'enum', array( 'none', 'x-forwarded-for', 'cf-connecting-ip' ) );
		$fields['syntax']           = array( 'Email syntax validation', 'security', 'enum', array( 'php', 'WordPress' ) );
		$fields['dns_check']        = array( 'Check domain mail routing with DNS', 'security', 'bool' );
		$fields['block_disposable'] = array( 'Block disposable domains', 'security', 'bool' );
		return $fields;
	}

	private function storage(): array {
		$security = $this->configuration->security();
		return array(
			'control'  => $this->configuration->control(),
			'frontend' => $this->configuration->frontend(),
			'security' => $security,
			'mail'     => ( new EmailTemplate() )->settings(),
			'option'   => array(
				'checkout_mode'    => $this->configuration->strict_checkout() ? 'strict' : 'standard',
				'identity_mode'    => $this->configuration->identity_mode(),
				'identity_days'    => $this->configuration->identity_days(),
				'retention_days'   => $this->configuration->retention_days(),
				'journeys_enabled' => $this->configuration->journeys_enabled(),
			),
			'virtual'  => array(
				'turnstile_checkout'     => in_array( 'checkout', $security['turnstile_contexts'], true ),
				'turnstile_registration' => in_array( 'registration', $security['turnstile_contexts'], true ),
			),
		);
	}

	public function values( string $tab ): array {
		$state = $this->storage();
		$data  = array();
		foreach ( $this->fields( $tab ) as $key => $field ) {
			$data[ $key ] = 'secret' === $field[2] ? '' : ( $state[ $field[1] ][ $key ] ?? '' );
		}
		return $data;
	}

	private function validate( mixed $value, array $field ): mixed {
		list( $label, , $type ) = $field;
		$valid                  = match ( $type ) {
			'bool' => is_bool( $value ),
			'number' => is_int( $value ) && $value >= $field[3][0] && $value <= $field[3][1],
			'enum' => in_array( $value, $field[3], true ),
			'list' => is_string( $value ) && strlen( $value ) <= 16000,
			'color' => is_string( $value ) && ( '' === $value || preg_match( '/^#[a-fA-F0-9]{6}$/D', $value ) ),
			'email' => is_string( $value ) && ( '' === $value || is_email( $value ) ),
			'url' => is_string( $value ) && strlen( $value ) <= 2048 && ( '' === $value || ( 'https' === wp_parse_url( $value, PHP_URL_SCHEME ) && wp_parse_url( $value, PHP_URL_HOST ) ) ),
			default => is_string( $value ) && strlen( $value ) <= 256,
		};
		if ( ! $valid ) {
			throw new InvalidArgumentException( $label . ' has an invalid value.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
		}
		return is_string( $value ) && ! in_array( $type, array( 'url', 'list', 'secret' ), true ) ? sanitize_text_field( $value ) : $value;
	}

	public function save( array $sections ): void {
		$state = $this->storage();
		$dirty = array();
		foreach ( $sections as $tab => $input ) {
			$fields = $this->fields( $tab );
			if ( ! is_array( $input ) || array_diff_key( $input, $fields ) ) {
				throw new InvalidArgumentException( 'Unknown setting.' );
			}
			foreach ( $input as $key => $value ) {
				$field                      = $fields[ $key ];
				$state[ $field[1] ][ $key ] = $this->validate( $value, $field );
				$dirty[ $field[1] ]         = true;
			}
		}
		$control = $state['control'];
		if ( $control['otp_expiry'] > $control['flow_lifetime'] || $state['security']['cooldown'] >= $control['otp_expiry'] ) {
			throw new InvalidArgumentException( 'Resend cooldown must be shorter than code expiration, and expiration cannot exceed flow lifetime.' );
		}
		if ( ! $state['frontend']['escape'] && ! $state['frontend']['close_button'] ) {
			throw new InvalidArgumentException( 'Keep Escape or the close button enabled for keyboard access.' );
		}
		if ( $control['enabled'] && $control['registration'] && $this->configuration->checkout_signup() && ( ! $control['checkout'] || ! $control['guest'] ) ) {
			throw new InvalidArgumentException( 'Guest and checkout protection are required while checkout account creation is enabled.' );
		}
		if ( isset( $dirty['virtual'] ) || isset( $dirty['security'] ) ) {
			$state['security']['turnstile_contexts'] = array_values( array_filter( array( $state['virtual']['turnstile_checkout'] ? 'checkout' : '', $state['virtual']['turnstile_registration'] ? 'registration' : '' ) ) );
			$state['security']                       = $this->security->sanitize( $state['security'] );
			if ( 'disabled' !== ( $state['security']['turnstile_mode'] ?? 'disabled' ) && ( empty( $state['security']['turnstile_site_key'] ) || empty( $state['security']['turnstile_contexts'] ) || ( empty( $state['security']['_turnstile_secret'] ) && ! ( defined( 'ZEG_TURNSTILE_SECRET' ) && ZEG_TURNSTILE_SECRET ) ) ) ) {
				throw new InvalidArgumentException( 'An enabled Turnstile policy needs a site key, secret key and at least one context.' );
			}
			$dirty['security'] = true;
		}
		if ( isset( $dirty['mail'] ) ) {
			$state['mail'] = $this->mail->sanitize( $state['mail'] );
		}
		if ( get_settings_errors() ) {
			throw new InvalidArgumentException( 'The submitted mail or abuse-prevention settings could not be validated.' );
		}
		foreach ( array( 'control', 'frontend', 'security', 'mail' ) as $group ) {
			if ( isset( $dirty[ $group ] ) ) {
				$this->write( 'zeg_' . $group, $state[ $group ] );
			}
		}
		if ( isset( $dirty['option'] ) ) {
			foreach ( $state['option'] as $name => $value ) {
				$this->write( 'zeg_' . $name, $value );
			}
		}
		$this->audit->record( 'configuration_changed', $this->data->actor(), array( 'reason' => 'changed' ) );
	}

	private function write( string $name, mixed $value ): void {
		if ( ! update_option( $name, $value, false ) && get_option( $name ) != $value ) { // phpcs:ignore Universal.Operators.StrictComparisons.LooseNotEqual -- WordPress coerces scalar options on retrieval.
			throw new RuntimeException( 'Settings write failed.' );
		}
	}

	public function export(): array {
		$output = array();
		foreach ( array_keys( self::TABS ) as $tab ) {
			$values = $this->values( $tab );
			unset( $values['turnstile_secret'], $values['erase_uninstall'] );
			foreach ( $values as &$value ) {
				if ( is_array( $value ) ) {
					$value = implode( "\n", $value );
				}
			}
			$output[ $tab ] = $values;
		}
		return $output;
	}

	public function reset(): void {
		foreach ( array( 'control', 'frontend', 'mail', 'checkout_mode', 'identity_mode', 'identity_days', 'retention_days', 'journeys_enabled' ) as $option ) {
			delete_option( 'zeg_' . $option );
		}
		$secret = $this->configuration->secret_cipher();
		$this->write( 'zeg_security', array( '_turnstile_secret' => $secret ) );
		$this->audit->record( 'configuration_changed', $this->data->actor(), array( 'reason' => 'manual' ) );
	}
}

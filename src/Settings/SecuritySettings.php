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
	public function __construct( private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function register(): void {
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
}

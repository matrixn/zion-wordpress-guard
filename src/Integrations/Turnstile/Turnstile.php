<?php
declare(strict_types=1);
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Typed exception data is encoded by REST, never emitted as HTML.

namespace Zion\EmailGuard\Integrations\Turnstile;

use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;
use Zion\EmailGuard\Settings\Configuration;

final class Turnstile {
	public function __construct( private readonly Configuration $configuration, private readonly Limiter $limiter, private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function required( string $purpose, string $session, string $ip ): bool {
		$p = $this->configuration->security();
		if ( 'disabled' === $p['turnstile_mode'] || ! in_array( $purpose, $p['turnstile_contexts'], true ) ) {
			return false;
		}
		$failures = max( $this->limiter->hits( 'failed:' . $session ), $this->limiter->hits( 'failed-ip:' . ClientIp::budget_key( $ip ) ) );
		return 'always' === $p['turnstile_mode'] || $failures >= $p['turnstile_threshold'] || ( 'suspicious' === $p['turnstile_mode'] && $this->limiter->hits( 'suspicious:' . $session ) > 0 );
	}

	public function enforce( string $purpose, string $session, string $ip, string $token ): void {
		if ( ! $this->required( $purpose, $session, $ip ) ) {
			return;
		}
		$p      = $this->configuration->security();
		$action = 'zeg_' . $purpose;
		$this->audit->record( 'turnstile_required', $session );
		if ( '' === $p['turnstile_site_key'] || ( ! defined( 'ZEG_TURNSTILE_SECRET' ) && '' === $this->configuration->secret_cipher() ) ) {
			$this->audit->record( 'turnstile_unavailable', $session );
			throw new PublicFailure( 'zeg_turnstile_unavailable', __( 'The security check is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
		}
		if ( '' === $token ) {
			throw new PublicFailure(
				'zeg_turnstile_required',
				__( 'Complete the security check before requesting verification.', 'zion-email-guard' ),
				403,
				0,
				array(
					'turnstile' => array(
						'site_key' => $p['turnstile_site_key'],
						'action'   => $action,
					),
				)
			);
		}
		if ( strlen( $token ) > 2048 || ! $this->limiter->allow( 'turnstile-token:' . $token, 1, 600 ) ) {
			$this->reject( $session );
		}
		$this->limiter->enforce( 'turnstile-ip:' . ClientIp::budget_key( $ip ), 30, 600 );
		$this->limiter->enforce( 'turnstile-site', 1000, 3600 );
		try {
			$secret = defined( 'ZEG_TURNSTILE_SECRET' ) ? (string) ZEG_TURNSTILE_SECRET : $this->crypto->open( $this->configuration->secret_cipher() );
			if ( '' === $secret ) {
				throw new \RuntimeException( 'Missing Turnstile configuration.' );
			}
			$response = wp_remote_post(
				'https://challenges.cloudflare.com/turnstile/v0/siteverify',
				array(
					'timeout'             => 5,
					'redirection'         => 0,
					'sslverify'           => true,
					'limit_response_size' => 8192,
					'body'                => array(
						'secret'   => $secret,
						'response' => $token,
						'remoteip' => $ip,
					),
				)
			);
			unset( $secret );
			if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
				throw new \RuntimeException( 'Provider unavailable.' );
			}
			$data = json_decode( wp_remote_retrieve_body( $response ), true );
			if ( ! is_array( $data ) || ! array_key_exists( 'success', $data ) || in_array( 'internal-error', (array) ( $data['error-codes'] ?? array() ), true ) ) {
				throw new \RuntimeException( 'Invalid provider response.' );
			}
		} catch ( \Throwable $error ) {
			$this->audit->record( 'turnstile_unavailable', $session );
			throw new PublicFailure( 'zeg_turnstile_unavailable', __( 'The security check is temporarily unavailable. Please try again.', 'zion-email-guard' ), 503, 30 );
		}
		$timestamp     = is_string( $data['challenge_ts'] ?? null ) ? strtotime( $data['challenge_ts'] ) : false;
		$expected_host = strtolower( rtrim( (string) wp_parse_url( home_url(), PHP_URL_HOST ), '.' ) );
		if ( preg_match( '/[^\x00-\x7f]/', $expected_host ) && function_exists( 'idn_to_ascii' ) ) {
			$expected_host = (string) idn_to_ascii( $expected_host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46 );
		}
		if ( true !== $data['success'] || ! is_string( $data['hostname'] ?? null ) || ! hash_equals( $expected_host, strtolower( rtrim( $data['hostname'], '.' ) ) ) || ( $data['action'] ?? '' ) !== $action || false === $timestamp || $timestamp < time() - 300 || $timestamp > time() + 60 ) {
			$this->reject( $session );
		}
		$this->audit->record( 'turnstile_accepted', $session );
	}

	private function reject( string $session ): never {
		$this->audit->record( 'turnstile_rejected', $session );
		throw new PublicFailure( 'zeg_turnstile_failed', __( 'The security check expired or could not be validated. Please try again.', 'zion-email-guard' ) );
	}
}

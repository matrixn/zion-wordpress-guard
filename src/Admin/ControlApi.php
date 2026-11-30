<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use InvalidArgumentException;
use Throwable;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Core\HealthCheck;
use Zion\EmailGuard\Database\Migrations;
use Zion\EmailGuard\Mail\EmailTemplate;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Security\PublicFailure;

final class ControlApi implements Integration {
	public const NAMESPACE = 'zion-email-guard-control/v1';
	private const ROUTES   = array(
		'overview'      => Capabilities::ACCESS,
		'monitor'       => Capabilities::LOGS,
		'email'         => Capabilities::LOGS,
		'events'        => Capabilities::LOGS,
		'timeline'      => Capabilities::LOGS,
		'reveal'        => Capabilities::REVEAL,
		'export'        => Capabilities::EXPORT,
		'settings'      => Capabilities::SETTINGS,
		'save'          => Capabilities::SETTINGS,
		'config-export' => Capabilities::EXPORT,
		'config-import' => Capabilities::SETTINGS,
		'reset'         => Capabilities::SETTINGS,
		'cancel'        => Capabilities::SECURITY,
		'revoke'        => Capabilities::SECURITY,
		'clear-locks'   => Capabilities::SECURITY,
		'exemptions'    => Capabilities::SECURITY,
		'exemption'     => Capabilities::SECURITY,
		'cleanup'       => Capabilities::SECURITY,
		'preview'       => Capabilities::SETTINGS,
		'test-mail'     => Capabilities::SETTINGS,
		'onboard'       => Capabilities::SETTINGS,
		'health'        => Capabilities::ACCESS,
		'integrity'     => Capabilities::SECURITY,
	);

	public function __construct( private readonly ControlData $data, private readonly ControlActions $actions, private readonly ControlSettings $settings, private readonly MailAudit $mail, private readonly HealthCheck $health, private readonly Logger $audit, private readonly Crypto $crypto ) {}

	public function register(): void {
		add_action( 'rest_api_init', array( $this, 'routes' ) );
		add_filter( 'rest_post_dispatch', array( $this, 'no_cache' ), 10, 3 );
	}

	public function routes(): void {
		foreach ( self::ROUTES as $action => $capability ) {
			register_rest_route(
				self::NAMESPACE,
				'/' . $action,
				array(
					'methods'             => 'POST',
					'permission_callback' => fn( WP_REST_Request $request ) => $this->permission( $request, $capability ),
					'callback'            => fn( WP_REST_Request $request ) => $this->dispatch( $action, $request ),
				)
			);
		}
	}

	public function permission( WP_REST_Request $request, string $capability ): bool|WP_Error {
		if ( ! Capabilities::permits( $capability ) ) {
			return new WP_Error( 'zeg_admin_forbidden', __( 'You do not have permission for this action.', 'zion-email-guard' ), array( 'status' => 403 ) );
		}
		if ( ! wp_verify_nonce( $request->get_header( 'x-wp-nonce' ), 'wp_rest' ) ) {
			return new WP_Error( 'zeg_admin_csrf', __( 'Reload Control Center to renew your session.', 'zion-email-guard' ), array( 'status' => 403 ) );
		}
		return true;
	}

	public function no_cache( mixed $response, object $server, WP_REST_Request $request ): mixed {
		if ( str_starts_with( $request->get_route(), '/' . self::NAMESPACE . '/' ) && $response instanceof WP_REST_Response ) {
			$response->header( 'Cache-Control', 'no-store, private, max-age=0' );
			$response->header( 'Pragma', 'no-cache' );
			$code = $response->get_data()['code'] ?? '';
			if ( get_current_user_id() > 0 && in_array( $code, array( 'zeg_admin_forbidden', 'zeg_admin_csrf', 'rest_cookie_invalid_nonce' ), true ) ) {
				try {
					$this->audit->record( 'admin_access_denied', $this->data->actor(), array( 'reason' => 'manual' ) );
				} catch ( Throwable $error ) {
					ErrorHandler::report( $error );
				}
			}
		}
		return $response;
	}

	public function dispatch( string $action, WP_REST_Request $request ): WP_REST_Response|WP_Error {
		try {
			if ( strlen( (string) $request->get_body() ) > 100000 ) {
				return new WP_Error( 'zeg_admin_payload', __( 'The request is too large.', 'zion-email-guard' ), array( 'status' => 413 ) );
			}
			$body = $request->get_json_params();
			if ( ! is_array( $body ) || ! str_starts_with( ltrim( (string) $request->get_body() ), '{' ) ) {
				throw new InvalidArgumentException( 'Send a JSON object.' );
			}
			return new WP_REST_Response( $this->execute( $action, $body ), 200 );
		} catch ( InvalidArgumentException | PublicFailure $error ) {
			return new WP_Error( 'zeg_admin_invalid', $error->getMessage(), array( 'status' => $error instanceof PublicFailure ? $error->status : 400 ) );
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			return new WP_Error( 'zeg_admin_unavailable', __( 'The action could not be completed. Check storage and site health.', 'zion-email-guard' ), array( 'status' => 503 ) );
		}
	}

	private function id( array $body ): string {
		$id = $body['id'] ?? null;
		if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $id ) ) {
			throw new InvalidArgumentException( 'Choose a verification record.' );
		}
		return $id;
	}

	private function confirm( array $body ): void {
		if ( true !== ( $body['confirm'] ?? false ) ) {
			throw new InvalidArgumentException( 'Confirm the action before continuing.' );
		}
	}

	private function also( string $capability ): void {
		if ( ! Capabilities::permits( $capability ) ) {
			throw new PublicFailure( 'zeg_admin_forbidden', 'You do not have permission for this action.', 403 ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped
		}
	}

	private function execute( string $action, array $body ): array {
		switch ( $action ) {
			case 'overview':
				return $this->data->overview( $body );
			case 'monitor':
			case 'email':
			case 'events':
				return $this->data->grid( $action, $body );
			case 'timeline':
				return $this->data->timeline( $this->id( $body ), (int) ( $body['page'] ?? 1 ) );
			case 'reveal':
				$this->also( Capabilities::LOGS );
				return array( 'recipient' => $this->actions->reveal( $this->id( $body ) ) );
			case 'export':
				$this->also( Capabilities::LOGS );
				$kind = $body['kind'] ?? '';
				if ( ! in_array( $kind, array( 'email', 'events' ), true ) ) {
					throw new InvalidArgumentException( 'Choose a permitted export.' );
				}
				$rows = $this->data->grid( $kind, $body, 500 );
				$this->audit->record(
					'logs_exported',
					$this->data->actor(),
					array(
						'reason'   => 'manual',
						'metadata' => array( 'count' => count( $rows['rows'] ) ),
					)
				);
				return $rows;
			case 'settings':
				$tab = $this->tab( $body );
				return array(
					'fields' => $this->settings->fields( $tab ),
					'values' => $this->settings->values( $tab ),
				);
			case 'save':
				$tab    = $this->tab( $body );
				$values = $body['values'] ?? null;
				if ( ! is_array( $values ) ) {
					throw new InvalidArgumentException( 'Invalid settings payload.' );
				}
				if ( in_array( $tab, array( 'general', 'otp', 'abuse', 'integrations', 'privacy' ), true ) ) {
					$this->also( Capabilities::SECURITY );
				}
				if ( 'general' === $tab || ! empty( $values['erase_uninstall'] ) ) {
					$this->confirm( $body );
				}
				$this->save( array( $tab => $values ) );
				return array( 'saved' => true );
			case 'config-export':
				$this->also( Capabilities::SETTINGS );
				$this->audit->record( 'logs_exported', $this->data->actor(), array( 'reason' => 'manual' ) );
				return array(
					'format'   => 1,
					'settings' => $this->settings->export(),
				);
			case 'config-import':
				$this->also( Capabilities::SECURITY );
				$this->confirm( $body );
				if ( 1 !== ( $body['format'] ?? null ) || ! is_array( $body['settings'] ?? null ) || isset( $body['settings']['integrations']['turnstile_secret'] ) || isset( $body['settings']['privacy']['erase_uninstall'] ) ) {
					throw new InvalidArgumentException( 'Select a compatible configuration export without a secret key or uninstall directive.' );
				}
				$this->save( $body['settings'] );
				return array( 'saved' => true );
			case 'reset':
				$this->also( Capabilities::SECURITY );
				$this->confirm( $body );
				$this->settings->reset();
				return array( 'saved' => true );
			case 'cancel':
			case 'revoke':
				$this->confirm( $body );
				return array( 'changed' => $this->actions->challenge( $this->id( $body ), 'revoke' === $action ) );
			case 'exemptions':
				return array( 'rows' => $this->actions->exemptions() );
			case 'exemption':
				$this->confirm( $body );
				$this->actions->exemption( (int) ( $body['user'] ?? 0 ), (int) ( $body['hours'] ?? -1 ) );
				return array( 'saved' => true );
			case 'clear-locks':
				$this->confirm( $body );
				return array( 'removed' => $this->actions->clear_expired() );
			case 'cleanup':
				$this->confirm( $body );
				$this->actions->cleanup();
				return array( 'done' => true );
			case 'preview':
				$this->audit->record( 'template_preview', $this->data->actor(), array( 'reason' => 'test' ) );
				return array( 'html' => ( new EmailTemplate() )->render( 'preview@example.invalid', '123456', $this->crypto->token() . '@preview.invalid' )->html );
			case 'test-mail':
				$this->confirm( $body );
				return array( 'message' => $this->mail->send_test( is_string( $body['email'] ?? null ) ? $body['email'] : '' ) );
			case 'onboard':
				update_option( 'zeg_onboarded', true, false );
				$this->audit->record( 'configuration_changed', $this->data->actor(), array( 'reason' => 'manual' ) );
				return array( 'saved' => true );
			case 'integrity':
				$result = $this->audit->integrity();
				if ( ! $result['valid'] ) {
					$this->audit->record( 'integrity_failed', $this->data->actor(), array( 'reason' => 'manual' ) );
				}
				return $result;
			case 'health':
				$cleanup = wp_next_scheduled( 'zeg_cleanup' );
				return array(
					'checks'        => $this->health->inspect(),
					'warnings'      => $this->health->warnings(),
					'schema'        => Migrations::VERSION,
					'stored_schema' => (int) get_option( 'zeg_schema_version' ),
					'wordpress'     => get_bloginfo( 'version' ),
					'woocommerce'   => defined( 'WC_VERSION' ) ? WC_VERSION : '',
					'classic'       => class_exists( 'WooCommerce' ),
					'blocks'        => ( new \Zion\EmailGuard\Settings\Configuration() )->supports_blocks(),
					'wp_mail'       => function_exists( 'wp_mail' ),
					'php'           => PHP_VERSION,
					'cleanup'       => false !== $cleanup ? $cleanup : null,
					'onboarded'     => (bool) get_option( 'zeg_onboarded', false ),
				);
		}
		throw new InvalidArgumentException( 'Unknown operation.' );
	}

	private function tab( array $body ): string {
		if ( ! is_string( $body['tab'] ?? null ) || ! isset( ControlSettings::TABS[ $body['tab'] ] ) ) {
			throw new InvalidArgumentException( 'Choose an existing settings tab.' );
		}
		return $body['tab'];
	}

	private function save( array $sections ): void {
		if ( defined( 'ABSPATH' ) && ! function_exists( 'get_settings_errors' ) ) {
			require_once ABSPATH . 'wp-admin/includes/template.php';
		}
		$this->settings->save( $sections );
	}
}

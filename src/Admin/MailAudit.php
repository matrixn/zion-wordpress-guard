<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Throwable;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Audit\Recipients;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Mail\DeliveryEngine;
use Zion\EmailGuard\Mail\EmailTemplate;
use Zion\EmailGuard\RateLimiting\Limiter;
use Zion\EmailGuard\RateLimiting\SendPolicy;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;

final class MailAudit implements Integration {
	private string $feedback = '';
	private string $preview  = '';
	private string $revealed = '';
	private string $search   = '';

	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit, private readonly Recipients $recipients, private readonly DeliveryEngine $delivery, private readonly Limiter $limiter, private readonly SendPolicy $send_policy ) {}

	public function register(): void {
		add_action(
			'admin_menu',
			function (): void {
				add_submenu_page( 'options-general.php', __( 'Email and security audit', 'zion-email-guard' ), 'Zion — ' . __( 'Email and audit', 'zion-email-guard' ), 'manage_options', 'zion-email-guard-audit', array( $this, 'render' ) );
			}
		);
		add_action( 'admin_init', array( $this, 'initialize' ) );
		add_action(
			'updated_option',
			function ( string $option ): void {
				if ( in_array( $option, array( 'zeg_mail', 'zeg_retention_days', 'zeg_journeys_enabled', 'zeg_checkout_mode', 'zeg_identity_days', 'zeg_identity_mode' ), true ) ) {
					$this->audit->record( 'configuration_changed', $this->actor(), array( 'reason' => 'changed' ) );
				}
			}
		);
	}

	private function actor(): string {
		return $this->crypto->digest( 'admin', (string) get_current_user_id() );
	}

	public function sanitize( mixed $input ): array {
		$old = ( new EmailTemplate() )->settings();
		if ( ! is_array( $input ) ) {
			return $old;
		}
		$result = array();
		foreach ( array( 'brand', 'subject', 'sender_name', 'sender_email', 'logo_url', 'locale', 'header', 'footer' ) as $key ) {
			$value          = is_string( $input[ $key ] ?? null ) ? $input[ $key ] : '';
			$result[ $key ] = substr( sanitize_text_field( $value ), 0, 'logo_url' === $key ? 2048 : 200 );
		}
		try {
			EmailTemplate::subject( $result['subject'], 'Site', 'Zion Email Guard' );
		} catch ( Throwable ) {
			$result['subject'] = $old['subject'];
			add_settings_error( 'zeg_mail', 'subject', __( 'Subject permits only {site_name} and {brand}.', 'zion-email-guard' ) );
		}
		if ( '' !== $result['sender_email'] && ! is_email( $result['sender_email'] ) ) {
			$result['sender_email'] = $old['sender_email'];
			add_settings_error( 'zeg_mail', 'sender', __( 'Enter a valid sender address.', 'zion-email-guard' ) );
		}
		$result['logo_url'] = 'https' === wp_parse_url( $result['logo_url'], PHP_URL_SCHEME ) ? esc_url_raw( $result['logo_url'], array( 'https' ) ) : '';
		$result['locale']   = in_array( $result['locale'], array( 'ro', 'en' ), true ) ? $result['locale'] : '';
		return $result;
	}

	public function send_test( string $input ): string {
		$email = Email::normalize( $input );
		$this->limiter->enforce( 'admin-mail:' . get_current_user_id(), 3, 3600 );
		$this->send_policy->reserve( $this->crypto->digest( 'email', $email ), $this->actor(), 'test', ( new \Zion\EmailGuard\Security\ClientIp( new \Zion\EmailGuard\Settings\Configuration() ) )->extract( $_SERVER ) );
		$row = $this->connection->transaction( fn(): array => $this->delivery->reserve( $this->crypto->token(), 0, 'test', $email ) );
		$this->audit->record( 'test_email_requested', $this->actor(), $this->delivery->context( $row, 'test' ) );
		$result = $this->delivery->dispatch( (int) $row['id'], $email, '123456' );
		return 'accepted' === $result->status ? __( 'Test accepted by transport. Inbox delivery is not confirmed. The dummy code grants no verification.', 'zion-email-guard' ) : __( 'Test failed or its transport result is uncertain. Inspect the delivery record.', 'zion-email-guard' );
	}

	public function initialize(): void {
		register_setting(
			'zeg_mail_settings',
			'zeg_mail',
			array(
				'type'              => 'array',
				'show_in_rest'      => false,
				'sanitize_callback' => array( $this, 'sanitize' ),
			)
		);
		// Administrative actions use POST, capability checks, a dedicated nonce and persistent quotas.
		if ( ! isset( $_GET['page'] ) || 'zion-email-guard-audit' !== $_GET['page'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Routing only.
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		nocache_headers();
		header( 'Cache-Control: no-store, private, max-age=0' );
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! isset( $_POST['zeg_action'] ) ) {
			return;
		}
		$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'zeg_audit_action' ) ) {
			$this->audit->record( 'csrf_denied', $this->actor(), array( 'reason' => 'csrf' ) );
			wp_die( esc_html__( 'This administrative request could not be verified.', 'zion-email-guard' ), '', array( 'response' => 403 ) );
		}
		$action = is_string( $_POST['zeg_action'] ) ? sanitize_key( $_POST['zeg_action'] ) : '';
		$needed = match ( $action ) {
			'reveal' => Capabilities::REVEAL, 'export' => Capabilities::EXPORT, 'integrity' => Capabilities::SECURITY,
			'preview', 'test' => Capabilities::SETTINGS, default => Capabilities::LOGS,
		};
		if ( ! Capabilities::permits( $needed ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ), '', array( 'response' => 403 ) );
		}
		try {
			$this->limiter->enforce( 'admin-audit:' . get_current_user_id(), 120, 3600 );
			if ( 'preview' === $action ) {
				$this->audit->record( 'template_preview', $this->actor(), array( 'reason' => 'test' ) );
				$this->preview = ( new EmailTemplate() )->render( 'preview@example.invalid', '123456', $this->crypto->token() . '@preview.invalid' )->html;
			} elseif ( 'test' === $action ) {
				$this->feedback = $this->send_test( is_string( $_POST['email'] ?? null ) ? sanitize_text_field( wp_unslash( $_POST['email'] ) ) : '' );
			} elseif ( 'reveal' === $action ) {
				$flow   = is_string( $_POST['recipient'] ?? null ) ? sanitize_text_field( wp_unslash( $_POST['recipient'] ) ) : '';
				$table  = $this->connection->table( 'deliveries' );
				$record = preg_match( '/^[a-f0-9]{64}$/D', $flow ) ? $this->connection->row( $this->connection->db->prepare( "SELECT recipient_hash FROM `$table` WHERE flow_id=%s ORDER BY id DESC LIMIT 1", $flow ) ) : null;
				if ( $record ) {
					$this->revealed = $this->recipients->reveal( $record['recipient_hash'] );
				}
			} elseif ( 'search' === $action ) {
				$this->search = $this->crypto->digest( 'email', Email::normalize( is_string( $_POST['email'] ?? null ) ? sanitize_text_field( wp_unslash( $_POST['email'] ) ) : '' ) );
				$this->audit->record(
					'recipient_accessed',
					$this->actor(),
					array(
						'recipient_hash' => $this->search,
						'reason'         => 'manual',
					)
				);
			} elseif ( 'export' === $action ) {
				$this->audit->record( 'logs_exported', $this->actor(), array( 'reason' => 'manual' ) );
				header( 'Content-Type: application/json; charset=utf-8' );
				header( 'Content-Disposition: attachment; filename="zion-email-guard-audit.json"' );
				echo wp_json_encode( array_map( static fn( array $entry ): array => array_diff_key( $entry, array_flip( array( 'recipient_hash', 'request_hash', 'prev_hash', 'entry_hash', 'metadata' ) ) ), $this->rows( 'audit', 500, 0 ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Allowlisted JSON download.
				exit;
			} elseif ( 'integrity' === $action ) {
				$result         = $this->audit->integrity();
				$this->feedback = $result['valid'] ? sprintf( 'First audit segment valid; cursor %d, complete: %s. Use CLI for all segments.', $result['cursor'], $result['complete'] ? 'yes' : 'no' ) : __( 'Audit integrity check failed. Investigate storage or key changes.', 'zion-email-guard' );
			}
		} catch ( Throwable $error ) {
			\Zion\EmailGuard\Core\ErrorHandler::report( $error );
			$this->feedback = __( 'The action could not be completed. Check limits, configuration and storage health.', 'zion-email-guard' );
		}
	}

	public function rows( string $kind, int $limit, int $after ): array {
		if ( ! Capabilities::permits( Capabilities::LOGS ) || ! in_array( $kind, array( 'audit', 'deliveries' ), true ) ) {
			throw new \RuntimeException( 'Audit access denied.' );
		}
		$c          = $this->connection;
		$table      = $c->table( $kind );
		$recipients = $c->table( 'recipients' );
		$counts     = $c->table( 'audit_counts' );
		$fields     = 'audit' === $kind ? 'a.id,a.event,a.severity,a.reason,a.created_at,a.correlation_id,a.flow_id,a.generation,a.purpose,a.recipient_hash,a.actor_type,a.user_id,a.request_hash,a.metadata,a.prev_hash,a.entry_hash,COALESCE(n.hits,1) AS occurrences' : 'a.id,a.status,a.reason,a.created_at,a.updated_at,a.message_id,a.flow_id,a.generation,a.purpose,a.recipient_hash';
		$join       = 'audit' === $kind ? " LEFT JOIN `$counts` n ON n.event_id=a.id" : '';
		$condition  = $this->search ? $c->db->prepare( ' AND a.recipient_hash=%s', $this->search ) : '';
		$cursor     = $after > 0 ? $c->db->prepare( ' AND a.id<%d', $after ) : '';
		$rows       = $c->db->get_results( $c->db->prepare( "SELECT $fields,r.masked FROM `$table` a LEFT JOIN `$recipients` r ON r.lookup_hash=a.recipient_hash $join WHERE 1=1 $condition $cursor ORDER BY a.id DESC LIMIT %d", max( 1, min( 500, $limit ) ) ), ARRAY_A );
		if ( $c->db->last_error ) {
			throw new \RuntimeException( 'Audit read unavailable.' );
		}
		if ( 'hidden' === ( new \Zion\EmailGuard\Settings\Configuration() )->control()['recipient_display'] ) {
			foreach ( $rows as &$entry ) {
				$entry['masked'] = null;
			}
		}
		return $rows;
	}

	private function action( string $action, string $label, string $extra = '' ): void {
		echo '<form method="post" style="display:inline-block;margin:5px">';
		wp_nonce_field( 'zeg_audit_action' );
		echo '<input type="hidden" name="zeg_action" value="' . esc_attr( $action ) . '">' . $extra; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Only internal fixed controls or escaped attributes passed below.
		submit_button( $label, 'secondary', 'submit', false );
		echo '</form>';
	}

	public function render(): void {
		if ( ! current_user_can( 'manage_options' ) || ! Capabilities::permits( Capabilities::LOGS ) || ! Capabilities::permits( Capabilities::SETTINGS ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Zion Email Guard — email and audit', 'zion-email-guard' ) . '</h1><p>' . esc_html__( 'Accepted means transport acceptance, never confirmed inbox delivery. Preview and test use a dummy code with no verification authority.', 'zion-email-guard' ) . '</p>';
		if ( $this->feedback || $this->revealed ) {
			echo '<div class="notice notice-info"><p>' . esc_html( '' !== $this->feedback ? $this->feedback : $this->revealed ) . '</p></div>';
		}
		echo '<h2>' . esc_html__( 'Mail branding', 'zion-email-guard' ) . '</h2><form method="post" action="options.php">';
		settings_fields( 'zeg_mail_settings' );
		settings_errors( 'zeg_mail' );
		$p = ( new EmailTemplate() )->settings();
		foreach ( array(
			'brand'        => 'Brand',
			'subject'      => 'Subject ({site_name}, {brand})',
			'sender_name'  => 'Sender name',
			'sender_email' => 'Sender email (blank uses WordPress/SMTP)',
			'logo_url'     => 'HTTPS logo URL (blank uses website logo)',
			'locale'       => 'Language: blank = site, ro or en',
		) as $key => $label ) {
			echo '<p><label for="zeg-mail-' . esc_attr( $key ) . '">' . esc_html( $label ) . '</label><br><input class="regular-text" id="zeg-mail-' . esc_attr( $key ) . '" name="zeg_mail[' . esc_attr( $key ) . ']" value="' . esc_attr( $p[ $key ] ) . '"></p>';
		}
		submit_button();
		echo '</form>';
		$this->action( 'preview', __( 'Preview dummy template', 'zion-email-guard' ) );
		$this->action( 'test', __( 'Send dummy test', 'zion-email-guard' ), '<label>Recipient <input type="email" name="email" required maxlength="254"></label> ' );
		$this->action( 'search', __( 'Search recipient', 'zion-email-guard' ), '<label>Recipient <input type="email" name="email" required maxlength="254"></label> ' );
		$this->action( 'export', __( 'Export latest 500 events', 'zion-email-guard' ) );
		$this->action( 'integrity', __( 'Check audit segment', 'zion-email-guard' ) );
		if ( $this->preview ) {
			echo '<iframe sandbox="" title="' . esc_attr__( 'Dummy email preview', 'zion-email-guard' ) . '" style="width:100%;max-width:640px;height:650px;border:0" srcdoc="' . esc_attr( $this->preview ) . '"></iframe>';
		}
		$after = isset( $_GET['after'] ) && is_scalar( $_GET['after'] ) ? absint( $_GET['after'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only cursor, bounded SQL.
		foreach ( array( 'deliveries', 'audit' ) as $kind ) {
			echo '<h2>' . esc_html( ucfirst( $kind ) ) . '</h2><table class="widefat"><thead><tr><th>UTC</th><th>Event / status</th><th>Recipient</th><th>Context</th></tr></thead><tbody>';
			$rows = $this->rows( $kind, 50, $after );
			foreach ( $rows as $row ) {
				echo '<tr><td>' . esc_html( $row['created_at'] ) . '</td><td>' . esc_html( ( $row['event'] ?? $row['status'] ) . ' / ' . $row['reason'] . ( isset( $row['occurrences'] ) ? ' ×' . $row['occurrences'] : '' ) ) . '</td><td>' . esc_html( $row['masked'] ?? '—' );
				if ( ! empty( $row['flow_id'] ) && ! empty( $row['masked'] ) && Capabilities::permits( Capabilities::REVEAL ) ) {
					$this->action( 'reveal', __( 'Reveal (audited)', 'zion-email-guard' ), '<input type="hidden" name="recipient" value="' . esc_attr( $row['flow_id'] ) . '">' );
				}
				echo '</td><td><small>' . esc_html( $row['purpose'] . ' g' . $row['generation'] . ' / ' . ( $row['correlation_id'] ?? $row['message_id'] ) ) . '</small></td></tr>';
			}
			echo '</tbody></table>';
			if ( count( $rows ) === 50 ) {
				echo '<p><a href="' . esc_url(
					add_query_arg(
						array(
							'page'  => 'zion-email-guard-audit',
							'after' => end( $rows )['id'],
						),
						admin_url( 'options-general.php' )
					)
				) . '">' . esc_html__( 'Older records', 'zion-email-guard' ) . '</a></p>';
			}
		}
		echo '</div>';
	}
}

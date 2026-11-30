<?php
/** Isolated fixture: synthetic messages only, no network mail and no printed secrets. */
declare(strict_types=1);
// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase, WordPress.WP.GlobalVariablesOverride.Prohibited -- Guarded fixture replaces PHPMailer network delivery and uses its public property API.
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Mail\DeliveryEngine;
use Zion\EmailGuard\Mail\Mailer;
use Zion\EmailGuard\Mail\EmailTemplate;
use Zion\EmailGuard\Mail\TransportResult;
use Zion\EmailGuard\Audit\Recipients;

$recipients      = new Recipients( $connection, $crypto, $audit );
$transport       = new class( $connection ) implements Zion\EmailGuard\Contracts\MailTransport {
	public int $calls            = 0;
	public string $mode          = 'accepted';
	public bool $outside         = true;
	public ?Closure $during_send = null;
	public function __construct( private readonly Zion\EmailGuard\Database\Connection $connection ) {}
	public function deliver( Zion\EmailGuard\Mail\Message $message ): TransportResult {
		if ( '' === $message->message_id ) {
			throw new RuntimeException( 'Fixture requires correlation.' );
		}
		++$this->calls;
		$this->outside = $this->outside && ! $this->connection->in_transaction();
		if ( $this->during_send ) {
			( $this->during_send )( $message );
		}
		if ( 'exception' === $this->mode ) {
			throw new RuntimeException( 'Synthetic private body and credentials must never be logged.' );
		}
		return new TransportResult( $this->mode, 'accepted' === $this->mode ? 'accepted' : 'transport_false' );
	}
};
$engine          = new DeliveryEngine( $connection, new Mailer( $transport ), $crypto, $audit, $recipients );
$deliveries      = $connection->table( 'deliveries' );
$audit_table     = $connection->table( 'audit' );
$recipient_table = $connection->table( 'recipients' );
require __DIR__ . '/mail-concurrency.php';
$reserve = static fn( string $email ): array => $connection->transaction( fn(): array => $engine->reserve( $crypto->token(), 1, 'registration', $email ) );
$row     = $reserve( 'mail-owner@example.test' );
$assert( 'pending' === $row['status'] && 64 === strlen( strstr( $row['message_id'], '@', true ) ), 'Unique message reservation has no plaintext OTP.' );
$assert( 'accepted' === $engine->dispatch( $row['id'], 'mail-owner@example.test', '482761' )->status && $transport->outside, 'Accepted transport executes outside every database transaction.' );
$stored = $connection->row( $wpdb->prepare( "SELECT * FROM `$deliveries` WHERE id=%d", $row['id'] ) );
$assert( 'accepted' === $stored['status'] && 'delivered' !== $stored['status'], 'Transport acceptance never means inbox delivery.' );
$assert( 'uncertain' === $engine->dispatch( $row['id'], 'mail-owner@example.test', '482761' )->status && 1 === $transport->calls, 'Duplicate reservation cannot call transport twice.' );
$assert( 'uncertain' === $engine->dispatch( $row['id'], 'another@example.test', '482761' )->status && 1 === $transport->calls, 'Recipient substitution cannot send a claimed message.' );
$correlated = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM `$audit_table` WHERE correlation_id=%s ORDER BY id", $row['message_id'] ), ARRAY_A );
$assert( array( 'mail_attempted', 'mail_accepted' ) === array_column( $correlated, 'event' ), 'Transport attempt/outcome share a single correlation.' );
$assert( $correlated[0]['flow_id'] === $row['flow_id'] && 1 === (int) $correlated[0]['generation'] && $correlated[0]['recipient_hash'] === $row['recipient_hash'], 'Correlation includes flow, challenge generation and recipient reference.' );
$transport->mode = 'failed';
$failed          = $reserve( 'mail-failed@example.test' );
$assert( 'failed' === $engine->dispatch( $failed['id'], 'mail-failed@example.test', '482761' )->status, 'Explicit transport false is failed.' );
$transport->mode = 'exception';
$unknown         = $reserve( 'mail-unknown@example.test' );
$assert( 'uncertain' === $engine->dispatch( $unknown['id'], 'mail-unknown@example.test', '482761' )->status, 'Transport exception is uncertain, not a definitive failure.' );
$assert( 'transport_exception' === $wpdb->get_var( $wpdb->prepare( "SELECT reason FROM `$deliveries` WHERE id=%d", $unknown['id'] ) ), 'Exception content is replaced with an allowlisted reason.' );
$interrupted = $reserve( 'mail-interrupted@example.test' );
$connection->execute( $wpdb->prepare( "UPDATE `$deliveries` SET created_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 16 MINUTE) WHERE id=%d", $interrupted['id'] ) );
$assert( 1 === $engine->recover(), 'Interrupted reservations recover in a bounded pass.' );
$assert( 'uncertain' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM `$deliveries` WHERE id=%d", $interrupted['id'] ) ), 'Recovery marks uncertainty without resending an OTP.' );
$assert( 0 === $engine->recover(), 'Recovery is idempotent.' );
$assert( 'uncertain' === $engine->dispatch( $interrupted['id'], 'mail-interrupted@example.test', '482761' )->status, 'Recovered reservations cannot be retried.' );
$uncertain_service = new Zion\EmailGuard\Verification\VerificationService( $connection, $crypto, $sessions, $limiter, $engine, $audit, $configuration, $send_policy, $screening );
try {
	$uncertain_service->issue( 'uncertain-proof@example.test', 'registration', '192.0.2.201' );
	$assert( false, 'Uncertain transport must not grant a usable challenge.' );
} catch ( RuntimeException ) {
	$assert( ! $uncertain_service->authorize( 'uncertain-proof@example.test', 'registration' ), 'Uncertain delivery fails closed for proof authorization.' );
}
$transport->mode        = 'accepted';
$transport->during_send = static function ( $message ) use ( $connection, $deliveries, $uncertain_service, &$cancel_code ): void {
	preg_match( '/\n\n([0-9]{6})\n\n/', $message->text, $captured );
	$cancel_code = $captured[1] ?? '';
	$active      = $connection->row( $connection->db->prepare( "SELECT flow_id,generation FROM `$deliveries` WHERE message_id=%s", $message->message_id ) );
	$uncertain_service->cancel( $active['flow_id'], (int) $active['generation'] );
};
$cancelled_id           = $uncertain_service->issue( 'cancel-during-send@example.test', 'registration', '192.0.2.201' );
$transport->during_send = null;
$challenges             = $connection->table( 'challenges' );
$assert( 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT consumed FROM `$challenges` WHERE flow_id=%s", $cancelled_id ) ) && 6 === strlen( $cancel_code ) && ! $uncertain_service->verify( $cancelled_id, $cancel_code ), 'Cancellation during transport cannot reactivate its challenge.' );
$fault                  = $reserve( 'finalize-fault@example.test' );
$transport->during_send = static function () use ( $connection, $deliveries ): void {
	$connection->execute( "RENAME TABLE `$deliveries` TO `{$deliveries}_unavailable`" );
};
$previous_errors        = $wpdb->suppress_errors( true );
try {
	$engine->dispatch( $fault['id'], 'finalize-fault@example.test', '482761' );
	$assert( false, 'Lost outcome storage must throw.' );
} catch ( RuntimeException ) {
	$assert( true, 'Storage loss after transport acceptance does not pretend the result was saved.' );
} finally {
	$connection->execute( "RENAME TABLE `{$deliveries}_unavailable` TO `$deliveries`" );
	$wpdb->suppress_errors( $previous_errors );
	$transport->during_send = null;
}
$connection->execute( $wpdb->prepare( "UPDATE `$deliveries` SET created_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 16 MINUTE) WHERE id=%d", $fault['id'] ) );
$assert( 1 === $engine->recover() && 'uncertain' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM `$deliveries` WHERE id=%d", $fault['id'] ) ), 'Lost finalization recovers as uncertain without sending a duplicate.' );
$pending = $reserve( 'mail-transaction@example.test' );
try {
	$connection->transaction( fn() => $engine->dispatch( $pending['id'], 'mail-transaction@example.test', '482761' ) );
	$assert( false, 'Transport in transaction must be rejected.' );
} catch ( RuntimeException ) {
	$assert( 'pending' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM `$deliveries` WHERE id=%d", $pending['id'] ) ), 'Nested transport rejection leaves a recoverable reservation.' );
}
$verifier = new class() implements Zion\EmailGuard\Contracts\DeliveryReceiptVerifier {
	public function verify( array $payload, string $signature ): ?array {
		return hash_equals( 'synthetic-trusted-signature', $signature ) ? $payload : null;
	}
};
$assert(
	! $engine->receipt(
		$verifier,
		array(
			'message_id' => $row['message_id'],
			'status'     => 'delivered',
		),
		'forged'
	),
	'Unauthenticated provider receipt cannot confirm delivery.'
);
$assert(
	$engine->receipt(
		$verifier,
		array(
			'message_id' => $row['message_id'],
			'status'     => 'deferred',
		),
		'synthetic-trusted-signature'
	),
	'Trusted deferred receipt is recorded.'
);
$assert(
	$engine->receipt(
		$verifier,
		array(
			'message_id' => $row['message_id'],
			'status'     => 'delivered',
		),
		'synthetic-trusted-signature'
	),
	'Only a trusted receipt confirms delivery.'
);
$assert(
	! $engine->receipt(
		$verifier,
		array(
			'message_id' => $row['message_id'],
			'status'     => 'delivered',
		),
		'synthetic-trusted-signature'
	),
	'Duplicate terminal receipt does not create a second event.'
);
$assert(
	! $engine->receipt(
		$verifier,
		array(
			'message_id' => $row['message_id'],
			'status'     => 'deferred',
		),
		'synthetic-trusted-signature'
	),
	'Late receipt cannot downgrade a terminal result.'
);
$assert(
	$engine->receipt(
		$verifier,
		array(
			'message_id' => $unknown['message_id'],
			'status'     => 'bounced',
		),
		'synthetic-trusted-signature'
	),
	'Trusted provider can resolve an uncertain send as bounced.'
);

$saved_branding = get_option( 'zeg_mail', array() );
update_option(
	'zeg_mail',
	array(
		'brand'        => '<img src=x onerror=alert(1)> {otp}',
		'subject'      => 'Code {site_name}',
		'sender_name'  => "Sender\r\nBcc: victim@example.test",
		'sender_email' => 'sender@example.test',
		'logo_url'     => 'javascript:alert(1)',
		'locale'       => 'en',
	)
);
$message = ( new EmailTemplate() )->render( 'template@example.test', '482761', $crypto->token() . '@example.test' );
$assert( ! str_contains( $message->html, '<img src=x' ) && ! str_contains( $message->html, 'javascript:' ), 'Template variables are escaped and unsafe logo schemes rejected.' );
$assert( str_contains( $message->html, '{otp}' ) && 1 === substr_count( $message->html, '>482761<' ), 'Substituted branding cannot recursively expand secret variables.' );
$assert( str_contains( $message->text, '482761' ) && ! str_contains( $message->text, '<table' ), 'Plain text alternative contains code without HTML layout.' );
$assert( ! str_contains( implode( '', $message->headers ), "\r" ) && ! str_contains( implode( '', $message->headers ), "\n" ), 'Sender identity cannot inject headers.' );
try {
	Zion\EmailGuard\Mail\EmailTemplate::subject( 'Leak {otp}', 'Site', 'Brand' );
	$assert( false, 'Secret subject variable must reject.' );
} catch ( InvalidArgumentException ) {
	$assert( true, 'Subject has a separate non-secret allowlist.' );
}
update_option( 'zeg_mail', array( 'locale' => 'ro' ) );
$assert( str_contains( ( new EmailTemplate() )->render( 'template@example.test', '482761', $crypto->token() . '@example.test' )->html, 'Confirmă adresa' ), 'Romanian template is available independently of admin locale.' );
update_option( 'zeg_mail', $saved_branding );

// Exercise actual wp_mail/PHPMailer hooks, replacing only the network send in this fixture.
remove_filter( 'pre_wp_mail', $mail_hook );
require_once ABSPATH . WPINC . '/PHPMailer/Exception.php';
require_once ABSPATH . WPINC . '/PHPMailer/PHPMailer.php';
require_once ABSPATH . WPINC . '/class-wp-phpmailer.php';
global $phpmailer;
$phpmailer    = new class( true ) extends WP_PHPMailer {
	public bool $multipart_seen = false;
	public function send() {
		$this->multipart_seen = str_contains( $this->AltBody, '482761' ) && str_contains( $this->Body, '<html' ) && str_starts_with( $this->MessageID, '<' );
		return true;
	}
};
$wp_transport = new Zion\EmailGuard\Mail\WordPressTransport();
$assert( 'accepted' === $wp_transport->deliver( ( new EmailTemplate() )->render( 'multipart@example.test', '482761', $crypto->token() . '@example.test' ) )->status && $phpmailer->multipart_seen, 'wp_mail carries HTML plus AltBody and the correlated Message-ID.' );
$assert( '' === $phpmailer->AltBody && '' === $phpmailer->MessageID, 'Temporary PHPMailer properties are cleared after sending.' );
$before = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$deliveries`" );
wp_mail( 'unrelated@example.test', 'Private unrelated message', 'Private unrelated body' );
$assert( $before === (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$deliveries`" ), 'Unrelated WordPress mail is not captured.' );
add_filter( 'pre_wp_mail', $mail_hook, 10, 2 );

$vault = $connection->row( $wpdb->prepare( "SELECT * FROM `$recipient_table` WHERE lookup_hash=%s", $row['recipient_hash'] ) );
$assert( ! str_contains( $vault['ciphertext'], 'mail-owner' ) && 'm***@example.test' === $vault['masked'], 'Recipient information is encrypted and lists use a mask.' );
wp_set_current_user( 0 );
try {
	$recipients->reveal( $row['recipient_hash'] );
	$assert( false, 'Guest reveal must reject.' );
} catch ( RuntimeException ) {
	$assert( true, 'Recipient reveal requires administrator capability.' );
}
$admin = get_user_by( 'login', 'zeg-admin' );
wp_set_current_user( $admin->ID );
$assert( 'mail-owner@example.test' === $recipients->reveal( $row['recipient_hash'] ), 'Authorized reveal decrypts exactly one recipient.' );
$assert( 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM `$audit_table` WHERE event='recipient_accessed' AND recipient_hash=%s", $row['recipient_hash'] ) ), 'Reveal is audited before disclosure.' );
$connection->execute( $wpdb->prepare( "UPDATE `$recipient_table` SET ciphertext=%s WHERE lookup_hash=%s", str_repeat( '00', 40 ), $row['recipient_hash'] ) );
try {
	$recipients->reveal( $row['recipient_hash'] );
	$assert( false, 'Tampered recipient must reject.' );
} catch ( RuntimeException ) {
	$assert( true, 'Authenticated encryption detects recipient tampering.' );
}
$connection->execute( $wpdb->prepare( "UPDATE `$recipient_table` SET ciphertext=%s WHERE lookup_hash=%s", $vault['ciphertext'], $row['recipient_hash'] ) );
define( 'ZEG_DATA_KEYS', array( 'fixture-v2' => bin2hex( random_bytes( 32 ) ) ) );
define( 'ZEG_DATA_KEY_ID', 'fixture-v2' );
$assert( $recipients->rotate() > 0 && 'mail-owner@example.test' === $recipients->reveal( $row['recipient_hash'] ), 'Key ring retains old decryption and rotates to a new active AES key.' );
$assert( 0 === $recipients->rotate(), 'Key rotation is resumable and idempotent.' );

$admin_page = new Zion\EmailGuard\Admin\MailAudit( $connection, $crypto, $audit, $recipients, $engine, $limiter, $send_policy );
$rows       = $admin_page->rows( 'deliveries', 5000, 0 );
$assert( count( $rows ) <= 500 && ! str_contains( wp_json_encode( $rows ), 'mail-owner@example.test' ), 'Administrative reads are bounded and masked.' );
wp_set_current_user( 0 );
try {
	$admin_page->rows( 'audit', 50, 0 );
	$assert( false, 'Guest audit read must reject.' );
} catch ( RuntimeException ) {
	$assert( true, 'Audit reads enforce capabilities independent of routing.' );
}
foreach ( array( array( 'metadata' => array( 'otp' => '482761' ) ), array( 'reason' => 'private raw exception' ), array( 'cookie' => 'secret' ), array( 'correlation_id' => "bad\r\nheader" ) ) as $bad_context ) {
	try {
		$audit->record( 'suspicious_request', $sessions->current(), $bad_context );
		$assert( false, 'Unsafe audit context must reject.' );
	} catch ( InvalidArgumentException ) {
		$assert( true, 'Audit allowlist rejects secret or unbounded context.' );
	}
}
foreach ( array( 'deliveries', 'audit', 'recipients' ) as $name ) {
	$table   = $connection->table( $name );
	$payload = wp_json_encode( $wpdb->get_results( "SELECT * FROM `$table` ORDER BY 1 LIMIT 5000", ARRAY_A ) );
	$assert( ! str_contains( $payload, '482761' ) && ! str_contains( $payload, 'mail-owner@example.test' ) && ! str_contains( $payload, '<html' ) && ! str_contains( $payload, 'Synthetic private body' ), 'No plaintext OTP, address, message or exception in ' . $name . '.' );
}
require __DIR__ . '/audit-integrity.php';
WP_CLI::success( 'Mail and audit integration: ' . $assertions . ' assertions passed.' );

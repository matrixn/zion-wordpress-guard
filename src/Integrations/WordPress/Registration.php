<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Integrations\WordPress;

use WP_Error;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;
use Zion\EmailGuard\Security\Guard;
use Zion\EmailGuard\Verification\Email;
use Zion\EmailGuard\Verification\CustomerIdentity;
use Zion\EmailGuard\Settings\Configuration;

final class Registration implements Integration {
	private ?string $verified_insert = null;
	private ?string $checkout_email  = null;
	private string $cart             = '';
	private string $submission       = '';

	public function __construct( private readonly Guard $guard, private readonly ?CustomerIdentity $identity = null, private readonly ?\Zion\EmailGuard\Database\Connection $connection = null, private readonly Configuration $configuration = new Configuration() ) {}

	public function register(): void {
		add_filter( 'registration_errors', array( $this, 'validate' ), PHP_INT_MAX, 3 );
		add_filter( 'wp_pre_insert_user_data', array( $this, 'before_insert' ), PHP_INT_MAX, 2 );
		add_action( 'user_register', array( $this, 'remember' ), 0 );
		do_action( 'zeg_registration_ready' );
	}

	public function checkout_context( ?string $email, string $cart = '', string $submission = '' ): void {
		$this->checkout_email = $email;
		$this->cart           = $cart;
		$this->submission     = $submission;
	}

	public function validate( WP_Error $errors, string $username, string $email ): WP_Error {
		if ( $this->configuration->protected( 'registration' ) && ! $errors->has_errors() && ! $this->guard->allows( $email, 'registration' ) ) {
			$errors->add( 'zeg_verification_required', ErrorHandler::error()->get_error_message() );
		}
		return $errors;
	}

	public function before_insert( array $data, bool $update ): array {
		if ( $update ) {
			return $data;
		}
		$this->verified_insert = null;
		if ( null === $this->checkout_email && ! $this->configuration->protected( 'registration' ) && ! \Zion\EmailGuard\SDK\PublicRegistration::active() ) {
			return $data;
		}
		try {
			$email = Email::normalize( $data['user_email'] ?? '' );
		} catch ( \InvalidArgumentException ) {
			$email = '';
		}
		if ( null !== $this->checkout_email ) {
			if ( $this->checkout_email !== $email || ! $this->guard->allows( $email, 'checkout', false, $this->cart, true, $this->submission ) ) {
				return array();
			}
		} elseif ( '' === $email || ! $this->guard->allows( $email, 'registration', true ) ) {
			$privileged = ! \Zion\EmailGuard\SDK\PublicRegistration::active()
				&& ( current_user_can( 'create_users' ) || ( defined( 'WP_CLI' ) && WP_CLI ) );
			return $privileged && $this->guard->provisioning_allowed() ? $data : array();
		}
		if ( ! $this->lock_insert_email( $email ) ) {
			return array();
		}
		$this->verified_insert = $email;
		return $data;
	}

	private function lock_insert_email( string $email ): bool {
		if ( ! $this->connection ) {
			return ! email_exists( $email );
		}
		$db  = $this->connection->db;
		$key = 'zeg_user_' . substr( hash( 'sha256', $db->users . '|' . $email ), 0, 48 );
		if ( '1' !== (string) $db->get_var( $db->prepare( 'SELECT GET_LOCK(%s,0)', $key ) ) ) {
			return false;
		}
		// Hold the lock through the core insert. Release after the request, including core failures.
		add_action(
			'shutdown',
			static function () use ( $db, $key ): void {
				$db->get_var( $db->prepare( 'SELECT RELEASE_LOCK(%s)', $key ) );
			},
			PHP_INT_MAX
		);
		return ! email_exists( $email );
	}

	public function remember( int $user_id ): void {
		$email                 = $this->verified_insert;
		$this->verified_insert = null;
		if ( null !== $email && $this->identity ) {
			$purpose = $this->checkout_email === $email ? 'checkout' : 'registration';
			$this->identity->remember( $user_id, $email, $purpose );
			$this->guard->associate( $email, $purpose, $user_id, 0, $this->submission );
		}
	}
}

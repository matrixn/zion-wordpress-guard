<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Security;

/** Only deliberately public messages may cross the REST boundary. */
final class PublicFailure extends \RuntimeException {
	public function __construct( public readonly string $error_code, string $message, public readonly int $status = 403, public readonly int $retry_after = 0, public readonly array $details = array() ) {
		parent::__construct( $message );
	}
}

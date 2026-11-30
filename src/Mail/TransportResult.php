<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

final class TransportResult {
	public function __construct( public readonly string $status, public readonly string $reason ) {
		if ( ! in_array( $status, array( 'accepted', 'failed', 'uncertain' ), true ) || ! in_array( $reason, array( 'accepted', 'transport_false', 'transport_exception', 'interrupted' ), true ) ) {
			throw new \InvalidArgumentException( 'Invalid transport outcome.' );
		}
	}
}

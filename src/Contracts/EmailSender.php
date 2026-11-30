<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Contracts;

interface EmailSender {
	public function send( string $email, string $otp, string $message_id ): \Zion\EmailGuard\Mail\TransportResult;
}

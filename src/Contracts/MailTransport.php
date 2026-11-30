<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Contracts;

use Zion\EmailGuard\Mail\Message;
use Zion\EmailGuard\Mail\TransportResult;

interface MailTransport {
	public function deliver( Message $message ): TransportResult;
}

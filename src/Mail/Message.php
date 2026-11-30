<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

/** Transient only: never serialize, log, enqueue or persist this object. */
final class Message {
	public function __construct( public readonly string $recipient, public readonly string $subject, public readonly string $html, public readonly string $text, public readonly string $message_id, public readonly array $headers = array() ) {}
}

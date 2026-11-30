<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

use Zion\EmailGuard\Contracts\EmailSender;

final class Mailer implements EmailSender {
	public function __construct( private readonly \Zion\EmailGuard\Contracts\MailTransport $transport = new WordPressTransport(), private readonly EmailTemplate $template = new EmailTemplate() ) {}

	public function send( string $email, string $otp, string $message_id ): TransportResult {
		return $this->transport->deliver( $this->template->render( $email, $otp, $message_id ) );
	}
}

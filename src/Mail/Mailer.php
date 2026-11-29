<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

use Zion\EmailGuard\Contracts\EmailSender;

final class Mailer implements EmailSender {
	public function send( string $email, string $otp ): bool {
		return wp_mail(
			$email,
			__( 'Your Zion Email Guard verification code', 'zion-email-guard' ),
			sprintf(
				/* translators: %s: one-time verification code. */
				__( 'Your verification code is %s. It expires in 10 minutes. If you did not request this code, ignore this email.', 'zion-email-guard' ),
				$otp
			)
		);
	}
}

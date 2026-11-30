<?php
declare(strict_types=1);
// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer public API property names.

namespace Zion\EmailGuard\Mail;

use Throwable;
use Zion\EmailGuard\Contracts\MailTransport;

final class WordPressTransport implements MailTransport {
	public function deliver( Message $message ): TransportResult {
		$init = static function ( $mailer ) use ( $message ): void {
			foreach ( $mailer->getCustomHeaders() as $header ) {
				if ( 'X-Zeg-Message-ID' === $header[0] && $message->message_id === $header[1] ) {
					$mailer->AltBody   = $message->text;
					$mailer->MessageID = '<' . $message->message_id . '>';
				}
			}
		};
		add_action( 'phpmailer_init', $init, PHP_INT_MAX );
		try {
			$result = wp_mail( $message->recipient, $message->subject, $message->html, array_merge( array( 'Content-Type: text/html; charset=UTF-8', 'X-Zeg-Message-ID: ' . $message->message_id ), $message->headers ) );
			return new TransportResult( true === $result ? 'accepted' : ( false === $result ? 'failed' : 'uncertain' ), true === $result ? 'accepted' : ( false === $result ? 'transport_false' : 'interrupted' ) );
		} catch ( Throwable ) {
			// An exception can occur after SMTP accepted the message. Never log its secret-bearing data.
			return new TransportResult( 'uncertain', 'transport_exception' );
		} finally {
			remove_action( 'phpmailer_init', $init, PHP_INT_MAX );
			global $phpmailer;
			if ( is_object( $phpmailer ) && ( $phpmailer->MessageID ?? '' ) === '<' . $message->message_id . '>' ) {
				$phpmailer->AltBody   = '';
				$phpmailer->MessageID = '';
			}
		}
	}
}

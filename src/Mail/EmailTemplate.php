<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Mail;

final class EmailTemplate {
	public function settings(): array {
		$stored = get_option( 'zeg_mail', array() );
		$stored = is_array( $stored ) ? $stored : array();
		$result = array();
		foreach ( array( 'brand', 'subject', 'sender_name', 'sender_email', 'logo_url', 'locale', 'header', 'footer' ) as $key ) {
			$result[ $key ] = is_string( $stored[ $key ] ?? null ) ? substr( $stored[ $key ], 0, 'logo_url' === $key ? 2048 : 200 ) : '';
		}
		$result['brand'] = '' !== $result['brand'] ? $result['brand'] : 'Zion Email Guard';
		return $result;
	}

	public function render( string $email, string $otp, string $message_id ): Message {
		if ( ! preg_match( '/^[0-9]{6,8}$/D', $otp ) || ! is_email( $email ) || ! preg_match( '/^[a-f0-9]{64}@[a-z0-9.-]+$/D', $message_id ) ) {
			throw new \InvalidArgumentException( 'Invalid verification message.' );
		}
		$p        = $this->settings();
		$locale   = in_array( $p['locale'], array( 'ro', 'en' ), true ) ? $p['locale'] : substr( get_locale(), 0, 2 );
		$ro       = 'ro' === $locale;
		$title    = $ro ? 'Confirmă adresa de email' : __( 'Confirm your email address', 'zion-email-guard' );
		$title    = '' !== $p['header'] ? $p['header'] : $title;
		$intro    = $ro ? 'Folosește codul de mai jos pentru a confirma că această adresă de email îți aparține.' : __( 'Use the code below to confirm that this email address belongs to you.', 'zion-email-guard' );
		$expiry   = $ro ? 'Codul expiră în 10 minute și poate fi folosit o singură dată.' : __( 'This code expires in 10 minutes and can be used only once.', 'zion-email-guard' );
		$notice   = $ro ? 'Nu ai solicitat acest cod? Ignoră mesajul. Nu trimite codul altor persoane. Echipa noastră nu îți va cere niciodată acest cod.' : __( 'Did not request this code? Ignore this message. Do not share the code. Our team will never ask you for it.', 'zion-email-guard' );
		$lifetime = ( new \Zion\EmailGuard\Settings\Configuration() )->control()['otp_expiry'];
		if ( 600 !== $lifetime ) {
			/* translators: %d is the maximum time in seconds. */
			$expiry = sprintf( __( 'The code is valid for up to %d seconds and can be used once.', 'zion-email-guard' ), $lifetime );
		}
		$footer  = '' !== $p['footer'] ? $p['footer'] : 'Verify first. Trust by design.';
		$site    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$subject = '' !== $p['subject'] ? $p['subject'] : ( $ro ? 'Codul tău de verificare — {site_name}' : __( 'Your verification code — {site_name}', 'zion-email-guard' ) );
		// Subject supports only these non-secret variables; header controls are stripped again at use.
		$subject = self::subject( $subject, $site, $p['brand'] );
		$logo    = $p['logo_url'];
		if ( '' === $logo ) {
			$logo = (string) wp_get_attachment_image_url( (int) get_theme_mod( 'custom_logo' ), 'full' );
		}
		$logo      = 'https' === wp_parse_url( $logo, PHP_URL_SCHEME ) ? esc_url( $logo, array( 'https' ) ) : '';
		$variables = array(
			'{site_name}'  => esc_html( $site ),
			'{otp}'        => esc_html( $otp ),
			'{expiration}' => esc_html( $expiry ),
			'{recipient}'  => esc_html( $email ),
			'{brand}'      => esc_html( $p['brand'] ),
			'{title}'      => esc_html( $title ),
			'{intro}'      => esc_html( $intro ),
			'{notice}'     => esc_html( $notice ),
			'{footer}'     => esc_html( $footer ),
			'{locale}'     => esc_attr( $ro ? 'ro' : 'en' ),
			'{logo}'       => $logo ? '<img src="' . $logo . '" alt="' . esc_attr( $site ) . '" width="150" style="max-width:150px;height:auto;border:0">' : '',
		);
		$source    = file_get_contents( dirname( __DIR__, 2 ) . '/templates/email.html' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Fixed bundled local file, no remote URL or user-selected path.
		if ( false === $source ) {
			throw new \RuntimeException( 'Email template unavailable.' );
		}
		$html    = strtr( $source, $variables );
		$text    = implode( "\n\n", array( $p['brand'], $site, $title, $intro, $otp, $expiry, $email, $notice, $footer ) );
		$headers = array();
		if ( is_email( $p['sender_email'] ) && ! preg_match( '/[\r\n]/', $p['sender_email'] ) ) {
			$name      = trim( preg_replace( '/[\r\n<>]/', '', wp_strip_all_tags( '' !== $p['sender_name'] ? $p['sender_name'] : $p['brand'] ) ) );
			$headers[] = 'From: ' . $name . ' <' . $p['sender_email'] . '>';
		}
		return new Message( $email, $subject, $html, $text, $message_id, $headers );
	}

	public static function subject( string $template, string $site, string $brand ): string {
		if ( preg_match( '/\{(?!site_name\}|brand\})[^}]*\}/', $template ) ) {
			throw new \InvalidArgumentException( 'Unsupported subject variable.' );
		}
		return substr(
			trim(
				preg_replace(
					'/[\r\n\x00-\x1f\x7f]/',
					'',
					wp_strip_all_tags(
						strtr(
							$template,
							array(
								'{site_name}' => $site,
								'{brand}'     => $brand,
							)
						)
					)
				)
			),
			0,
			200
		);
	}
}

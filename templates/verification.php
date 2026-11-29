<?php
/** Verification widget; escaped at output. */
declare(strict_types=1);
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<fieldset class="zeg-widget" data-purpose="<?php echo esc_attr( $purpose ); ?>" data-endpoint="<?php echo esc_url( $endpoint ); ?>">
	<legend><?php esc_html_e( 'Verify your email', 'zion-email-guard' ); ?></legend>
	<p><label><?php esc_html_e( 'Email to verify (use the same address in your form)', 'zion-email-guard' ); ?> <input type="email" class="zeg-email" autocomplete="email" maxlength="254"></label></p>
	<p><button type="button" class="zeg-send"><?php esc_html_e( 'Send code', 'zion-email-guard' ); ?></button></p>
	<p><label><?php esc_html_e( 'Verification code', 'zion-email-guard' ); ?> <input class="zeg-otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}"></label>
	<button type="button" class="zeg-verify"><?php esc_html_e( 'Verify', 'zion-email-guard' ); ?></button></p>
	<p class="zeg-status" role="status" aria-live="polite"></p>
</fieldset>

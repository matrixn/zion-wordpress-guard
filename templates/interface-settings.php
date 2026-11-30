<?php
/** Administrative controls for the verification interface. */
declare(strict_types=1);
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
$choices = array(
	'mode'    => array(
		__( 'Display mode', 'zion-email-guard' ),
		array(
			'modal'  => __( 'Modal popup', 'zion-email-guard' ),
			'inline' => __( 'Inline', 'zion-email-guard' ),
			'page'   => __( 'Full-page gate', 'zion-email-guard' ),
		),
	),
	'theme'   => array(
		__( 'Appearance', 'zion-email-guard' ),
		array(
			'auto'  => __( 'Follow device', 'zion-email-guard' ),
			'light' => __( 'Light', 'zion-email-guard' ),
			'dark'  => __( 'Dark', 'zion-email-guard' ),
		),
	),
	'trigger' => array(
		__( 'Open verification', 'zion-email-guard' ),
		array(
			'blur'     => __( 'When leaving a valid email field', 'zion-email-guard' ),
			'debounce' => __( 'After a typing pause', 'zion-email-guard' ),
			'manual'   => __( 'Manually', 'zion-email-guard' ),
			'submit'   => __( 'On form submission', 'zion-email-guard' ),
		),
	),
);
$numbers = array(
	'debounce'    => array( __( 'Typing pause in milliseconds', 'zion-email-guard' ), 300, 3000 ),
	'otp_length'  => array( __( 'Verification code length', 'zion-email-guard' ), 6, 8 ),
	'max_changes' => array( __( 'Maximum email changes (0 disables changes)', 'zion-email-guard' ), 0, 20 ),
);
$checks  = array(
	'escape'          => __( 'Close on Escape', 'zion-email-guard' ),
	'backdrop'        => __( 'Close on backdrop click', 'zion-email-guard' ),
	'close_button'    => __( 'Show a close button', 'zion-email-guard' ),
	'auto_close'      => __( 'Close after verification', 'zion-email-guard' ),
	'auto_verify'     => __( 'Verify automatically when the code is complete', 'zion-email-guard' ),
	'show_attempts'   => __( 'Show remaining attempts', 'zion-email-guard' ),
	'change_before'   => __( 'Allow email changes before sending', 'zion-email-guard' ),
	'change_active'   => __( 'Allow email changes while a code is active', 'zion-email-guard' ),
	'change_expired'  => __( 'Allow email changes after expiration', 'zion-email-guard' ),
	'change_verified' => __( 'Allow email changes after verification', 'zion-email-guard' ),
	'confirm_abandon' => __( 'Confirm before abandoning an active verification', 'zion-email-guard' ),
);
?>
<div class="wrap">
	<h1><?php esc_html_e( 'Verification interface', 'zion-email-guard' ); ?></h1>
	<p><?php esc_html_e( 'Verification emails are sent only when visitors request a code. The server enforces checkout and registration requirements in every display mode.', 'zion-email-guard' ); ?></p>
	<form action="options.php" method="post">
		<?php settings_fields( 'zeg_frontend_settings' ); ?>
		<table class="form-table" role="presentation">
			<?php foreach ( $choices as $key => list( $label, $options ) ) : ?>
				<tr><th scope="row"><label for="zeg-ui-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $label ); ?></label></th><td>
					<select id="zeg-ui-<?php echo esc_attr( $key ); ?>" name="zeg_frontend[<?php echo esc_attr( $key ); ?>]">
						<?php foreach ( $options as $value => $description ) : ?>
							<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $config[ $key ], $value ); ?>><?php echo esc_html( $description ); ?></option>
						<?php endforeach; ?>
					</select>
				</td></tr>
			<?php endforeach; ?>
			<?php foreach ( $numbers as $key => list( $label, $min, $max ) ) : ?>
				<tr><th scope="row"><label for="zeg-ui-<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $label ); ?></label></th><td>
					<input type="number" id="zeg-ui-<?php echo esc_attr( $key ); ?>" name="zeg_frontend[<?php echo esc_attr( $key ); ?>]" min="<?php echo esc_attr( (string) $min ); ?>" max="<?php echo esc_attr( (string) $max ); ?>" value="<?php echo esc_attr( (string) $config[ $key ] ); ?>">
				</td></tr>
			<?php endforeach; ?>
		</table>
		<fieldset>
			<legend><?php esc_html_e( 'Dialog and email changes', 'zion-email-guard' ); ?></legend>
			<?php foreach ( $checks as $key => $label ) : ?>
				<p><input type="hidden" name="zeg_frontend[<?php echo esc_attr( $key ); ?>]" value="0"><label><input type="checkbox" name="zeg_frontend[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( $config[ $key ] ); ?>> <?php echo esc_html( $label ); ?></label></p>
			<?php endforeach; ?>
		</fieldset>
		<?php submit_button(); ?>
	</form>
</div>

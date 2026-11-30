<?php
/** Verification widget; escaped at output. */
declare(strict_types=1);
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>
<div class="zeg-widget" data-purpose="<?php echo esc_attr( $purpose ); ?>" data-endpoint="<?php echo esc_url( $endpoint ); ?>" data-settings="<?php echo esc_attr( $settings ); ?>">
	<p class="zeg-recovery"><?php esc_html_e( 'Email verification needs JavaScript. Enable it and reload this page. If the problem continues, contact the site administrator.', 'zion-email-guard' ); ?></p>
</div>

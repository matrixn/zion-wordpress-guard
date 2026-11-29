<?php
/** Disposable HTTPS test environment only; excluded from release ZIPs. */
declare(strict_types=1);
if ( defined( 'ZEG_BROWSER_TESTS' ) && ZEG_BROWSER_TESTS ) {
	$_SERVER['HTTPS'] = 'on';
	add_filter( 'pre_wp_mail', '__return_true' );
}

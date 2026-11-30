<?php
declare(strict_types=1);
if ( ! defined( 'WP_CLI' ) || ! WP_CLI || home_url() !== 'https://zeg.test' ) {
	throw new RuntimeException( 'Isolated site only.' ); }
update_option( 'home', 'https://localhost:9443' );
update_option( 'siteurl', 'https://localhost:9443' );
update_option( 'woocommerce_enable_guest_checkout', 'yes' );
update_option( 'woocommerce_default_country', 'RO' );
update_option( 'woocommerce_currency', 'RON' );
update_option( 'woocommerce_coming_soon', 'no' );
wp_insert_user(
	array(
		'user_login' => 'zeg-browser-customer',
		'user_pass'  => 'local-browser-tests-only',
		'user_email' => 'browser-auth@example.test',
		'role'       => 'customer',
	)
);
WC_Install::create_pages();
$checkout_page = (int) get_option( 'woocommerce_checkout_page_id' );
if ( ! has_block( 'woocommerce/checkout', get_post( $checkout_page ) ) ) {
	throw new RuntimeException( 'Expected native Checkout Blocks page.' ); }
$product = new WC_Product_Simple();
$product->set_name( 'Browser test product' );
$product->set_regular_price( '10' );
$product->set_virtual( true );
$product_id = $product->save();
// Stable test-only IDs, never OTPs or customer credentials, are stored as options.
update_option( 'zeg_test_product', $product_id );
update_option( 'zeg_test_checkout', $checkout_page );
$classic_page = wp_insert_post(
	array(
		'post_title'   => 'Classic test checkout',
		'post_status'  => 'publish',
		'post_type'    => 'page',
		'post_content' => '[woocommerce_checkout]',
	)
);
update_option( 'zeg_test_classic', $classic_page );
update_option( 'permalink_structure', '/%postname%/' );
flush_rewrite_rules();
WP_CLI::success( 'Browser fixtures created.' );

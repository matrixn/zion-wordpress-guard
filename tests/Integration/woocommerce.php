<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Integrations\WooCommerce\Checkout;

$checkout = new Checkout( $guard );
$assert( class_exists( 'WooCommerce' ), 'WooCommerce loaded.' );
$validation_errors = new WP_Error();
$checkout->classic( array( 'billing_email' => 'guest@example.test' ), $validation_errors );
$assert( $validation_errors->has_errors(), 'Guest classic checkout denied.' );
$assert( is_wp_error( wc_create_new_customer( 'unverified-customer@example.test' ) ), 'Actual WooCommerce customer creation denied.' );
$flow_id = $service->issue( 'guest@example.test', 'checkout', '192.0.2.2' );
$assert( $service->verify( $flow_id, $last_code ), 'Checkout email verified.' );
$validation_errors = new WP_Error();
$checkout->classic( array( 'billing_email' => 'guest@example.test' ), $validation_errors );
$assert( ! $validation_errors->has_errors(), 'Verified guest classic checkout allowed.' );
$assert( ! $checkout->registration( new WP_Error(), 'guest', 'guest@example.test' )->has_errors(), 'Verified checkout account creation allowed.' );
$validation_errors = new WP_Error();
do_action( 'woocommerce_after_checkout_validation', array( 'billing_email' => 'guest@example.test' ), $validation_errors );
$assert( ! $validation_errors->has_errors(), 'Registered classic checkout gate accepts verified email.' );
$assert( is_int( wc_create_new_customer( 'guest@example.test' ) ), 'Actual verified WooCommerce account creation succeeds.' );
$before = wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
foreach ( array( 'GET', 'POST', 'PUT', 'PATCH' ) as $method ) {
	$request = new WP_REST_Request( $method, '/wc/store/v1/checkout' );
	$request->set_param( 'billing_address', array( 'email' => 'unverified@example.test' ) );
	$assert( is_wp_error( $checkout->store_api( null, array(), $request ) ), 'Unverified Store API ' . $method . ' denied.' );
	// Exercise registered REST filter, not only the adapter method.
	$assert( is_wp_error( apply_filters( 'rest_request_before_callbacks', null, array(), $request ) ), 'Registered pre-callback gate ' . $method . '.' );
	$request->set_param( 'billing_address', array( 'email' => 'guest@example.test' ) );
	$assert( null === $checkout->store_api( null, array(), $request ), 'Verified Store API ' . $method . ' allowed.' );
}
$after = wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
$assert( $before === $after, 'Gates did not create orders.' );

// Dispatch real Store API requests with a non-empty cart, then count persisted orders.
wc_load_cart();
$product = new WC_Product_Simple();
$product->set_name( 'ZEG disposable test product' );
$product->set_regular_price( '10.00' );
$product->set_virtual( true );
$product_id = $product->save();
WC()->cart->add_to_cart( $product_id );
WC()->customer->set_billing_email( 'unverified@example.test' );
foreach ( array( 'GET', 'POST', 'PUT' ) as $method ) {
	$request = new WP_REST_Request( $method, '/wc/store/v1/checkout' );
	$request->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
	if ( 'GET' !== $method ) {
		$request->set_param( 'billing_address', array( 'email' => 'unverified@example.test' ) );
	}
	$result = rest_do_request( $request );
	$assert( 403 === $result->get_status() && 'zeg_verification_required' === $result->get_data()['code'], 'Actual Store API ' . $method . ' rejected by guard.' );
}
$after_dispatch = wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
$assert( $before === $after_dispatch, 'Real rejected Store API requests created no draft or regular orders.' );

$user_id = wp_insert_user(
	array(
		'user_login' => 'existing-customer',
		'user_email' => 'existing@example.test',
		'user_pass'  => wp_generate_password(),
		'role'       => 'customer',
	)
);
$assert( is_int( $user_id ), 'Privileged test fixture created.' );
wp_set_current_user( $user_id );
$validation_errors = new WP_Error();
$checkout->classic( array( 'billing_email' => 'unverified@example.test' ), $validation_errors );
$assert( $validation_errors->has_errors(), 'Authenticated users are not exempt.' );
$request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
$request->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
$request->set_param( 'billing_address', array( 'email' => 'unverified@example.test' ) );
$result = rest_do_request( $request );
$assert( 403 === $result->get_status() && 'zeg_verification_required' === $result->get_data()['code'], 'Authenticated Store API rejects unverified email.' );
$assert(
	wc_get_orders(
		array(
			'limit'    => 1,
			'paginate' => true,
			'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
		)
	)->total === $before,
	'Authenticated rejection created no order.'
);
WP_CLI::success( 'WooCommerce integration: ' . $assertions . ' assertions passed.' );

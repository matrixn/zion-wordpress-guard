<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Integrations\WooCommerce\Checkout;

update_option( 'zeg_checkout_mode', 'strict' );

wc_load_cart();
$checkout    = new Checkout( $guard );
$guest_email = 'guest-' . substr( $crypto->token(), 0, 8 ) . '@example.test';
$assert( class_exists( 'WooCommerce' ), 'WooCommerce loaded.' );
$assert( ( 'yes' === get_option( 'woocommerce_custom_orders_table_enabled' ) ) === \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled(), 'Runtime order storage matches the configured HPOS mode.' );
$validation_errors = new WP_Error();
$checkout->classic( array( 'billing_email' => $guest_email ), $validation_errors );
$assert( $validation_errors->has_errors(), 'Guest classic checkout denied.' );
$assert( is_wp_error( wc_create_new_customer( 'unverified-customer@example.test' ) ), 'Actual WooCommerce customer creation denied.' );
$flow_id = $service->issue( $guest_email, 'checkout', '192.0.2.2' );
$assert( $service->verify( $flow_id, $last_code ), 'Checkout email verified.' );
$validation_errors = new WP_Error();
do_action( 'woocommerce_after_checkout_validation', array( 'billing_email' => $guest_email ), $validation_errors );
$assert( ! $validation_errors->has_errors(), 'Registered classic checkout gate accepts verified email.' );
$substitute = static function ( array $data ): array {
	$data['user_email'] = 'substituted@example.test';
	return $data;
};
add_filter( 'woocommerce_new_customer_data', $substitute );
$assert( is_wp_error( wc_create_new_customer( $guest_email ) ) && ! email_exists( 'substituted@example.test' ), 'Final insertion rejects an email substituted by a later WooCommerce filter.' );
remove_filter( 'woocommerce_new_customer_data', $substitute );
$assert( is_int( wc_create_new_customer( $guest_email ) ), 'Actual verified WooCommerce account creation succeeds.' );
do_action( 'woocommerce_after_checkout_validation', array( 'billing_email' => 'absent@example.test' ), new WP_Error() );
$before = wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
wc_load_cart();
WC()->customer->set_billing_email( 'unverified@example.test' );
foreach ( array( 'GET', 'POST', 'PUT', 'PATCH' ) as $method ) {
	$request = new WP_REST_Request( $method, '/wc/store/v1/checkout' );
	$request->set_param( 'billing_address', array( 'email' => 'unverified@example.test' ) );
	$assert( is_wp_error( $checkout->store_api( null, array(), $request ) ), 'Unverified Store API ' . $method . ' denied.' );
	// Exercise registered REST filter, not only the adapter method.
	$assert( is_wp_error( apply_filters( 'rest_request_before_callbacks', null, array(), $request ) ), 'Registered pre-callback gate ' . $method . '.' );
	$assert( 403 === rest_do_request( $request )->get_status() || 'PATCH' === $method, 'Direct unverified dispatch is denied or unsupported.' );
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

$fixture = new WC_Order();
$fixture->set_created_via( 'store-api' );
$fixture->set_status( 'checkout-draft' );
$fixture->set_billing_email( 'draft@example.test' );
$fixture->save();
WC()->session->set( 'store_api_draft_order', $fixture->get_id() );
$draft_request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout/' . $fixture->get_id() );
$draft_result  = rest_do_request( $draft_request );
$assert( is_wp_error( $checkout->store_api( null, array(), $draft_request ) ) && $draft_result->get_status() >= 400, 'The existing-order route rejects internal drafts.' );
$token_request = new WP_REST_Request( 'GET', '/wc/store/v1/checkout' );
$token_request->set_header( 'Cart-Token', 'fixture-unbound-token' );
$assert( 403 === rest_do_request( $token_request )->get_status(), 'Unbound Cart-Token checkout is rejected.' );
$batch = new WP_REST_Request( 'POST', '/wc/store/v1/batch' );
$batch->set_param(
	'requests',
	array(
		array(
			'method'  => 'PUT',
			'path'    => '/wc/store/v1/checkout',
			'headers' => array( 'Nonce' => wp_create_nonce( 'wc_store_api' ) ),
			'body'    => array( 'billing_address' => array( 'email' => 'unverified@example.test' ) ),
		),
	)
);
$batch_result = rest_do_request( $batch );
$batch_data   = $batch_result->get_data();
$assert( 207 === $batch_result->get_status() && 403 === ( $batch_data['responses'][0]['status'] ?? 0 ), 'WooCommerce batch cannot bypass strict checkout.' );

$payment_attempts = 0;
$payment_observer = static function () use ( &$payment_attempts ): void {
	++$payment_attempts;
};
add_action( 'woocommerce_rest_checkout_process_payment_with_context', $payment_observer, 0 );
update_option( 'zeg_checkout_mode', 'standard' );
$standard_get = new WP_REST_Request( 'GET', '/wc/store/v1/checkout' );
$standard_get->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
$assert( 200 === rest_do_request( $standard_get )->get_status(), 'Standard mode allows the read/draft path.' );
foreach ( array( 'cod', 'bacs', 'synthetic_card', 'synthetic_express' ) as $gateway ) {
	$submit = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
	$submit->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
	$submit->set_param( 'billing_address', array( 'email' => 'unverified@example.test' ) );
	$submit->set_param( 'payment_method', $gateway );
	$result   = rest_do_request( $submit );
	$expected = str_starts_with( $gateway, 'synthetic_' ) ? 400 : 403;
	$assert( $expected === $result->get_status(), 'Standard mode or the native gateway schema blocks unverified ' . $gateway . ' (' . $result->get_status() . ').' );
}
$assert( 0 === $payment_attempts, 'No unverified payment context executed.' );
remove_action( 'woocommerce_rest_checkout_process_payment_with_context', $payment_observer, 0 );
update_option( 'zeg_checkout_mode', 'strict' );
WC()->session->set( 'store_api_draft_order', 0 );
$fixture->delete( true );

$claim_email = 'checkout-claim-' . substr( $crypto->token(), 0, 8 ) . '@example.test';
$flow        = $service->issue( $claim_email, 'checkout', '192.0.2.29' );
$assert( $service->verify( $flow, $last_code ), 'Fresh proof for checkout claim.' );
$assert( $service->authorize( $claim_email, 'checkout', false, 'cart-a', false, 'request-a', true ), 'First checkout reserves the proof.' );
$assert( ! $service->authorize( $claim_email, 'checkout', false, 'cart-a', false, 'request-b', true ), 'Second checkout cannot use the reserved proof.' );
$assert( ! $service->authorize( $claim_email, 'checkout', false, 'cart-b', false, 'request-a' ), 'A different cart cannot use the reserved proof.' );
$assert( $service->authorize( $claim_email, 'checkout', false, 'cart-a', true, 'request-a' ) && ! $service->authorize( $claim_email, 'checkout', false, 'cart-a', true, 'request-a' ), 'Checkout account insertion can claim proof once.' );

$user_id = wp_insert_user(
	array(
		'user_login' => 'existing-' . substr( $crypto->token(), 0, 8 ),
		'user_email' => 'existing-' . substr( $crypto->token(), 0, 8 ) . '@example.test',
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

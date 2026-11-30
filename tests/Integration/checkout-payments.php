<?php
/** Real offline gateways in the disposable site. No external payment provider calls. */
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

wc_load_cart();
update_option( 'woocommerce_enable_guest_checkout', 'yes' );
update_option( 'woocommerce_enable_signup_and_login_from_checkout', 'yes' );
update_option(
	'woocommerce_cod_settings',
	array(
		'enabled'            => 'yes',
		'enable_for_virtual' => 'yes',
	)
);
update_option( 'woocommerce_bacs_settings', array( 'enabled' => 'yes' ) );
foreach ( WC()->payment_gateways()->payment_gateways() as $gateway ) {
	if ( in_array( $gateway->id, array( 'cod', 'bacs' ), true ) ) {
		$gateway->init_settings();
		$gateway->enabled = 'yes';
	}
}
$product = new WC_Product_Simple();
$product->set_name( 'Offline payment fixture' );
$product->set_virtual( true );
$product->set_regular_price( '20' );
$product_id = $product->save();
$seen       = 0;
add_action(
	'woocommerce_rest_checkout_process_payment_with_context',
	static function () use ( &$seen ): void {
		++$seen;
	},
	0
);
foreach ( array( 'cod', 'bacs' ) as $method ) {
	WC()->session->set( 'store_api_draft_order', 0 );
	WC()->cart->empty_cart();
	WC()->cart->add_to_cart( $product_id );
	$address = array(
		'first_name' => 'Zion',
		'last_name'  => 'Fixture',
		'address_1'  => '100 Example Street',
		'city'       => 'Portland',
		'state'      => 'OR',
		'postcode'   => '97201',
		'country'    => 'US',
		'phone'      => '5035550100',
		'email'      => 'offline-' . $method . '-' . substr( $crypto->token(), 0, 8 ) . '@example.test',
	);
	$submit  = static function () use ( $address, $method ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
		$request->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
		$request->set_body_params(
			array(
				'billing_address' => $address,
				'payment_method'  => $method,
				'create_account'  => 'bacs' === $method,
			)
		);
		return rest_do_request( $request );
	};
	$before  = $seen;
	$assert( 403 === $submit()->get_status() && $before === $seen, 'Unverified offline checkout never enters payment.' );
	$flow = $service->issue( $address['email'], 'checkout', '192.0.2.47' );
	$assert( $service->verify( $flow, $last_code ), 'Offline checkout proof established.' );
	$result = $submit();
	$data   = $result->get_data();
	$assert( 200 === $result->get_status(), 'Verified offline checkout succeeds for ' . $method . ' (' . ( $data['code'] ?? $result->get_status() ) . ').' );
	$fixture_order = wc_get_order( $data['order_id'] );
	$assert( $fixture_order && $method === $fixture_order->get_payment_method() && ! $fixture_order->has_status( 'checkout-draft' ) && $seen === $before + 1, 'Native offline gateway processed exactly once.' );
	$assert( 'bacs' === $method ? (bool) email_exists( $address['email'] ) : ! email_exists( $address['email'] ), 'Blocks creates a user only for explicitly requested and verified registration.' );
	$assert( 403 === $submit()->get_status() && $seen === $before + 1, 'Submission replay never executes the gateway again.' );
}
WP_CLI::success( 'Offline payments integration: ' . $assertions . ' assertions passed.' );

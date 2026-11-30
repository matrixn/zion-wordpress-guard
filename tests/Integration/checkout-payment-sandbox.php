<?php
/** Isolated gateway contract test. Never loads a payment provider or contacts a network. */
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

wc_load_cart();
update_option( 'woocommerce_enable_guest_checkout', 'yes' );
$product = new WC_Product_Simple();
$product->set_name( 'Isolated gateway-ordering fixture' );
$product->set_virtual( true );
$product->set_regular_price( '10' );
$product_id = $product->save();
$calls      = array();
add_action(
	'woocommerce_rest_checkout_process_payment_with_context',
	static function ( $context, $result ) use ( &$calls ): void {
		if ( ! str_starts_with( $context->payment_method, 'zeg_sandbox_' ) ) {
			return;
		}
		$calls[] = array( $context->payment_method, $context->order->get_billing_email(), $context->payment_data['fixture_reference'] ?? '' );
		$context->order->payment_complete( 'zeg-local-test' );
		$result->set_status( 'success' );
	},
	5,
	2
);
$count_orders = static function (): int {
	$orders = wc_get_orders(
		array(
			'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
			'limit'    => 1,
			'paginate' => true,
		)
	);
	return $orders->total;
};
foreach ( array( 'card', 'express' ) as $scenario ) {
	WC()->session->set( 'store_api_draft_order', 0 );
	WC()->cart->empty_cart();
	WC()->cart->add_to_cart( $product_id );
	$email   = $scenario . '-' . substr( $crypto->token(), 0, 8 ) . '@example.test';
	$method  = 'zeg_sandbox_' . $scenario;
	$address = array(
		'first_name' => 'Zion',
		'last_name'  => 'Fixture',
		'address_1'  => '100 Example Street',
		'city'       => 'Portland',
		'state'      => 'OR',
		'postcode'   => '97201',
		'country'    => 'US',
		'phone'      => '5035550100',
	);
	$submit  = static function ( string $billing_email ) use ( $address, $method, $scenario ): WP_REST_Response {
		$request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
		$request->set_header( 'Nonce', wp_create_nonce( 'wc_store_api' ) );
		$request->set_body_params(
			array(
				'billing_address' => array( 'email' => $billing_email ) + $address,
				'payment_method'  => $method,
				'payment_data'    => array(
					array(
						'key'   => 'fixture_reference',
						'value' => 'local-' . $scenario,
					),
				),
			)
		);
		return rest_do_request( $request );
	};
	$before  = count( $calls );
	$orders  = $count_orders();
	$denied  = $submit( $email );
	$assert( 403 === $denied->get_status() && count( $calls ) === $before && $count_orders() === $orders, $scenario . ' never reaches payment or persistence without proof (' . wp_json_encode( $denied->get_data()['data']['params'] ?? $denied->get_status() ) . ').' );
	$flow = $service->issue( $email, 'checkout', '192.0.2.86' );
	$assert( $service->verify( $flow, $last_code ), $scenario . ' verification succeeds.' );
	$assert( 403 === $submit( 'wrong-' . $email )->get_status() && count( $calls ) === $before && $count_orders() === $orders, $scenario . ' payload email mismatch never initiates payment.' );
	$result = $submit( $email );
	$data   = $result->get_data();
	$assert( 200 === $result->get_status() && 'success' === ( $data['payment_result']['payment_status'] ?? '' ), $scenario . ' verified payment succeeds (' . ( $data['code'] ?? $result->get_status() ) . ').' );
	$assert( array( $method, $email, 'local-' . $scenario ) === $calls[ $before ] && count( $calls ) === $before + 1 && $count_orders() === $orders + 1, $scenario . ' passes exact verified billing and data to exactly one payment invocation.' );
	$assert( 403 === $submit( $email )->get_status() && count( $calls ) === $before + 1 && $count_orders() === $orders + 1, $scenario . ' proof replay never starts another payment.' );
}
WP_CLI::success( 'Isolated card and express gateway contract: ' . $assertions . ' assertions passed.' );

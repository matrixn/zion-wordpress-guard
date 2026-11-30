<?php
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';

use Zion\EmailGuard\Integrations\WooCommerce\BlocksGate;
use Zion\EmailGuard\REST\Controller;

wc_load_cart();
$gate     = new BlocksGate( $guard );
$block    = array(
	'blockName'    => 'woocommerce/checkout',
	'attrs'        => array(),
	'innerBlocks'  => array(),
	'innerHTML'    => '',
	'innerContent' => array(),
);
$before   = wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
$renders  = 0;
$observer = static function ( array $parsed ) use ( &$renders ): array {
	if ( 'woocommerce/checkout' === $parsed['blockName'] ) {
		++$renders; }
	return $parsed;
};
add_filter( 'render_block_data', $observer );
WC()->customer->set_billing_email( 'blocks@example.test' );
$html = render_block( $block );
$assert( str_contains( $html, 'zeg-blocks-gate' ), 'Native Checkout is replaced by verification gate.' );
$assert( 0 === $renders, 'Unverified checkout never reaches block render pipeline.' );
$assert(
	wc_get_orders(
		array(
			'limit'    => 1,
			'paginate' => true,
			'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
		)
	)->total === $before,
	'Rendering gate creates no order or draft.'
);
$assert( null === $gate->before_render( null, array( 'blockName' => 'core/paragraph' ) ), 'Unrelated blocks unaffected.' );
$flow_id = $service->issue( 'blocks@example.test', 'checkout', '192.0.2.4' );
$assert( $service->verify( $flow_id, $last_code ), 'Checkout proof established.' );
$assert( null === $gate->before_render( null, $block ), 'Verified email permits native Checkout rendering.' );
$assert( 'prior-render' === $gate->before_render( 'prior-render', $block ), 'Authorized rendering preserves other filters.' );
WC()->customer->set_billing_email( 'changed@example.test' );
$assert( str_contains( render_block( $block ), 'zeg-blocks-gate' ), 'Billing email change closes pre-render gate.' );
WC()->customer->set_billing_email( 'blocks@example.test' );
$proofs = $connection->table( 'proofs' );
$wpdb->query( "UPDATE `$proofs` SET expires_at=DATE_SUB(UTC_TIMESTAMP(),INTERVAL 1 SECOND)" );
$assert( str_contains( render_block( $block ), 'zeg-blocks-gate' ), 'Expiry closes pre-render gate.' );
$controller = new Controller( $sessions, $service, $limiter );
$request    = new WP_REST_Request( 'POST', '/zion-email-guard/v1/status' );
$request->set_header( 'content-type', 'application/json' );
$request->set_header( 'origin', 'https://zeg.test' );
$request->set_header( 'x-zeg-csrf', $sessions->csrf() );
$request->set_body(
	(string) wp_json_encode(
		array(
			'email'   => 'blocks@example.test',
			'purpose' => 'checkout',
		)
	)
);
$assert( true === $controller->permission( $request ), 'Status requires session CSRF.' );
$response = $controller->handle( 'status', $request );
$assert( false === $response->get_data()['verified'], 'Expired proof status is false.' );
remove_filter( 'render_block_data', $observer );
$count_all_orders = static fn(): int => (int) wc_get_orders(
	array(
		'limit'    => 1,
		'paginate' => true,
		'status'   => array_merge( array_keys( wc_get_order_statuses() ), array( 'wc-checkout-draft' ) ),
	)
)->total;
// Prove that our counter sees internal drafts, which WooCommerce's default status list can omit.
$fixture_order = new WC_Order();
try {
	$fixture_order->set_status( 'checkout-draft' );
	$fixture_order->save();
	$assert( 'checkout-draft' === $fixture_order->get_status() && $count_all_orders() === $before + 1, 'Internal checkout drafts are included in acceptance counters.' );
} finally {
	$fixture_order->delete( true );
}
$assert( $count_all_orders() === $before, 'Disposable draft fixture removed after counter validation.' );
WP_CLI::success( 'Blocks integration: ' . $assertions . ' assertions passed.' );

<?php
/** Isolated child process for verifying atomic consumption under contention. */
declare(strict_types=1);
$_COOKIE['__Host-zeg_session'] = getenv( 'ZEG_RACE_TOKEN' );
require __DIR__ . '/bootstrap.php';
$operation = getenv( 'ZEG_RACE_OPERATION' );
$accepted  = match ( $operation ) {
	'verify' => $service->verify( getenv( 'ZEG_RACE_FLOW' ), getenv( 'ZEG_RACE_OTP' ) ),
	'checkout' => $service->authorize( 'race-checkout@example.test', 'checkout', false, 'fixture-cart', false, $crypto->token(), true ),
	default => $service->authorize( 'race@example.test', 'registration', true ),
};
exit( $accepted ? 0 : 2 );

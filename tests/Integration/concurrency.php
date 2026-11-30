<?php
/** Included by the WordPress-only test; secrets pass only in child environment memory. */
// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.system_calls_proc_open, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- CLI-only concurrent worker pipes; no filesystem mutation.
declare(strict_types=1);
$flow_id        = $service->issue( 'race@example.test', 'registration', '192.0.2.10' );
$token_property = new ReflectionProperty( $sessions, 'token' );
$race_env       = array_merge(
	getenv(),
	array(
		'ZEG_RACE_TOKEN' => $token_property->getValue( $sessions ),
		'ZEG_RACE_FLOW'  => $flow_id,
		'ZEG_RACE_OTP'   => $last_code,
	)
);
$checkout_race  = $service->issue( 'race-checkout@example.test', 'checkout', '192.0.2.10' );
$assert( $service->verify( $checkout_race, $last_code ), 'Checkout race proof established.' );
foreach ( array( 'verify', 'authorize', 'checkout' ) as $operation ) {
	$race_env['ZEG_RACE_OPERATION'] = $operation;
	$processes                      = array();
	$process_pipes                  = array();
	for ( $i = 0; $i < 2; ++$i ) {
		$pipes       = array();
		$processes[] = proc_open(
			array( PHP_BINARY, '-d', 'memory_limit=512M', '/usr/local/bin/wp', 'eval-file', __DIR__ . '/race-worker.php', '--use-include', '--quiet' ),
			array(
				0 => array( 'pipe', 'r' ),
				1 => array( 'pipe', 'w' ),
				2 => array( 'pipe', 'w' ),
			),
			$pipes,
			ABSPATH,
			$race_env
		);
		fclose( $pipes[0] );
		$process_pipes[] = $pipes;
	}
	$codes = array();
	foreach ( $processes as $index => $process ) {
		// Child output is never forwarded: traces could contain fixture secrets.
		stream_get_contents( $process_pipes[ $index ][1] );
		stream_get_contents( $process_pipes[ $index ][2] );
		fclose( $process_pipes[ $index ][1] );
		fclose( $process_pipes[ $index ][2] );
		$codes[] = proc_close( $process );
	}
	sort( $codes );
	$assert( array( 0, 2 ) === $codes, 'Exactly one concurrent ' . $operation . ' operation must succeed.' );
}
unset( $race_env );

<?php
/** Four independent connections contend after a database barrier. */
// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.system_calls_proc_open, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Guarded CLI workers only; no filesystem mutation.
declare(strict_types=1);
// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- Guarded CLI fixture cookies are minted by SessionManager, not HTTP input.
foreach ( array(
	'ordinary'   => 2,
	'distinct'   => 2,
	'same'       => 4,
	'redemption' => 1,
) as $kind => $expected ) {
	$workers      = array();
	$worker_pipes = array();
	for ( $index = 0; $index < 4; ++$index ) {
		$env       = array_merge(
			getenv(),
			array(
				'ZEG_LIMIT_TOKEN' => $_COOKIE['__Host-zeg_session'],
				'ZEG_LIMIT_KIND'  => $kind,
				'ZEG_LIMIT_VALUE' => 'recipient-' . $index,
			)
		);
		$pipes     = array();
		$workers[] = proc_open(
			array( PHP_BINARY, '-d', 'memory_limit=512M', '-d', 'zend.exception_ignore_args=1', '/usr/local/bin/wp', 'eval-file', __DIR__ . '/limit-worker.php', '--use-include', '--quiet' ),
			array(
				0 => array( 'pipe', 'r' ),
				1 => array( 'pipe', 'w' ),
				2 => array( 'pipe', 'w' ),
			),
			$pipes,
			ABSPATH,
			$env
		);
		fclose( $pipes[0] );
		$worker_pipes[] = $pipes;
	}
	$accepted    = 0;
	$valid_exits = true;
	foreach ( $workers as $index => $worker ) {
		stream_get_contents( $worker_pipes[ $index ][1] );
		stream_get_contents( $worker_pipes[ $index ][2] );
		fclose( $worker_pipes[ $index ][1] );
		fclose( $worker_pipes[ $index ][2] );
		$exit_code   = proc_close( $worker );
		$accepted   += 0 === $exit_code ? 1 : 0;
		$valid_exits = $valid_exits && in_array( $exit_code, array( 0, 2 ), true );
	}
	$assert( $valid_exits && $accepted === $expected, 'Concurrent ' . $kind . ' admits exactly the allowed operations.' );
}
unset( $env );
$assert( 1 === $limiter->hits( 'distinct:concurrent-same' ), 'Concurrent reuse consumes exactly one distinct-recipient slot.' );

<?php
/** Four CLI processes race one reservation; synthetic OTP never enters argv or storage. */
declare(strict_types=1);
// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.system_calls_proc_open, WordPress.WP.AlternativeFunctions.file_system_operations_fclose, WordPress.Security.ValidatedSanitizedInput -- Guarded disposable CLI worker fixture.
$concurrent   = $connection->transaction( fn(): array => $delivery->reserve( $crypto->token(), 0, 'test', 'concurrent-mail@example.test' ) );
$workers      = array();
$worker_pipes = array();
for ( $index = 0; $index < 4; ++$index ) {
	$env       = array_merge(
		getenv(),
		array(
			'ZEG_LIMIT_TOKEN' => $_COOKIE['__Host-zeg_session'],
			'ZEG_LIMIT_KIND'  => 'mail',
			'ZEG_MAIL_ID'     => (string) $concurrent['id'],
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
	$worker_exit = proc_close( $worker );
	$accepted   += 0 === $worker_exit ? 1 : 0;
	$valid_exits = $valid_exits && in_array( $worker_exit, array( 0, 2 ), true );
}
$assert( $valid_exits && 1 === $accepted, 'Four concurrent workers admit exactly one mail transport claim.' );
$assert( 1 === (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM `$audit_table` WHERE event='mail_attempted' AND correlation_id=%s", $concurrent['message_id'] ) ), 'Concurrent duplicate requests produce exactly one mail-attempt event.' );
unset( $env );

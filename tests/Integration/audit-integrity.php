<?php
/** Separate prefixed tables allow tamper/retention fixtures without corrupting the main test ledger. */
declare(strict_types=1);
$standalone = ! isset( $connection );
if ( $standalone ) {
	require __DIR__ . '/bootstrap.php';
}
$fixture_db = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
$fixture_db->set_prefix( $wpdb->prefix . 'mailfixture_' );
$fixture       = new Zion\EmailGuard\Database\Connection( $fixture_db );
$fixture_audit = new Zion\EmailGuard\Audit\Logger( $fixture );
$legacy_table  = $fixture->table( 'audit' );
$fixture->execute( "CREATE TABLE `$legacy_table` (id bigint unsigned NOT NULL AUTO_INCREMENT,event varchar(40) NOT NULL,subject_hash char(64) NOT NULL,created_at datetime NOT NULL,PRIMARY KEY(id),KEY created(created_at),KEY event(event,created_at)) ENGINE=InnoDB" );
$fixture->execute( $fixture_db->prepare( "INSERT INTO `$legacy_table` (event,subject_hash,created_at) VALUES ('proof_denied',%s,DATE_SUB(UTC_TIMESTAMP(),INTERVAL 45 DAY))", $sessions->current() ) );
update_option( 'zeg_schema_version', 3 );
( new Zion\EmailGuard\Database\Migrations( $fixture ) )->migrate();
$legacy = $fixture->row( "SELECT * FROM `$legacy_table` WHERE id=1" );
$assert( 'legacy' === $legacy['reason'] && '' === $legacy['entry_hash'] && 'proof_denied' === $legacy['event'], 'Schema v3 audit upgrades without pretending legacy rows were signed.' );
( new Zion\EmailGuard\Database\Migrations( $fixture ) )->migrate();
$assert( 1 === (int) $fixture_db->get_var( "SELECT COUNT(*) FROM `$legacy_table`" ), 'Mail/audit migration is resumable without duplicating old events.' );
$heads  = $fixture->table( 'audit_head' );
$ledger = $fixture->table( 'audit' );
$counts = $fixture->table( 'audit_counts' );
try {
	$fixture_audit->record( 'verification_requested', $sessions->current() );
	$first               = $fixture->row( "SELECT * FROM `$ledger` WHERE entry_hash<>'' ORDER BY id LIMIT 1" );
	$first['created_at'] = gmdate( 'Y-m-d H:i:s', time() - 40 * 86400 );
	$first['entry_hash'] = ( new ReflectionMethod( $fixture_audit, 'entry_mac' ) )->invoke( $fixture_audit, $first );
	$fixture->execute( $fixture_db->prepare( "UPDATE `$ledger` SET created_at=%s,entry_hash=%s WHERE id=%d", $first['created_at'], $first['entry_hash'], $first['id'] ) );
	$fixture->execute( $fixture_db->prepare( "UPDATE `$heads` SET last_hash=%s WHERE id=1", $first['entry_hash'] ) );
	for ( $i = 0; $i < 25; ++$i ) {
		$fixture_audit->record( 'suspicious_request', $crypto->digest( 'fixture-subject', (string) $i ) );
	}
	$assert( 3 === (int) $fixture_db->get_var( "SELECT COUNT(*) FROM `$ledger`" ) && 25 === (int) $fixture_db->get_var( "SELECT hits FROM `$counts` LIMIT 1" ), 'Distributed repeated abuse becomes one immutable representative plus an exact counter.' );
	$assert( $fixture_audit->integrity()['valid'] && $fixture_audit->integrity()['complete'], 'Signed audit chain validates.' );
	$fixture->execute( $fixture_db->prepare( "UPDATE `$ledger` SET reason='invalid' WHERE id=%d", $first['id'] ) );
	$assert( ! $fixture_audit->integrity()['valid'], 'Audit field modification is detected.' );
	$fixture->execute( $fixture_db->prepare( "UPDATE `$ledger` SET reason='none' WHERE id=%d", $first['id'] ) );
	$fixture->execute( "UPDATE `$counts` SET hits=hits+1" );
	try {
		$fixture_audit->record( 'suspicious_request', $sessions->current() );
		$assert( false, 'Counter tampering must reject.' );
	} catch ( RuntimeException ) {
		$assert( true, 'Rollup integrity detects changed occurrence counters.' );
	}
	$fixture->execute( "UPDATE `$counts` SET hits=hits-1" );
	$assert( 2 === $fixture_audit->cleanup( 30 ) && $fixture_audit->integrity()['valid'], 'Prefix retention preserves a verifiable chain anchor.' );
	$fixture_audit->record( 'otp_generated', $sessions->current() );
	$tail = $fixture->row( "SELECT * FROM `$ledger` ORDER BY id DESC LIMIT 1" );
	$fixture->execute( $fixture_db->prepare( "DELETE FROM `$ledger` WHERE id=%d", $tail['id'] ) );
	$result = $fixture_audit->integrity();
	$assert( ! $result['valid'] && ! $result['complete'], 'Deleting the tail cannot produce a complete valid chain.' );
} finally {
	foreach ( array( 'flows', 'challenges', 'proofs', 'deliveries', 'audit', 'limits', 'sessions', 'journeys', 'handles', 'recipients', 'audit_head', 'audit_counts' ) as $name ) {
		$target = $fixture->table( $name );
		$fixture->execute( "DROP TABLE `$target`" );
	}
}
if ( $standalone ) {
	WP_CLI::success( 'Audit integrity/migration: ' . $assertions . ' assertions passed.' );
}

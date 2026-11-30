<?php
/** Simulate a v2 schema in the disposable site and preserve its verification state. */
declare(strict_types=1);
require __DIR__ . '/bootstrap.php';
$flows             = $connection->table( 'flows' );
$challenges        = $connection->table( 'challenges' );
$migration_flow_id = $crypto->token();
$session           = $sessions->current();
$connection->execute( $wpdb->prepare( "INSERT INTO `$flows` (id,session_hash,email_hash,purpose,generation,created_at,expires_at) VALUES (%s,%s,%s,'registration',2,UTC_TIMESTAMP(),DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))", $migration_flow_id, $session, $crypto->digest( 'email', 'migration@example.test' ) ) );
foreach ( array( array( 1, 3, 1 ), array( 2, 2, 0 ) ) as $fixture ) {
	$connection->execute( $wpdb->prepare( "INSERT INTO `$challenges` (flow_id,generation,otp_hash,attempts,consumed,expires_at) VALUES (%s,%d,%s,%d,%d,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 10 MINUTE))", $migration_flow_id, $fixture[0], $crypto->digest( 'fixture', 'synthetic' ), $fixture[1], $fixture[2] ) );
}
$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$flows`" );
$connection->execute( "ALTER TABLE `$flows` DROP COLUMN failed_attempts, DROP COLUMN resends, DROP COLUMN cancelled" );
update_option( 'zeg_schema_version', 2 );
( new Zion\EmailGuard\Database\Migrations( $connection ) )->migrate();
$row = $connection->row( $wpdb->prepare( "SELECT * FROM `$flows` WHERE id=%s", $migration_flow_id ) );
$assert( 4 === (int) $row['failed_attempts'] && 1 === (int) $row['resends'], 'Upgrade backfills legacy failures/resends without resetting brute-force budgets.' );
$assert( 0 === (int) $row['cancelled'] && $count === (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$flows`" ), 'Upgrade preserves legacy flows.' );
( new Zion\EmailGuard\Database\Migrations( $connection ) )->migrate();
$row = $connection->row( $wpdb->prepare( "SELECT * FROM `$flows` WHERE id=%s", $migration_flow_id ) );
$assert( 4 === (int) $row['failed_attempts'] && Zion\EmailGuard\Database\Migrations::VERSION === (int) get_option( 'zeg_schema_version' ), 'Migration is idempotent and records current schema version.' );
$proof_table = $connection->table( 'proofs' );
$proof_count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$proof_table`" );
$connection->execute( "ALTER TABLE `$proof_table` DROP COLUMN cart_hash, DROP COLUMN account_claimed, DROP COLUMN submission_hash" );
update_option( 'zeg_schema_version', 4 );
( new Zion\EmailGuard\Database\Migrations( $connection ) )->migrate();
$assert( $proof_count === (int) $wpdb->get_var( "SELECT COUNT(*) FROM `$proof_table` WHERE cart_hash='' AND account_claimed=0 AND submission_hash=''" ), 'The version-four upgrade preserves proofs and initializes all claim fields.' );
WP_CLI::success( 'Security migration: ' . $assertions . ' assertions passed.' );

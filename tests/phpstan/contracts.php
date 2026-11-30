<?php
/** Analysis-only optional WP-CLI contracts. Never loaded at runtime. */
define( 'ARRAY_A', 'ARRAY_A' );
define( 'DAY_IN_SECONDS', 86400 );
class WP_CLI {
	public static function add_command( string $name, callable $callback ): void {}
	public static function line( string $line ): void {}
	public static function error( string $message ): never {
		throw new RuntimeException( esc_html( $message ) );
	}
	public static function success( string $message ): void {}
}

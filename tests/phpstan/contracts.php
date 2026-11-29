<?php
/** Analysis-only optional WP-CLI contracts. Never loaded at runtime. */
define( 'ARRAY_A', 'ARRAY_A' );
class WP_CLI {
	public static function add_command( string $name, callable $callback ): void {}
	public static function line( string $line ): void {}
}

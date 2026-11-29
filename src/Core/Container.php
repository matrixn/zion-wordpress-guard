<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Core;

use Closure;
use LogicException;

final class Container {
	private array $factories = array();
	private array $instances = array();

	public function set( string $id, Closure $factory ): void {
		$this->factories[ $id ] = $factory;
	}

	public function get( string $id ): object {
		if ( ! isset( $this->instances[ $id ] ) ) {
			if ( ! isset( $this->factories[ $id ] ) ) {
				throw new LogicException( 'Unknown service.' );
			}
			$this->instances[ $id ] = ( $this->factories[ $id ] )( $this );
		}
		return $this->instances[ $id ];
	}
}

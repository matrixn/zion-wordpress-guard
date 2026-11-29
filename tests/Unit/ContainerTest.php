<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Tests\Unit;

use LogicException;
use PHPUnit\Framework\TestCase;
use stdClass;
use Zion\EmailGuard\Core\Container;

final class ContainerTest extends TestCase {
	public function test_services_are_lazy_singletons(): void {
		$c     = new Container();
		$calls = 0;
		$c->set(
			'service',
			static function () use ( &$calls ): object {
				++$calls;
				return new stdClass();
			}
		);
		$this->assertSame( 0, $calls );
		$this->assertSame( $c->get( 'service' ), $c->get( 'service' ) );
		$this->assertSame( 1, $calls );
	}

	public function test_unknown_service_fails_explicitly(): void {
		$this->expectException( LogicException::class );
		( new Container() )->get( 'unknown' );
	}
}

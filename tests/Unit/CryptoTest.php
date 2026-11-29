<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Tests\Unit;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Zion\EmailGuard\Security\Crypto;

final class CryptoTest extends TestCase {
	public function test_domain_separation_and_tamper_rejection(): void {
		$crypto = new Crypto( str_repeat( 'a', 64 ) );
		$digest = $crypto->digest( 'otp:flow:1', '123456' );
		$this->assertTrue( $crypto->matches( $digest, 'otp:flow:1', '123456' ) );
		$this->assertFalse( $crypto->matches( $digest, 'otp:flow:2', '123456' ) );
		$this->assertFalse( $crypto->matches( $digest, 'otp:other:1', '123456' ) );
		$this->assertFalse( $crypto->matches( $digest, 'otp:flow:1', '123457' ) );
		$this->assertNotSame( $digest, ( new Crypto( str_repeat( 'b', 64 ) ) )->digest( 'otp:flow:1', '123456' ) );
	}

	public function test_random_formats_and_uniqueness(): void {
		$crypto = new Crypto( str_repeat( 'a', 64 ) );
		$this->assertMatchesRegularExpression( '/^[0-9]{6}$/D', $crypto->otp() );
		$this->assertMatchesRegularExpression( '/^[a-f0-9]{64}$/D', $crypto->token() );
		$this->assertNotSame( $crypto->token(), $crypto->token() );
	}

	public function test_short_keys_are_rejected(): void {
		$this->expectException( InvalidArgumentException::class );
		new Crypto( 'weak' );
	}
}

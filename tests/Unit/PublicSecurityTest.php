<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Zion\EmailGuard\Security\ClientIp;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;

final class PublicSecurityTest extends TestCase {
	public function test_proxy_cidrs_and_ipv6_normalization(): void {
		self::assertTrue( ClientIp::contains( '10.0.0.0/8', '10.10.20.30' ) );
		self::assertFalse( ClientIp::contains( '10.0.0.0/8', '11.10.20.30' ) );
		self::assertTrue( ClientIp::contains( '2001:db8::/32', '2001:db8:abcd::1' ) );
		self::assertFalse( ClientIp::contains( '2001:db8::/32', '2001:db9::1' ) );
		self::assertFalse( ClientIp::contains( '10.0.0.0/garbage', '10.0.0.1' ) );
		self::assertFalse( ClientIp::contains( '10.0.0.0/33', '10.0.0.1' ) );
		self::assertSame( '192.0.2.1', ClientIp::canonical( '::ffff:192.0.2.1' ) );
		self::assertSame( ClientIp::budget_key( '2001:db8:1:2::1' ), ClientIp::budget_key( '2001:db8:1:2::ffff' ) );
		self::assertNotSame( ClientIp::budget_key( '2001:db8:1:2::1' ), ClientIp::budget_key( '2001:db8:1:3::1' ) );
	}

	public function test_idn_domains_normalize_without_accepting_utf8_mailbox_names(): void {
		self::assertSame( 'owner@xn--bcher-kva.de', Email::normalize( 'Owner@XN--BCHER-KVA.DE' ) );
		if ( ! function_exists( 'idn_to_ascii' ) ) {
			$this->expectException( \InvalidArgumentException::class );
			Email::normalize( 'owner@bücher.de' );
			return;
		}
		self::assertSame( 'owner@xn--bcher-kva.de', Email::normalize( 'Owner@BÜCHER.DE' ) );
	}

	public function test_smtputf8_local_parts_are_explicitly_unsupported(): void {
		$this->expectException( \InvalidArgumentException::class );
		Email::normalize( 'müller@example.com' );
	}

	public function test_secret_encryption_is_authenticated_and_not_plaintext(): void {
		$crypto    = new Crypto( str_repeat( 's', 64 ) );
		$encrypted = $crypto->seal( 'synthetic-test-secret' );
		self::assertStringNotContainsString( 'synthetic-test-secret', $encrypted );
		self::assertSame( 'synthetic-test-secret', $crypto->open( $encrypted ) );
		self::assertNotSame( $encrypted, $crypto->seal( 'synthetic-test-secret' ) );
		$this->expectException( \RuntimeException::class );
		$crypto->open( ( '0' === $encrypted[0] ? '1' : '0' ) . substr( $encrypted, 1 ) );
	}
}

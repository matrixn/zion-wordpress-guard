<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Tests\Unit;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Zion\EmailGuard\Verification\Email;

final class EmailTest extends TestCase {
	public function test_normalization_preserves_aliases(): void {
		$this->assertSame( 'person+tag@example.com', Email::normalize( ' Person+Tag@Example.COM ' ) );
		$this->assertSame( 'checkout', Email::purpose( 'checkout' ) );
		$this->assertSame( 'registration', Email::purpose( 'registration' ) );
	}

	#[DataProvider( 'invalid_emails' )]
	public function test_invalid_email_is_rejected( string $value ): void {
		$this->expectException( InvalidArgumentException::class );
		Email::normalize( $value );
	}

	public static function invalid_emails(): array {
		return array( array( '' ), array( 'a@example.com\r\nBcc: victim@example.com' ), array( 'not-email' ), array( str_repeat( 'a', 255 ) . '@example.com' ) );
	}

	public function test_unknown_purpose_is_rejected(): void {
		$this->expectException( InvalidArgumentException::class );
		Email::purpose( 'administrator' );
	}
}

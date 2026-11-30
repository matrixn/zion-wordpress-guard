<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Contracts;

/** Trusted adapter must authenticate provider signatures, timestamp and replay before returning a receipt. */
interface DeliveryReceiptVerifier {
	/** @return array{message_id:string,status:string}|null */
	public function verify( array $payload, string $signature ): ?array;
}

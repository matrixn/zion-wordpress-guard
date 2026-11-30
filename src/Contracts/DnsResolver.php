<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Contracts;

interface DnsResolver {
	/** @return array<int,array<string,mixed>> */
	public function records( string $domain ): array;
}

<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Contracts;

interface Integration {
	public function register(): void;
}

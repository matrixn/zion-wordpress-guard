<?php
/** CLI-only contention fixture; never shipped or callable through HTTP. */
declare(strict_types=1);
$_COOKIE['__Host-zeg_session'] = getenv( 'ZEG_LIMIT_TOKEN' );
require __DIR__ . '/bootstrap.php';
$kind = getenv( 'ZEG_LIMIT_KIND' );
$limiter->allow( 'barrier:' . $kind, 100, 60 );
$deadline = microtime( true ) + 15;
while ( $limiter->hits( 'barrier:' . $kind ) < 4 && microtime( true ) < $deadline ) {
	usleep( 10000 );
}
if ( $limiter->hits( 'barrier:' . $kind ) < 4 ) {
	exit( 9 );
}
try {
	if ( 'ordinary' === $kind ) {
		$accepted = $limiter->allow( 'concurrent-limit', 2, 60 );
	} elseif ( 'mail' === $kind ) {
		$accepted = 'accepted' === $delivery->dispatch( (int) getenv( 'ZEG_MAIL_ID' ), 'concurrent-mail@example.test', '482761' )->status;
	} elseif ( 'redemption' === $kind ) {
		$accepted = $limiter->allow( 'turnstile-token:concurrent-synthetic-token', 1, 600 );
	} else {
		$limiter->distinct( 'concurrent-' . $kind, 'same' === $kind ? 'one-recipient' : (string) getenv( 'ZEG_LIMIT_VALUE' ), 2, 60 );
		$accepted = true;
	}
} catch ( Zion\EmailGuard\Security\PublicFailure ) {
	$accepted = false;
}
exit( $accepted ? 0 : 2 );

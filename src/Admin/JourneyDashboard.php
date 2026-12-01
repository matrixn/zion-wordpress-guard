<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Throwable;
use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Core\ErrorHandler;

final class JourneyDashboard {
	public function __construct( private readonly Journeys $journeys ) {}

	public function render(): void {
		if ( ! Capabilities::permits( Capabilities::LOGS ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		echo '<section class="zeg-card"><h2>' . esc_html__( 'Cart and checkout sessions', 'zion-email-guard' ) . '</h2><p>' . esc_html__( 'Latest 100 anonymous verification sessions. Inactivity indicates no observed activity for 30 minutes. Times are UTC.', 'zion-email-guard' ) . '</p><p>' . esc_html__( 'Page visits and email entry are browser observations. Server hooks record verification and order submission. Blocked scripts and expired cookies can leave gaps.', 'zion-email-guard' ) . '</p>';
		try {
			$rows = $this->journeys->recent();
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			echo '<p>' . esc_html__( 'Session reporting is temporarily unavailable.', 'zion-email-guard' ) . '</p></section>';
			return;
		}
		$labels = array(
			'cart_at'      => __( 'Cart reached', 'zion-email-guard' ),
			'checkout_at'  => __( 'Checkout reached', 'zion-email-guard' ),
			'email_at'     => __( 'Email entered', 'zion-email-guard' ),
			'code_at'      => __( 'Code sent', 'zion-email-guard' ),
			'verified_at'  => __( 'Email verified', 'zion-email-guard' ),
			'submitted_at' => __( 'Order submitted', 'zion-email-guard' ),
		);
		echo '<div class="zeg-journey-summary">';
		foreach ( $labels as $key => $label ) {
			$count = count( array_filter( $rows, static fn( array $row ): bool => null !== $row[ $key ] ) );
			echo '<p><strong>' . esc_html( $label ) . ':</strong> ' . esc_html( (string) $count ) . '</p>';
		}
		echo '</div><div class="zeg-grid-wrap" tabindex="0" role="region" aria-label="' . esc_attr__( 'Checkout session data', 'zion-email-guard' ) . '"><table class="zeg-grid"><thead><tr><th scope="col">' . esc_html__( 'Session started (UTC)', 'zion-email-guard' ) . '</th><th scope="col">' . esc_html__( 'State', 'zion-email-guard' ) . '</th>';
		foreach ( $labels as $label ) {
			echo '<th scope="col">' . esc_html( $label ) . '</th>';
		}
		echo '<th scope="col">' . esc_html__( 'Last activity (UTC)', 'zion-email-guard' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$state = $row['submitted_at'] ? __( 'Order submitted', 'zion-email-guard' ) : ( 'inactive' === $row['state'] ? __( 'Inactive / possible abandonment', 'zion-email-guard' ) : __( 'Active', 'zion-email-guard' ) );
			if ( 'inactive' === $row['state'] && $row['email_at'] && ! $row['submitted_at'] ) {
				$state = __( 'Inactive after entering email', 'zion-email-guard' );
			}
			echo '<tr><td>' . esc_html( $row['created_at'] ) . '</td><td>' . esc_html( $state ) . '</td>';
			foreach ( $labels as $key => $label ) {
				echo '<td>' . esc_html( $row[ $key ] ?? '—' ) . '</td>';
			}
			echo '<td>' . esc_html( $row['last_seen_at'] ) . '</td></tr>';
		}
		if ( ! $rows ) {
			echo '<tr><td colspan="9">' . esc_html__( 'No sessions observed yet.', 'zion-email-guard' ) . '</td></tr>';
		}
		echo '</tbody></table></div></section>';
	}
}

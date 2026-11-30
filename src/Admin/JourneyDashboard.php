<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Throwable;
use Zion\EmailGuard\Analytics\Journeys;
use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\ErrorHandler;

final class JourneyDashboard implements Integration {
	public function __construct( private readonly Journeys $journeys ) {}

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
	}

	public function menu(): void {
		add_submenu_page( 'options-general.php', __( 'Cart and checkout sessions', 'zion-email-guard' ), 'Zion — ' . __( 'Checkout sessions', 'zion-email-guard' ), 'manage_options', 'zion-email-guard-journeys', array( $this, 'render' ) );
	}

	public function render(): void {
		if ( ! Capabilities::permits( Capabilities::LOGS ) ) {
			wp_die( esc_html__( 'Access denied.', 'zion-email-guard' ) );
		}
		echo '<div class="wrap"><h1>' . esc_html__( 'Cart and checkout sessions', 'zion-email-guard' ) . '</h1><p>' . esc_html__( 'Latest 100 anonymous verification sessions. Inactive means no observed activity for 30 minutes, not proven abandonment. Submitted means an order was submitted, not paid. Times are UTC.', 'zion-email-guard' ) . '</p><p>' . esc_html__( 'Email addresses and IP addresses are not stored here. Email entered and page visits are browser observations; only server-side verification and order hooks mark verified/submitted. Blocked scripts and expired cookies can leave gaps.', 'zion-email-guard' ) . '</p>';
		try {
			$rows = $this->journeys->recent();
		} catch ( Throwable $error ) {
			ErrorHandler::report( $error );
			echo '<p>' . esc_html__( 'Session reporting is temporarily unavailable.', 'zion-email-guard' ) . '</p></div>';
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
		echo '</div><p>' . esc_html__( 'Counts refer only to the displayed sample. A session groups activity under the one-hour verification cookie; multiple tabs share milestones.', 'zion-email-guard' ) . '</p><table class="widefat striped"><thead><tr><th>' . esc_html__( 'Session started (UTC)', 'zion-email-guard' ) . '</th><th>' . esc_html__( 'State', 'zion-email-guard' ) . '</th>';
		foreach ( $labels as $label ) {
			echo '<th>' . esc_html( $label ) . '</th>';
		}
		echo '<th>' . esc_html__( 'Last activity (UTC)', 'zion-email-guard' ) . '</th></tr></thead><tbody>';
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
		echo '</tbody></table></div>';
	}
}

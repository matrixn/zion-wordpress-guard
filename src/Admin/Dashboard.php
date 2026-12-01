<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use Zion\EmailGuard\Contracts\Integration;
use Zion\EmailGuard\Core\HealthCheck;

final class Dashboard implements Integration {
	public function __construct( private readonly HealthCheck $health ) {}

	public function register(): void {
		add_filter( 'site_status_tests', array( $this, 'site_health' ) );
	}

	public function site_health( array $tests ): array {
		$tests['direct']['zeg_health'] = array(
			'label' => 'Zion Email Guard',
			'test'  => array( $this, 'health_result' ),
		);
		return $tests;
	}

	public function health_result(): array {
		$warnings = $this->health->warnings();
		$critical = in_array( false, $this->health->inspect(), true );
		$ok       = ! $critical && ! $warnings;
		return array(
			'label'       => 'Zion Email Guard',
			'status'      => $critical ? 'critical' : ( $warnings ? 'recommended' : 'good' ),
			'badge'       => array(
				'label' => 'Security',
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html( $ok ? __( 'Security storage and prerequisites are available.', 'zion-email-guard' ) : __( 'Check HTTPS, schema, storage engine and scheduled cleanup.', 'zion-email-guard' ) ) . '</p><p>' . esc_html( implode( ' ', $warnings ) ) . '</p>',
			'actions'     => '',
			'test'        => 'zeg_health',
		);
	}
}

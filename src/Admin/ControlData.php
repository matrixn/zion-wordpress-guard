<?php
declare(strict_types=1);

namespace Zion\EmailGuard\Admin;

use InvalidArgumentException;
use Zion\EmailGuard\Audit\Logger;
use Zion\EmailGuard\Database\Connection;
use Zion\EmailGuard\Security\Crypto;
use Zion\EmailGuard\Verification\Email;
use Zion\EmailGuard\Settings\Configuration;

/** Read models. Every response projects explicit metadata columns. */
final class ControlData {
	public const DELIVERY = array( 'pending', 'sending', 'accepted', 'failed', 'uncertain', 'delivered', 'bounced', 'deferred' );
	public const STATES   = array( 'pending', 'expiring', 'expired', 'verified', 'cancelled', 'revoked', 'locked', 'failed' );
	public const SEVERITY = array( 'info', 'notice', 'warning', 'high', 'critical' );

	public function __construct( private readonly Connection $connection, private readonly Crypto $crypto, private readonly Logger $audit ) {}

	public function actor(): string {
		return $this->crypto->digest( 'admin', (string) get_current_user_id() );
	}

	public function period( array $input ): array {
		$start = $input['from'] ?? gmdate( 'Y-m-d', time() - 6 * DAY_IN_SECONDS );
		$end   = $input['to'] ?? gmdate( 'Y-m-d' );
		$dates = array();
		foreach ( array( $start, $end ) as $one ) {
			$time = is_string( $one ) && preg_match( '/^\d{4}-\d{2}-\d{2}$/D', $one ) ? strtotime( $one . ' UTC' ) : false;
			if ( false === $time || gmdate( 'Y-m-d', $time ) !== $one ) {
				throw new InvalidArgumentException( 'Invalid date.' );
			}
			$dates[] = $time;
		}
		if ( $dates[1] < $dates[0] || $dates[1] - $dates[0] >= 90 * DAY_IN_SECONDS ) {
			throw new InvalidArgumentException( 'Choose a period of up to 90 days.' );
		}
		return array( $dates[0], $dates[1] + DAY_IN_SECONDS );
	}

	private function timestamp( int $time ): string {
		return gmdate( 'Y-m-d H:i:s', $time );
	}

	public function overview( array $input ): array {
		list( $start, $end ) = $this->period( $input );
		$period              = $this->metrics( $start, $end );
		$prior               = $this->metrics( $start - ( $end - $start ), $start );
		$c                   = $this->connection;
		$flows               = $c->table( 'flows' );
		$states              = $c->rows( $c->db->prepare( 'SELECT ' . $this->state_sql( 'f' ) . " AS state, COUNT(*) AS hits FROM `$flows` f WHERE f.created_at >= %s AND f.created_at < %s GROUP BY state", $this->timestamp( $start ), $this->timestamp( $end ) ) );
		return array(
			'period'   => $period,
			'previous' => $prior['measures'],
			'states'   => array_column( $states, 'hits', 'state' ),
			'now'      => time(),
		);
	}

	private function metrics( int $start, int $end ): array {
		$c      = $this->connection;
		$audit  = $c->table( 'audit' );
		$counts = $c->table( 'audit_counts' );
		$flows  = $c->table( 'flows' );
		$from   = $this->timestamp( $start );
		$until  = $this->timestamp( $end );
		$group  = $c->rows( $c->db->prepare( "SELECT DATE(a.created_at) AS day,a.event,a.purpose,SUM(COALESCE(n.hits,1)) AS hits FROM `$audit` a LEFT JOIN `$counts` n ON n.event_id=a.id WHERE a.created_at >= %s AND a.created_at < %s GROUP BY day,a.event,a.purpose ORDER BY day", $from, $until ) );
		$totals = array();
		$days   = array();
		$mix    = array();
		for ( $tick = $start; $tick < $end; $tick += DAY_IN_SECONDS ) {
			$days[ gmdate( 'Y-m-d', $tick ) ] = array(
				'requests' => 0,
				'accepted' => 0,
				'verified' => 0,
				'blocked'  => 0,
			);
		}
		$series = array(
			'verification_requested' => 'requests',
			'mail_accepted'          => 'accepted',
			'verification_passed'    => 'verified',
			'request_denied'         => 'blocked',
		);
		foreach ( $group as $row ) {
			$event            = $row['event'];
			$hits             = (int) $row['hits'];
			$totals[ $event ] = ( $totals[ $event ] ?? 0 ) + $hits;
			if ( isset( $series[ $event ] ) ) {
				$days[ $row['day'] ][ $series[ $event ] ] += $hits;
			}
			if ( 'verification_requested' === $event ) {
				$purpose         = '' !== $row['purpose'] ? $row['purpose'] : 'unknown';
				$mix[ $purpose ] = ( $mix[ $purpose ] ?? 0 ) + $hits;
			}
		}
		$count                = static fn( string $name ): int => $totals[ $name ] ?? 0;
		$cohort               = $c->row( $c->db->prepare( "SELECT COUNT(*) AS total,SUM(verified_at IS NOT NULL AND verified_at<%s) AS verified,AVG(CASE WHEN verified_at<%s THEN TIMESTAMPDIFF(SECOND,created_at,verified_at) END) AS seconds FROM `$flows` WHERE created_at>=%s AND created_at<%s AND challenge_expires_at IS NOT NULL", $until, $until, $from, $until ) );
		$attempt              = $count( 'mail_attempted' );
		$cohort_mail          = $c->row( $c->db->prepare( "SELECT COUNT(*) AS attempted,SUM(EXISTS(SELECT 1 FROM `$audit` outcome WHERE outcome.correlation_id=a.correlation_id AND outcome.event='mail_accepted' AND outcome.created_at<%s)) AS accepted FROM `$audit` a WHERE a.event='mail_attempted' AND a.created_at>=%s AND a.created_at<%s AND a.correlation_id<>''", $until, $from, $until ) );
		$accepted_denominator = (int) ( $cohort_mail['attempted'] ?? 0 );
		$otp                  = $count( 'otp_generated' );
		$success              = (int) ( $cohort['verified'] ?? 0 );
		$total                = (int) ( $cohort['total'] ?? 0 );
		return array(
			'days'     => $days,
			'contexts' => $mix,
			'measures' => array(
				'requests'     => $count( 'verification_requested' ),
				'otp'          => $otp,
				'attempted'    => $attempt,
				'acceptance'   => $accepted_denominator ? round( 100 * (int) $cohort_mail['accepted'] / $accepted_denominator, 1 ) : null,
				'success'      => $total ? round( 100 * $success / $total, 1 ) : null,
				'average'      => $success ? round( (float) $cohort['seconds'], 1 ) : null,
				'resend'       => $otp ? round( 100 * $count( 'otp_resend' ) / $otp, 1 ) : null,
				'failed'       => $count( 'verification_failed' ),
				'blocked'      => $count( 'request_denied' ),
				'registration' => $count( 'registration_blocked' ),
				'checkout'     => $count( 'checkout_blocked' ),
				'suspicious'   => $count( 'suspicious_request' ) + $count( 'replay_attempt' ) + $count( 'session_mismatch' ),
				'delivered'    => $count( 'mail_delivered' ) > 0 ? $count( 'mail_delivered' ) : null,
			),
		);
	}

	private function state_sql( string $alias ): string {
		$soon = max( 30, min( 900, (int) ( get_option( 'zeg_control', array() )['expiring_soon'] ?? 120 ) ) );
		$s    = "$alias.";
		return "CASE WHEN {$s}revoked=1 THEN 'revoked' WHEN {$s}cancelled=1 THEN 'cancelled' WHEN {$s}verified_at IS NOT NULL THEN 'verified' WHEN {$s}lock_until>UTC_TIMESTAMP() THEN 'locked' WHEN COALESCE({$s}challenge_expires_at,{$s}expires_at)<=UTC_TIMESTAMP() THEN 'expired' WHEN COALESCE({$s}challenge_expires_at,{$s}expires_at)<=DATE_ADD(UTC_TIMESTAMP(),INTERVAL $soon SECOND) THEN 'expiring' ELSE 'pending' END";
	}

	private function search( array $input, string $field ): string {
		$value = $input['search'] ?? '';
		if ( ! is_string( $value ) || strlen( $value ) > 254 ) {
			throw new InvalidArgumentException( 'Invalid search.' );
		}
		if ( '' === trim( $value ) ) {
			return '';
		}
		$hash = $this->crypto->digest( 'email', Email::normalize( $value ) );
		$this->audit->record(
			'recipient_accessed',
			$this->actor(),
			array(
				'recipient_hash' => $hash,
				'reason'         => 'manual',
			)
		);
		return $this->connection->db->prepare( " AND $field=%s", $hash );
	}

	private function filter( array $input, string $field, array $choices, string $column ): string {
		$value = $input[ $field ] ?? '';
		return in_array( $value, $choices, true ) ? $this->connection->db->prepare( " AND $column=%s", $value ) : '';
	}

	public function grid( string $kind, array $input, int $size = 50 ): array {
		$c                   = $this->connection;
		$db                  = $c->db;
		$r                   = $c->table( 'recipients' );
		$a                   = $c->table( 'audit' );
		$d                   = $c->table( 'deliveries' );
		$f                   = $c->table( 'flows' );
		$n                   = $c->table( 'audit_counts' );
		$offset              = ( max( 1, min( 200, (int) ( $input['page'] ?? 1 ) ) ) - 1 ) * $size;
		$base                = 'monitor' === $kind ? 'f' : 'x';
		$purpose             = $this->filter( $input, 'purpose', array( 'checkout', 'registration', 'test' ), "$base.purpose" );
		$search              = $this->search( $input, 'monitor' === $kind ? 'f.email_hash' : 'x.recipient_hash' );
		list( $start, $end ) = $this->period( $input );
		$range               = $db->prepare( " AND $base.created_at >= %s AND $base.created_at < %s", $this->timestamp( $start ), $this->timestamp( $end ) );
		if ( 'monitor' === $kind ) {
			$state     = $this->filter( $input, 'state', self::STATES, 'q.state' );
			$mail      = $this->filter( $input, 'delivery', self::DELIVERY, 'q.delivery' );
			$id        = $input['id'] ?? '';
			$id_filter = is_string( $id ) && preg_match( '/^[a-f0-9]{64}$/D', $id ) ? $db->prepare( ' AND f.id=%s', $id ) : '';
			$sql       = 'SELECT q.* FROM (SELECT f.id,r.masked AS recipient,f.purpose,
				CASE WHEN (' . $this->state_sql( 'f' ) . ") IN ('pending','expiring') AND x.status IN ('failed','uncertain','bounced') THEN 'failed' ELSE (" . $this->state_sql( 'f' ) . ") END AS state,x.status AS delivery,
				COALESCE((SELECT k.created_at FROM `$a` k WHERE k.flow_id=f.id AND k.event='otp_generated' AND k.generation=f.generation ORDER BY k.id DESC LIMIT 1), f.created_at) AS generated_at,
				(SELECT k.created_at FROM `$a` k WHERE k.flow_id=f.id AND k.event='mail_accepted' ORDER BY k.id LIMIT 1) AS first_sent,
				(SELECT k.created_at FROM `$a` k WHERE k.flow_id=f.id AND k.event='mail_accepted' ORDER BY k.id DESC LIMIT 1) AS last_sent,
				COALESCE(f.challenge_expires_at,f.expires_at) AS expires_at,COALESCE(f.verified_at,(SELECT k.created_at FROM `$a` k WHERE k.flow_id=f.id AND k.event='verification_passed' ORDER BY k.id LIMIT 1)) AS verified_at,
				f.associated_user AS user_id,f.associated_order AS order_id,f.resends,f.failed_attempts,f.lock_until,
				(SELECT COALESCE(SUM(t.attempts),0) FROM `" . $c->table( 'challenges' ) . "` t WHERE t.flow_id=f.id) AS attempts,
				(SELECT k.request_hash FROM `$a` k WHERE k.flow_id=f.id ORDER BY k.id LIMIT 1) AS request_seed,f.created_at
				FROM `$f` f LEFT JOIN `$r` r ON r.lookup_hash=f.email_hash LEFT JOIN `$d` x ON x.id=(SELECT l.id FROM `$d` l WHERE l.flow_id=f.id ORDER BY l.id DESC LIMIT 1)
				WHERE 1=1 $range $purpose $search $id_filter) q WHERE 1=1 $state $mail ORDER BY q.created_at DESC,q.id DESC";
		} elseif ( 'email' === $kind ) {
			$status = $this->filter( $input, 'delivery', self::DELIVERY, 'x.status' );
			$sql    = "SELECT x.id,x.status,x.reason,x.created_at,x.updated_at,x.message_id AS correlation_id,x.flow_id,x.generation,x.purpose,x.template_key,x.subject_kind,r.masked AS recipient FROM `$d` x LEFT JOIN `$r` r ON r.lookup_hash=x.recipient_hash WHERE 1=1 $range $purpose $search $status ORDER BY x.id DESC";
		} else {
			$level = $this->filter( $input, 'severity', self::SEVERITY, 'x.severity' );
			$event = $this->filter( $input, 'event', Logger::events(), 'x.event' );
			$sql   = "SELECT x.id,x.event,x.severity,x.reason,x.created_at,x.correlation_id,x.flow_id,x.generation,x.purpose,x.actor_type,x.user_id,r.masked AS recipient,COALESCE(n.hits,1) AS occurrences FROM `$a` x LEFT JOIN `$n` n ON n.event_id=x.id LEFT JOIN `$r` r ON r.lookup_hash=x.recipient_hash WHERE 1=1 $range $purpose $search $level $event ORDER BY x.id DESC";
		}
		$rows = $c->rows( $db->prepare( "$sql LIMIT %d OFFSET %d", $size + 1, $offset ) );
		$more = count( $rows ) > $size;
		if ( $more ) {
			array_pop( $rows );
		}
		$privacy = ( new Configuration() )->control();
		foreach ( $rows as &$row ) {
			if ( $privacy['show_request_reference'] && isset( $row['request_seed'] ) ) {
				$row['request_id'] = substr( $this->crypto->digest( 'admin-request-reference', $row['id'] . '|' . $row['request_seed'] ), 0, 12 );
			}
			unset( $row['request_seed'] );
			if ( 'hidden' === $privacy['recipient_display'] ) {
				$row['recipient'] = null;
			}
		}
		return array(
			'rows' => $rows,
			'more' => $more,
			'now'  => time(),
		);
	}

	public function timeline( string $id, int $page ): array {
		$c    = $this->connection;
		$a    = $c->table( 'audit' );
		$d    = $c->table( 'deliveries' );
		$t    = $c->table( 'challenges' );
		$n    = $c->table( 'audit_counts' );
		$rows = $c->rows(
			$c->db->prepare(
				"SELECT * FROM (
			SELECT a.created_at AS timestamp,'event' AS kind,a.event AS status,a.reason,a.generation,a.correlation_id,COALESCE(n.hits,1) AS count,a.id AS sort_id FROM `$a` a LEFT JOIN `$n` n ON n.event_id=a.id WHERE a.flow_id=%s
			UNION ALL SELECT d.created_at,'delivery',d.status,d.reason,d.generation,d.message_id,1,d.id FROM `$d` d WHERE d.flow_id=%s
			UNION ALL SELECT COALESCE(a.created_at,t.expires_at),'generation',CASE t.consumed WHEN 0 THEN 'issued' WHEN 2 THEN 'pending' ELSE 'closed' END,'',t.generation,'',t.attempts,t.generation FROM `$t` t LEFT JOIN `$a` a ON a.id=(SELECT k.id FROM `$a` k WHERE k.flow_id=t.flow_id AND k.generation=t.generation AND k.event='otp_generated' ORDER BY k.id LIMIT 1) WHERE t.flow_id=%s
		) stream ORDER BY timestamp,kind,sort_id LIMIT 101 OFFSET %d",
				$id,
				$id,
				$id,
				( max( 1, min( 200, $page ) ) - 1 ) * 100
			)
		);
		$more = count( $rows ) > 100;
		return array(
			'rows' => array_slice( $rows, 0, 100 ),
			'more' => $more,
		);
	}
}

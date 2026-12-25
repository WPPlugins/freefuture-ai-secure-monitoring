<?php
/** Opt-in, deduplicated email summaries. Never includes log payloads or account names. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

add_action( 'iguardian_activity_checked', __NAMESPACE__ . '\\activity_notify_summary', 10, 0 );
add_action( 'iguardian_activity_urgent', __NAMESPACE__ . '\\activity_queue_urgent', 10, 0 );
add_action( 'iguardian_activity_urgent_delivery', __NAMESPACE__ . '\\activity_deliver_urgent' );
add_action( 'shutdown', __NAMESPACE__ . '\\activity_spawn_urgent', 99 );
add_action( 'admin_init', __NAMESPACE__ . '\\activity_retry_urgent_queue' );
add_action( 'iguardian_activity_checked', __NAMESPACE__ . '\\activity_retry_urgent_queue', 5 );
add_action( 'iguardian_recover_wp_notifications', __NAMESPACE__ . '\\activity_retry_urgent_queue' );
// The ordinary "checked" hook deliberately waits until the historical cursor
// catches up. Current alerts and monitoring failures must not wait for it.
add_action( 'iguardian_recover_wp_notifications', __NAMESPACE__ . '\\activity_monitor_notice', 10, 0 );
add_action( 'admin_init', __NAMESPACE__ . '\\activity_admin_health_check', 8 );

/**
 * Capture a threshold crossing without waiting for the current minute to close.
 * The worker still creates the canonical case from complete buckets. Keep a
 * bounded snapshot plus the last sign-in warning while cron is pending.
 */
function activity_queue_login_peak( \IGuardian\ActivityStore $store, int $now, bool $success = false ): void {
	try {
		if ( ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
		$peak = $store->meta( 'live_login_peak' );
		if ( is_array( $peak ) && (int) ( $peak['at'] ?? 0 ) > $now - 300 ) {
			// A success after the snapshot must not disappear behind the daily summary.
			if ( $success && empty( $peak['login_success'] ) && empty( $peak['success_after'] ) ) {
				$peak['success_after'] = $now;
				$store->setMeta( 'live_login_peak', $peak );
				activity_queue_urgent();
			}
			return;
		}
		$end = intdiv( $now, 60 ) * 60 + 60;
		$counts = $store->windowCounts( $end - 300, $end );
		if ( $counts['login_failed'] < \IGuardian\ActivityAnalyzer::LOGIN_BURST ) { return; }
		$context = array();
		if ( function_exists( __NAMESPACE__ . '\\traffic_peak_context' ) ) {
			try { $context = traffic_peak_context( $now ); }
			catch ( \Throwable $ignored ) { /* Keep the alert when the optional context is unavailable. */ }
		}
		$current = array(
			'traffic' => $context,
			'at' => $now, 'window_start' => $end - 300,
			'login_failed' => $counts['login_failed'], 'login_success' => $counts['login_success'],
		);
		// Cron can run less frequently than the peak interval. Carry one
		// priority snapshot across routine peaks, never a recursive history.
		$previous = $peak['priority_peak'] ?? null;
		if ( is_array( $peak ) && activity_peak_success( $peak ) ) {
			unset( $peak['priority_peak'] );
			$previous = $peak;
		}
		if ( ! activity_peak_success( $current ) && is_array( $previous ) && ( $previous['at'] ?? 0 ) >= $now - DAY_IN_SECONDS ) {
			$current['priority_peak'] = $previous;
		}
		$store->setMeta( 'live_login_peak', $current );
		activity_queue_urgent();
	} catch ( \Throwable $error ) {
		// The underlying counters are durable. A later pass will still see them.
		activity_mark_failure( 'analysis' );
	}
}

function activity_peak_success( array $data ): bool {
	return ! empty( $data['login_success'] ) || ! empty( $data['traffic']['success'] ) || ! empty( $data['success_after'] );
}

/** Queue an immediate background attempt; never call SMTP from an authentication hook. */
function activity_queue_urgent( int $when = 0 ): void {
	if ( ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
	$when = max( time(), $when );
	$existing = wp_next_scheduled( 'iguardian_activity_urgent_delivery' );
	if ( ! $existing ) { wp_schedule_single_event( $when, 'iguardian_activity_urgent_delivery' ); }
	// A concurrent request may have scheduled it; the saved job is authoritative.
	if ( ! wp_next_scheduled( 'iguardian_activity_urgent_delivery' ) ) {
		update_option( 'iguardian_urgent_notification_health', array( 'pending' => true, 'last_error' => time() ), false );
		return;
	}
	if ( get_option( 'iguardian_urgent_notification_health', array() ) ) {
		delete_option( 'iguardian_urgent_notification_health' );
	}
	if ( $when <= time() ) { $GLOBALS['iguardian_spawn_urgent'] = true; }
}

function activity_retry_urgent_queue(): void {
	$health = get_option( 'iguardian_urgent_notification_health', array() );
	if ( is_array( $health ) && ! empty( $health['pending'] ) ) { activity_queue_urgent(); }
}

function activity_spawn_urgent(): void {
	if ( empty( $GLOBALS['iguardian_spawn_urgent'] ) ) { return; }
	unset( $GLOBALS['iguardian_spawn_urgent'] );
	if ( function_exists( 'spawn_cron' ) && ! ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ) && ! ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
		try { spawn_cron(); }
		catch ( \Throwable $error ) { update_option( 'iguardian_urgent_notification_health', array( 'pending' => true, 'last_error' => time() ), false ); }
	}
}

function activity_deliver_urgent(): void { activity_notify_summary( true ); }

function activity_email_mode(): string {
	$settings = get_option( 'iguardian_activity_email_alerts', array() );
	if ( ! is_array( $settings ) || true !== ( $settings['enabled'] ?? false ) ) { return 'quiet'; }
	// Older installs opted into email but had no explicit choice of type.
	return in_array( $settings['mode'] ?? '', array( 'quiet', 'critical', 'summary' ), true ) ? $settings['mode'] : 'critical';
}

function activity_email_enabled(): bool { return 'quiet' !== activity_email_mode(); }
function activity_email_summary_enabled(): bool { return 'summary' === activity_email_mode(); }


function activity_worker_notices( array $current = array() ): void {
	try {
		if ( ! activity_enabled() || ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
		$status = activity_status();
		activity_monitor_notice( $status );
		if ( ! empty( $status['ready'] ) && ! empty( $status['backlog_windows'] ) ) {
			activity_notify_summary( false, true, $current );
		}
	} catch ( \Throwable $error ) {
		// An unavailable notifier must never prevent other cron callbacks.
	}
}

/** A stopped scheduler cannot check itself. Also check on an administrator visit. */
function activity_admin_health_check(): void {
	$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
	if ( 'GET' === $method && current_user_can( 'manage_options' ) && ! wp_doing_ajax() ) {
		activity_monitor_notice();
	}
}

/** No raw log data, credentials or identities enter the message. */
function activity_send_notice( string $recipient, string $subject, string $message ): bool {
	$previous_internal = $GLOBALS['iguardian_activity_internal_mail'] ?? false;
	$GLOBALS['iguardian_activity_internal_mail'] = true;
	try {
		$message .= "\n\nFreeFuture AI Secure Monitoring " . PLUGIN_VERSION;
		return (bool) wp_mail( $recipient, $subject, $message );
	}
	catch ( \Throwable $error ) { return false; }
	finally { $GLOBALS['iguardian_activity_internal_mail'] = $previous_internal; }
}

function activity_notice_link(): string {
	return add_query_arg( 'page', 'i-guardian', admin_url( 'tools.php' ) ) . '#ig-activity';
}

/**
 * Independent of SQLite, including the lock and cooldown. If the private store
 * is inaccessible the administrator must still be able to receive this alert.
 */
function activity_monitor_notice( ?array $status = null ): void {
	$lock = 'iguardian_monitor_health_lock';
	$option = 'iguardian_monitor_health_mail';
	$owner = false;
	try {
		if ( ! activity_enabled() || ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
		$now = time();
		$status = $status ?? activity_status();
		$issues = array();
		if ( empty( $status['ready'] ) ) {
			$issues['storage'] = __( 'The private archive is unavailable. Check storage access and disk space before restarting monitoring.', 'freefuture-ai-secure-monitoring' );
		}
		if ( ! empty( $status['last_gap_at'] ) && $status['last_gap_at'] >= $now - DAY_IN_SECONDS && $status['lost_events'] > 0 ) {
			/* translators: %d: cumulative minimum number of events lost. */
			$issues['loss'] = sprintf( __( 'A recent gap was detected. At least %d events have been lost since setup. Review server logs for missing activity.', 'freefuture-ai-secure-monitoring' ), $status['lost_events'] );
		}
		if ( ( $status['last_error_at'] ?? 0 ) > $now - 1800 ) {
			if ( in_array( $status['last_error_code'], array( 'write', 'buffer', 'storage' ), true ) ) {
				$issues['write'] = __( 'Some activity could not be saved. Check free space, write permissions and concurrent access to the private archive.', 'freefuture-ai-secure-monitoring' );
			} elseif ( in_array( $status['last_error_code'], array( 'analysis', 'snapshot' ), true ) ) {
				$issues['analysis'] = __( 'A check was incomplete. Review the monitoring status and retry the check from the dashboard.', 'freefuture-ai-secure-monitoring' );
			}
		}
		if ( empty( $status['next_check'] ) || $status['next_check'] < $now - 1200
			|| ( $status['ready'] && max( $status['last_analysis'], $status['resumed_at'] ) < $now - 1200 ) ) {
			$issues['schedule'] = __( 'Scheduled checks are missing or late. Verify that WP-Cron runs at least every five minutes.', 'freefuture-ai-secure-monitoring' );
		}
		if ( ! empty( $status['stalled_since'] ) && $status['stalled_since'] <= $now - 1200 ) {
			$issues['stalled'] = __( 'The history queue is not getting shorter. Check the scheduled task frequency and server load.', 'freefuture-ai-secure-monitoring' );
		} elseif ( ( $status['backlog_windows'] ?? 0 ) >= 6 ) {
			/* translators: %d: minutes in completed intervals waiting for analysis. */
			$issues['backlog'] = sprintf( __( 'History awaiting analysis spans %d minutes. Current event collection and historical analysis run separately.', 'freefuture-ai-secure-monitoring' ), 5 * $status['backlog_windows'] );
		}
		if ( ! $issues ) {
			$prior = get_option( $option, array() );
			$legacy = ! isset( $prior['accepted_issues'] ) && ! empty( $prior['accepted_at'] );
			if ( ! $legacy && empty( $prior['accepted_issues'] ) && empty( $prior['critical_since'] ) ) { return; }
		}
		$until = (int) get_option( $lock, 0 );
		if ( $until > $now ) { return; }
		if ( $until ) { delete_option( $lock ); }
		$owner = add_option( $lock, $now + 120, '', false );
		if ( ! $owner ) { return; }
		// Read inside the lock. A recovered issue cannot make the remaining
		// issues new, but a further gap must be visible even on the same day.
		$recipient = notification_recipient();
		$recipient_hash = hash( 'sha256', $recipient );
		$state = get_option( $option, array() );
		$state = is_array( $state ) ? $state : array();
		$critical_only = ! activity_email_summary_enabled();
		if ( $critical_only ) {
			// These conditions indicate real coverage loss rather than a transient diagnostic.
			$issues = array_intersect_key( $issues, array_fill_keys( array( 'storage', 'loss', 'schedule', 'stalled' ), true ) );
			$since = is_array( $state['critical_since'] ?? null ) ? $state['critical_since'] : array();
			$next_since = array();
			foreach ( $issues as $key => $unused ) {
				$accepted_before = ( $state['recipient_hash'] ?? '' ) === $recipient_hash && isset( $state['accepted_issues'][$key] );
				$prior_time = $accepted_before ? min( $now - 600, (int) ( $state['confirmed_at'] ?? 0 ) ) : $now;
				$next_since[$key] = is_int( $since[$key] ?? null ) && $since[$key] <= $now ? $since[$key] : $prior_time;
			}
			if ( $next_since !== $since ) { $state['critical_since'] = $next_since; update_option( $option, $state, false ); }
			foreach ( $issues as $key => $unused ) { if ( $next_since[$key] > $now - 600 ) { unset( $issues[$key] ); } }
		}
		$signature = hash( 'sha256', $recipient . ':' . implode( ',', array_keys( $issues ) ) );
		$markers = array_fill_keys( array_keys( $issues ), 1 );
		if ( isset( $issues['loss'] ) ) {
			$markers['loss'] = $critical_only ? 'ongoing' : (int) $status['last_gap_at'] . ':' . (int) $status['lost_events'];
		}
		if ( isset( $issues['schedule'] ) ) {
			$markers['schedule'] = empty( $status['next_check'] ) ? 'missing' : 'late';
		}
		$known = ( $state['recipient_hash'] ?? '' ) === $recipient_hash && is_array( $state['accepted_issues'] ?? null )
			? $state['accepted_issues'] : array();
		$active = array_intersect_key( $known, $markers );
		if ( $critical_only && isset( $active['loss'] ) ) { $active['loss'] = 'ongoing'; }
		$legacy = ! isset( $state['accepted_issues'] ) && ! empty( $state['accepted_at'] );
		$old_signature = $state['signature'] ?? '';
		if ( $legacy && ( $old_signature === $signature
				|| ( array_keys( $issues ) === array( 'loss' ) && $old_signature === hash( 'sha256', $recipient . ':loss,write' ) ) )
			&& (int) $state['accepted_at'] > (int) ( $status['last_gap_at'] ?? 0 ) ) {
			// Adopt a matching, previously accepted 0.9.1 notice on upgrade.
			$active = $markers;
			$state['recipient_hash'] = $recipient_hash;
			$state['confirmed_at'] = $state['accepted_at'];
		}
		if ( $legacy || $active !== ( $state['accepted_issues'] ?? array() ) ) {
			$state['accepted_issues'] = $active;
			update_option( $option, $state, false );
		}
		if ( ! $issues || (int) ( $state['attempted_at'] ?? 0 ) > $now - 900
			|| ( ! array_diff_assoc( $markers, $active ) && ( $critical_only || (int) ( $state['confirmed_at'] ?? 0 ) > $now - DAY_IN_SECONDS ) ) ) {
			return;
		}
		$state['signature'] = $signature;
		$state['attempted_at'] = $now;
		$state['accepted_at'] = 0;
		if ( ! update_option( $option, $state, false ) ) { return; }
		$message = home_url( '/' ) . "\n\n" . implode( "\n\n", $issues ) . "\n\n" . activity_notice_link();
		$accepted = activity_send_notice( $recipient, __( 'FreeFuture AI Secure Monitoring: monitoring needs attention', 'freefuture-ai-secure-monitoring' ), $message );
		if ( $accepted ) {
			$state['accepted_at'] = $now;
			$state['confirmed_at'] = $now;
			$state['recipient_hash'] = $recipient_hash;
			$state['accepted_issues'] = $markers;
		}
		update_option( $option, $state, false );
	} catch ( \Throwable $error ) {
		// Delivery remains best effort even if the host cannot read its options.
	} finally {
		if ( $owner && (int) get_option( $lock ) === $now + 120 ) { delete_option( $lock ); }
	}
}

/** Only explicitly selected counters, never incident text, account IDs or source hashes. */
function activity_mail_fact( array $case ): string {
	$evidence = $case['evidence'];
	$when = (int) ( $evidence['window_end'] ?? $case['last_seen'] );
	$stamp = function_exists( 'wp_date' ) ? wp_date( 'Y-m-d H:i T', $when ) : gmdate( 'Y-m-d H:i T', $when );
	switch ( $case['kind'] ?? '' ) {
		case 'login_live':
		case 'login_burst':
			/* translators: 1: failures, 2: successful sign-ins, 3: time of observation. */
			return sprintf( __( '%1$d failed sign-ins in up to five minutes. Successful sign-ins observed in that interval: %2$d. Checked at %3$s.', 'freefuture-ai-secure-monitoring' ), (int) $evidence['login_failed'], (int) $evidence['login_success'], $stamp );
		case 'login_throttled':
			$channel = 'xmlrpc' === ( $evidence['channel'] ?? '' ) ? 'XML-RPC' : 'wp-login.php';
			/* translators: 1: channel, 2: daily pause count, 3: seconds, 4: time of the last pause. */
			return sprintf( __( '%1$s temporary pauses for this UTC day: %2$d. The latest lasted %3$d seconds and began at %4$s.', 'freefuture-ai-secure-monitoring' ), $channel, (int) ( $case['occurrences'] ?? 1 ), (int) ( $evidence['pause_seconds'] ?? 60 ), $stamp );
		case 'login_distributed':
			if ( isset( $evidence['source_count'], $evidence['login_failed'] ) ) {
				/* translators: 1: failures, 2: approximate sources, 3: time of observation. */
				return sprintf( __( '%1$d failed sign-ins from approximately %2$d sources by %3$s.', 'freefuture-ai-secure-monitoring' ), (int) $evidence['login_failed'], (int) $evidence['source_count'], $stamp );
			}
			return __( 'Repeated sign-in failures were observed from multiple sources.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		case 'mail_anomaly':
		case 'mail_burst':
			/* translators: 1: number of mail requests, 2: end time. */
			return sprintf( __( 'WordPress received %1$d mail requests in five minutes ending at %2$s. Check which plugin requested them.', 'freefuture-ai-secure-monitoring' ), (int) $evidence['mail_attempt'], $stamp );
		case 'account_credential':
			return __( 'A new administrator connection was created without the connection-lock confirmation. Review existing application passwords in the dashboard.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		case 'new_admin':
		case 'admin_inventory_changed':
		case 'privileges_changed':
			return __( 'Account privileges changed. Check whether an administrator authorized the change.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		case 'unsafe_registration':
			return __( 'Review registration settings and the default role for new users.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		case 'https_missing':
			return __( 'Review the HTTPS settings for the WordPress and site addresses.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		case 'suspicious_sequence':
			return __( 'Review recent account changes and the increase in mail requests together.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
		default:
			return __( 'Review the activity details in the dashboard.', 'freefuture-ai-secure-monitoring' ) . ' ' . $stamp;
	}
}

/**
 * Return a bounded episode key and intensity for unusual sign-in activity.
 * Routine observations go into the daily report. Unrecognized evidence,
 * successful sign-ins and priority cases always keep their normal path.
 */
function activity_login_delivery( array $case, array &$state ): array {
	$kind = $case['kind'] ?? '';
	$data = $case['evidence'];
	$normal = array( 'review', 0 );
	$daily = array( 'daily', 0 );
	if ( 'high' === ( $case['severity'] ?? '' ) ) { return $normal; }
	if ( 'login_throttled' === $kind ) {
		$seconds = $data['pause_seconds'] ?? 0;
		if ( ! in_array( $data['channel'] ?? '', array( 'wp_login', 'xmlrpc' ), true ) || 20 !== ( $data['threshold'] ?? 0 ) ) { return $normal; }
		if ( 60 === $seconds ) { return $daily; }
		return in_array( $seconds, array( 300, 900 ), true ) ? array( 'pause_' . $data['channel'], $seconds ) : $normal;
	}
	if ( ! in_array( $kind, array( 'login_live', 'login_burst', 'login_distributed' ), true ) ) { return $normal; }
	$failed = $data['login_failed'] ?? null;
	$traffic = $data['traffic'] ?? array();
	if ( ! is_int( $failed ) || $failed < 20 || 0 !== ( $data['login_success'] ?? null ) || ! empty( $traffic['success'] ) ) {
		return $normal;
	}
	// Escalate a substantial increase even during a continuous episode.
	$level = $failed >= 100 ? 3 : ( $failed >= 30 ? 2 : 1 );
	if ( 'login_distributed' === $kind || ! empty( $traffic['distributed'] ) ) {
		return array( 'distributed', $level );
	}
	if ( $level > 1 ) { return array( 'volume', $level ); }
	if ( 'login_burst' === $kind ) { return $daily; }
	if ( 0 !== ( $traffic['success'] ?? null ) || $failed !== ( $traffic['failed'] ?? null )
		|| ! is_int( $traffic['sources'] ?? null ) || $traffic['sources'] < 1
		|| ! is_array( $traffic['countries'] ?? null ) || ! is_array( $traffic['networks'] ?? null ) ) {
		return array( 'incomplete', 1 );
	}
	if ( $traffic['sources'] > 1 ) { return array( 'multiple', 1 ); }
	if ( $failed !== ( $traffic['xmlrpc'] ?? null ) && $failed !== ( $traffic['login'] ?? null ) ) {
		return array( 'mixed', 1 );
	}
	// The presence of an expected one-minute pause does not change the context.
	$context = hash( 'sha256', wp_json_encode( array(
		$failed === ( $traffic['xmlrpc'] ?? null ), array_keys( $traffic['countries'] ?? array() ),
		array_keys( $traffic['networks'] ?? array() ),
	) ) );
	$changed = isset( $state['login_context'] ) && $state['login_context'] !== $context;
	$state['login_context'] = $context;
	return $changed ? array( 'context', 1 ) : $daily;
}

/** Count new observations, never sum failures from overlapping five-minute windows. */
function activity_daily_add( array &$state, array $case, string $fingerprint, int $now ): bool {
	$id = $case['id'];
	$daily = $state['daily'] ?? array( 'started' => $now, 'seen' => array(), 'count' => 0, 'max' => 0, 'last' => 0, 'pause' => 0 );
	// Keep notification_state below the store's 64 KiB limit even during recovery.
	if ( ! isset( $daily['seen'][ $id ] ) && count( $daily['seen'] ) >= 96 ) { return false; }
	$data = $case['evidence'];
	$daily['seen'][ $id ] = $fingerprint;
	++$daily['count'];
	$daily['max'] = max( $daily['max'], (int) ( $data['login_failed'] ?? $data['threshold'] ?? 0 ) );
	$daily['last'] = max( $daily['last'], (int) ( $data['window_end'] ?? $case['last_seen'] ) );
	$daily['pause'] = max( $daily['pause'], (int) ( $data['pause_seconds'] ?? 0 ) );
	$state['daily'] = $daily;
	return true;
}

/** Run from the existing scheduled worker, including quiet days without new cases. */
function activity_daily_send( $store, array &$state, string $recipient, int $now ): void {
	$daily = $state['daily'] ?? null;
	if ( ! $daily || $daily['started'] > $now - DAY_IN_SECONDS || ( $daily['attempted'] ?? 0 ) > $now - 900 ) { return; }
	$stamp = function_exists( 'wp_date' ) ? wp_date( 'Y-m-d H:i T', $daily['last'] ) : gmdate( 'Y-m-d H:i T', $daily['last'] );
	/* translators: 1: number of grouped updates, 2: highest failure count, 3: most recent observation. */
	$facts = sprintf( __( 'Grouped sign-in updates: %1$d. Highest observed failure count in five minutes: %2$d. Last observation: %3$s.', 'freefuture-ai-secure-monitoring' ), $daily['count'], $daily['max'], $stamp );
	if ( $daily['pause'] ) {
		/* translators: %d: duration of the longest temporary pause in seconds. */
		$facts .= "\n" . sprintf( __( 'Longest temporary protection pause: %d seconds.', 'freefuture-ai-secure-monitoring' ), $daily['pause'] );
	}
	$facts .= "\n\n" . __( 'Intervals can overlap. Review unexpected activity in the dashboard. Priority alerts are sent separately.', 'freefuture-ai-secure-monitoring' );
	$state['daily']['attempted'] = $now;
	$store->setMeta( 'notification_state', $state );
	$ok = activity_send_notice( $recipient, __( 'FreeFuture AI Secure Monitoring: daily sign-in summary', 'freefuture-ai-secure-monitoring' ),
		home_url( '/' ) . "\n\n" . $facts . "\n\n" . activity_notice_link() );
	if ( $ok ) {
		$accepted = $state['accepted_occurrences'] ?? array();
		foreach ( $daily['seen'] as $id => $mark ) { unset( $accepted[ $id ] ); $accepted[ $id ] = $mark; }
		$state['accepted_occurrences'] = array_slice( $accepted, -501, null, true );
		unset( $state['daily'] );
	} else {
		$state['daily']['failed'] = true;
	}
	$store->setMeta( 'notification_state', $state );
}

/** A complete bucket may arrive after another live peak replaced its snapshot. */
function activity_burst_covered( array $window, ?array $peak, array $earlier ): bool {
	if ( ! isset( $window['window_start'], $window['window_end'], $window['login_success'], $window['login_failed'] ) ) {
		return false;
	}
	$known_successes = $peak['login_success'] ?? -1;
	if ( isset( $peak['success_after'] ) && $peak['success_after'] < $window['window_end'] ) { ++$known_successes; }
	if ( $peak && $window['window_start'] <= $peak['at'] && $window['window_end'] > $peak['at']
		&& $window['login_success'] <= $known_successes
		&& $window['login_failed'] <= max( 29, (int) ( $peak['login_failed'] ?? 0 ) ) ) {
		return true;
	}
	if ( 0 === $window['login_success'] && $window['login_failed'] >= 20 && $window['login_failed'] < 30 ) {
		foreach ( $earlier as $at ) {
			if ( $window['window_start'] <= $at && $window['window_end'] > $at ) { return true; }
		}
	}
	return false;
}

function activity_notify_summary( bool $urgent = false, bool $recent_only = false, array $current = array() ): void {
	if ( ( ! activity_enabled() && ! $urgent ) || ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
	$store = null;
	$lease = null;
	try {
		$store = activity_store();
		$lease = $store->acquireLease( time(), 60 );
		if ( ! $lease ) { if ( $urgent ) { activity_queue_urgent( time() + 60 ); } return; }
		$cases = array_values( array_filter( $store->incidents( 'new', 500 ), static fn( array $row ): bool => in_array( $row['severity'], array( 'medium', 'high' ), true ) ) );
		$now = time();
		$enabled = activity_enabled();
		$peak = $enabled ? $store->meta( 'live_login_peak' ) : null;
		// Only override the evidence of a still-open case, and only if a
		// historical replay has displaced this pass's more recent evidence.
		foreach ( $cases as $index => $row ) {
			$fresh = $current[ $row['id'] ] ?? null;
			if ( $fresh && $fresh['kind'] === $row['kind']
				&& $fresh['evidence']['window_end'] > ( $row['evidence']['window_end'] ?? 0 ) ) {
				$cases[ $index ] = $fresh;
			}
		}
		if ( $urgent || $recent_only ) {
			$cases = array_filter( $cases, static function ( array $row ) use ( $urgent, $now, $enabled ): bool {
				$kind = $row['kind'] ?? '';
				// Recovery can overwrite the evidence of a recent daily aggregate
				// with an older observation without moving last_seen backwards.
				$time = (int) ( $row['evidence']['window_end'] ?? $row['last_seen'] );
				if ( ! $urgent ) { return $time >= $now - 1200; }
				if ( 'login_throttled' === $kind ) { return true; }
				if ( ! $enabled || ( isset( $row['evidence']['window_end'] ) && $time < $now - 1200 ) ) { return false; }
				return 'high' === $row['severity'] || 'login_distributed' === $kind
					|| ( 'login_burst' === $kind && ! empty( $row['evidence']['login_success'] ) );
			} );
		}
		$prior = $peak['priority_peak'] ?? null;
		if ( is_array( $peak ) ) { unset( $peak['priority_peak'] ); }
		$valid_peak = is_array( $peak ) && (int) ( $peak['at'] ?? 0 ) >= $now - DAY_IN_SECONDS && $peak['at'] <= $now;
		if ( $valid_peak ) {
			$peak_id = activity_peak_success( $peak ) ? 'priority_peak' : 'peak';
			array_unshift( $cases, array( 'kind' => 'login_live', 'id' => $peak_id, 'last_seen' => $peak['at'], 'evidence' => $peak ) );
			if ( 'peak' === $peak_id && is_array( $prior ) && ( $prior['at'] ?? 0 ) >= $now - DAY_IN_SECONDS && $prior['at'] < $peak['at'] ) {
				array_unshift( $cases, array( 'kind' => 'login_live', 'id' => 'priority_peak', 'last_seen' => $prior['at'], 'evidence' => $prior ) );
			}
		}
		if ( function_exists( __NAMESPACE__ . '\\account_guard_critical_case' ) && ( $credential_case = account_guard_critical_case( $now ) ) ) { array_unshift( $cases, $credential_case ); }
		$recipient = notification_recipient();
		$state = $store->meta( 'notification_state' );
		$state = is_array( $state ) ? $state : array();
		$before = $state;
		$recipient_hash = hash( 'sha256', $recipient );
		if ( ( $state['recipient_hash'] ?? '' ) !== $recipient_hash ) {
			$state = array( 'recipient_hash' => $recipient_hash );
		}
		$critical_only = ! activity_email_summary_enabled();
		if ( $critical_only ) { unset( $state['daily'] ); }
		$accepted_occurrences = is_array( $state['accepted_occurrences'] ?? null ) ? $state['accepted_occurrences'] : array();
		$episodes = array();
		$priority_count = 0;
		$login_context = array_intersect_key( $state, array( 'login_context' => true ) );
		$observed_success = false;
		$earlier = array();
		if ( ( $state['recipient_hash'] ?? '' ) === $recipient_hash && is_array( $state['xmlrpc_peaks'] ?? null ) ) {
			foreach ( $state['xmlrpc_peaks'] as $at ) {
				if ( is_int( $at ) && $at > $now - 3600 && $at <= $now ) { $earlier[] = $at; }
			}
		}
		$pending = array();
		$high = array();
		$live = array();
		$other = array();
		$login_count = 0;
		foreach ( $cases as $case ) {
			$kind = $case['kind'] ?? '';
			if ( 'login_burst' === $kind && 'medium' === $case['severity']
				&& activity_burst_covered( $case['evidence'], $valid_peak ? $peak : null, $earlier ) ) {
				continue;
			}
			// A late window may add an occurrence while the latest evidence stays unchanged.
			// Human decisions change the version, not the observation count.
			$occurrence = hash( 'sha256', $case['last_seen'] . ':' . (int) ( $case['occurrences'] ?? 1 ) . ':' . wp_json_encode( $case['evidence'] ) );
			$data = $case['evidence'];
			$login = 0 === strpos( $kind, 'login_' );
			$success = $login && activity_peak_success( $data );
			$critical = 'high' === ( $case['severity'] ?? '' ) || $success;
			if ( $critical_only && ( ! $critical || ( 'login_throttled' === $kind && ! $success ) || ( 'login_live' !== $kind && isset( $accepted_occurrences[ $case['id'] ] ) ) || ( $success && ( $state['critical_login_at'] ?? 0 ) > $now - 3600 ) ) ) { continue; }
			if ( ( $accepted_occurrences[ $case['id'] ] ?? '' ) === $occurrence
				|| ( ! $critical && ( $state['daily']['seen'][ $case['id'] ] ?? '' ) === $occurrence ) ) { continue; }
			$observed_success = $observed_success || $success;
			if ( $enabled && $login && ! $critical ) {
				list( $channel, $level ) = activity_login_delivery( $case, $login_context );
				$defer = 'daily' === $channel;
				if ( $level ) {
					$previous = $state['episodes'][ $channel ] ?? array();
					$defer = ( $previous['last'] ?? 0 ) > $now - 3600 && $level <= ( $previous['level'] ?? 0 );
					if ( $defer ) {
						$state['episodes'][ $channel ]['last'] = $now;
					} else {
						$episodes[ $channel ] = array( 'last' => $now, 'level' => max( $level, $episodes[ $channel ]['level'] ?? 0 ) );
					}
				}
				if ( $defer && activity_daily_add( $state, $case, $occurrence, $now ) ) {
					if ( 'login_live' === $kind && isset( $login_context['login_context'] ) ) { $state['login_context'] = $login_context['login_context']; }
					continue;
				}
			}
			if ( $critical ) {
				++$priority_count;
				// Highlight the mail without changing the saved incident or its workflow.
				$case['severity'] = 'high';
			}
			$pending[ $case['id'] ] = $occurrence;
			// Keep newest-first order within each priority, including during history recovery.
			if ( 'login_live' === $kind ) {
				$live[] = $case;
			} elseif ( $critical ) {
				$high[] = $case;
			} else {
				$other[] = $case;
			}
			if ( 0 === strpos( $kind, 'login_' ) ) { ++$login_count; }
		}
		if ( $valid_peak && ! in_array( $peak['at'], $earlier, true ) && $peak['at'] > $now - 3600 ) {
			$earlier[] = $peak['at'];
			$earlier = array_slice( $earlier, -12 );
		}
		$state['xmlrpc_peaks'] = $earlier;
		unset( $state['xmlrpc_profile'] );
		if ( $state !== $before ) { $store->setMeta( 'notification_state', $state ); }
		if ( ! $pending ) {
			if ( ! $urgent && ! $critical_only ) { activity_daily_send( $store, $state, $recipient, $now ); }
			return;
		}
		// Lower priority reports never reserve the urgent delivery slot.
		$cooldown_key = $priority_count ? 'urgent_attempted_at' : ( $urgent || $episodes ? 'episode_attempted_at' : 'attempted_at' );
		$cooldown = 'attempted_at' === $cooldown_key ? 15 * MINUTE_IN_SECONDS : 5 * MINUTE_IN_SECONDS;
		$next_attempt = (int) ( $state[ $cooldown_key ] ?? 0 ) + $cooldown;
		if ( $next_attempt > time() ) {
			if ( $urgent ) { activity_queue_urgent( $next_attempt ); }
			if ( ! $urgent && ! $critical_only ) { activity_daily_send( $store, $state, $recipient, $now ); }
			return;
		}

		$total = count( $pending );
		// Reserve one slot for a live peak, which replaces its overlapping window.
		$limit = 8;
		$priority = array_slice( $high, 0, $limit - count( $live ) );
		$shown = array_slice( array_merge( $priority, $live, $other ), 0, $limit );
		$facts = array();
		$latest_login = 0;
		foreach ( $shown as $case ) {
			$prefix = 'high' === ( $case['severity'] ?? '' ) ? __( 'High priority', 'freefuture-ai-secure-monitoring' ) . ' · ' : '';
			$facts[] = $prefix . activity_mail_fact( $case );
			if ( 0 === strpos( $case['kind'] ?? '', 'login_' ) ) {
				$latest_login = max( $latest_login, (int) ( $case['evidence']['window_end'] ?? $case['last_seen'] ) );
			}
		}
		/* translators: 1: new or updated signals, 2: high priority signals. */
		$heading = sprintf( __( 'New or updated signals · %1$d. High priority · %2$d.', 'freefuture-ai-secure-monitoring' ), $total, $priority_count );
		if ( count( $shown ) < $total ) {
			/* translators: 1: signals shown in this email, 2: total signals in this summary. */
			$heading .= "\n" . sprintf( __( 'This email shows %1$d of %2$d signals. Open the dashboard for the complete list.', 'freefuture-ai-secure-monitoring' ), count( $shown ), $total );
		}
		$heading .= "\n" . __( 'Check the timestamps. Some observations may come from recovered history.', 'freefuture-ai-secure-monitoring' );

		// Reserve the cooldown before transport. A slow or failed sender cannot cause a retry storm.
		$state['attempted_at'] = time();
		$state[ $cooldown_key ] = time();
		$state['status'] = 'pending';
		$store->setMeta( 'notification_state', $state );
		$subject = __( 'FreeFuture AI Secure Monitoring: activity to review', 'freefuture-ai-secure-monitoring' );
		if ( $priority_count ) {
			$subject = __( 'FreeFuture AI Secure Monitoring: check now', 'freefuture-ai-secure-monitoring' );
			if ( $observed_success ) {
				array_unshift( $facts, __( 'A successful sign-in was observed during or shortly after repeated failures. Check recent sessions and account changes. These events may involve different users.', 'freefuture-ai-secure-monitoring' ) );
			}
		} elseif ( $login_count === $total ) {
			$subject = __( 'FreeFuture AI Secure Monitoring: repeated sign-in failures', 'freefuture-ai-secure-monitoring' );
		}
		if ( $latest_login ) {
			$context = $valid_peak && isset( $pending[ $peak_id ] ) && ! empty( $peak['traffic'] ) ? $peak['traffic'] : null;
			if ( $enabled && ( $context || $latest_login >= $now - 60 ) && function_exists( __NAMESPACE__ . '\\traffic_mail_summary' ) ) {
				try {
					$summary = traffic_mail_summary( $context ? (int) $peak['at'] : $now, $context );
					if ( '' !== $summary ) { $facts[] = $summary; }
				} catch ( \Throwable $ignored ) {
					// Optional context cannot suppress a verified local alert.
				}
			}
			$facts[] = __( 'Check whether the attempts were expected. Review sign-in protection and any XML-RPC access before changing restrictions.', 'freefuture-ai-secure-monitoring' );
		}
		$message = home_url( '/' ) . "\n\n" . $heading . "\n\n" . implode( "\n\n", $facts ) . "\n\n"
			. __( 'These signals alone do not establish that someone gained access. Open the dashboard to review all details.', 'freefuture-ai-secure-monitoring' ) . "\n" . activity_notice_link();
		$accepted = activity_send_notice( $recipient, $subject, $message );
		$state['status'] = $accepted ? 'accepted' : 'failed';
		if ( $accepted ) {
			foreach ( $pending as $id => $occurrence ) {
				unset( $accepted_occurrences[ $id ], $state['daily']['seen'][ $id ] );
				$accepted_occurrences[ $id ] = $occurrence;
			}
			$state['accepted_occurrences'] = array_slice( $accepted_occurrences, -501, null, true );
			$state['recipient_hash'] = $recipient_hash;
			$state['accepted_at'] = time();
			if ( $critical_only && $observed_success ) { $state['critical_login_at'] = time(); }
			foreach ( $episodes as $key => $episode ) { $state['episodes'][ $key ] = $episode; }
			if ( isset( $login_context['login_context'] ) ) { $state['login_context'] = $login_context['login_context']; }
		}
		$store->setMeta( 'notification_state', $state );
		if ( ! $urgent && $accepted && ! $critical_only ) { activity_daily_send( $store, $state, $recipient, $now ); }
		if ( $urgent && ! $accepted ) { activity_queue_urgent( time() + 5 * MINUTE_IN_SECONDS ); }
	} catch ( \Throwable $error ) {
		// A notification problem must not change login, mail or export permissions.
		do_action( 'iguardian_activity_notification_error' );
		if ( $urgent ) { try { activity_queue_urgent( time() + 5 * MINUTE_IN_SECONDS ); } catch ( \Throwable $ignored ) {} }
	} finally {
		if ( $store && $lease ) { try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) {} }
	}
}

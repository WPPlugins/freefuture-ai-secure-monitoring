<?php
/**
 * Optional, local activity observation. Hooks never authorize or block an action.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

use IGuardian\ActivityAnalyzer;
use IGuardian\ActivityStore;
use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

const ACTIVITY_HOOK            = 'iguardian_activity_worker';
const ACTIVITY_SETTINGS_OPTION = 'iguardian_activity_settings';
const ACTIVITY_HEALTH_OPTION   = 'iguardian_activity_health';
const ACTIVITY_GAP_REASONS     = array( 'busy', 'readonly', 'full', 'buffer', 'discarded', 'other' );
const ACTIVITY_BUFFER_LIMIT    = 100;
const ACTIVITY_ADMIN_LIMIT     = 100;
const ACTIVITY_COUNT_LIMIT     = 1000000;
const ACTIVITY_SENSITIVE_CAPS  = array( 'manage_options', 'promote_users', 'edit_users', 'delete_users', 'create_users', 'install_plugins', 'activate_plugins', 'edit_plugins', 'update_core', 'unfiltered_html', 'edit_theme_options' );

add_filter( 'cron_schedules', __NAMESPACE__ . '\\activity_cron_schedules' );
add_action( ACTIVITY_HOOK, __NAMESPACE__ . '\\activity_run_worker' );
add_action( 'admin_init', __NAMESPACE__ . '\\activity_ensure_schedule' );
add_action( 'wp_login', __NAMESPACE__ . '\\activity_login_success', 10, 2 );
// Do not even pass the attempted username, email or error object to this callback.
add_action( 'wp_login_failed', __NAMESPACE__ . '\\activity_login_failed', 10, 0 );
add_action( 'user_register', __NAMESPACE__ . '\\activity_user_registered', 10, 1 );
add_action( 'set_user_role', __NAMESPACE__ . '\\activity_privileges_changed', 10, 1 );
add_action( 'add_user_role', __NAMESPACE__ . '\\activity_privileges_changed', 10, 1 );
add_action( 'remove_user_role', __NAMESPACE__ . '\\activity_privileges_changed', 10, 1 );
// The value argument is deliberately omitted: it may contain arbitrary user data.
add_action( 'added_user_meta', __NAMESPACE__ . '\\activity_user_meta_changed', 10, 3 );
add_action( 'updated_user_meta', __NAMESPACE__ . '\\activity_user_meta_changed', 10, 3 );
add_action( 'deleted_user_meta', __NAMESPACE__ . '\\activity_user_meta_changed', 10, 3 );
add_filter( 'wp_mail', __NAMESPACE__ . '\\activity_mail_attempt', PHP_INT_MAX, 1 );
add_action( 'shutdown', __NAMESPACE__ . '\\activity_flush', 5 );

/** Malformed settings are not an implicit opt-in to new data collection. */
function activity_enabled(): bool {
	try {
		$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
		return ! is_multisite() && is_array( $settings ) && true === ( $settings['enabled'] ?? false );
	} catch ( Throwable $error ) {
		return false;
	}
}

/** The archive path is validated for every open, including cron and CLI. */
function activity_store(): ActivityStore {
	return ActivityStore::open( private_database_path(), (int) get_current_blog_id() );
}

/** A single recurring task, not one scheduled task per observed event. */
function activity_cron_schedules( array $schedules ): array {
	$schedules['iguardian_five_minutes'] = array(
		'interval' => 300,
		'display'  => __( 'Every five minutes (FreeFuture AI Secure Monitoring)', 'freefuture-ai-secure-monitoring' ),
	);
	return $schedules;
}

function activity_ensure_schedule(): bool {
	try {
		$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
		if ( is_multisite() || ( ! activity_enabled() && ( ! is_array( $settings ) || (int) ( $settings['started_at'] ?? 0 ) <= 0 ) ) ) {
			return false;
		}
		if ( wp_next_scheduled( ACTIVITY_HOOK ) ) {
			return true;
		}
		return true === wp_schedule_event( time() + 300, 'iguardian_five_minutes', ACTIVITY_HOOK, array(), true );
	} catch ( Throwable $error ) {
		activity_mark_failure( 'schedule' );
		return false;
	}
}

/**
 * Explicit administrator action calls this after its capability, POST and nonce checks.
 * Existing snapshots/history are preserved when observation is resumed.
 *
 * @return array{ready:bool,code:string}
 */
function activity_enable(): array {
	try {
		if ( is_multisite() ) {
			return array( 'ready' => false, 'code' => 'unsupported' );
		}
		$store = ActivityStore::initialize( private_database_path(), (int) get_current_blog_id() );
		$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
		$started = is_array( $settings ) && is_int( $settings['started_at'] ?? null ) && $settings['started_at'] > 0 ? $settings['started_at'] : time();
		$resumed = is_array( $settings ) && true === ( $settings['enabled'] ?? false ) ? (int) ( $settings['resumed_at'] ?? $started ) : time();
		$value = array( 'enabled' => true, 'started_at' => $started, 'resumed_at' => max( $started, $resumed ) );
		update_option( ACTIVITY_SETTINGS_OPTION, $value, false );
		if ( get_option( ACTIVITY_SETTINGS_OPTION ) !== $value ) {
			return array( 'ready' => false, 'code' => 'settings' );
		}
		if ( ! activity_ensure_schedule() ) {
			activity_mark_failure( 'schedule' );
			return array( 'ready' => false, 'code' => 'schedule' );
		}
		// An explicit first check gives useful recommendations immediately. Ordinary
		// visitor requests only collect a bounded batch and never run this analysis.
		activity_run_worker();
		$status = activity_status();
		// Retained history may need several bounded passes after resuming. Start
		// collection while that backlog stays visible; every other fault still fails setup.
		$blocking_reasons = array_diff( $status['reasons'], array( 'analysis_backlog' ) );
		$ready = $status['ready'] && ! $blocking_reasons && $status['last_analysis'] > 0;
		$code = $status['backlog_windows'] > 0 ? 'catching_up' : 'enabled';
		return array( 'ready' => $ready, 'code' => $ready ? $code : 'analysis' );
	} catch ( Throwable $error ) {
		activity_mark_failure( 'storage' );
		return array( 'ready' => false, 'code' => 'storage' );
	}
}

/** SQLite primary result codes occupy the low byte, including for extended errors. */
function activity_write_gap_reason( Throwable $error ): string {
	$code = $error instanceof \PDOException ? ( $error->errorInfo[1] ?? null ) : null;
	if ( ! is_int( $code ) || $code <= 0 ) { return 'other'; }
	$reasons = array( 5 => 'busy', 6 => 'busy', 8 => 'readonly', 13 => 'full' );
	return $reasons[ $code & 255 ] ?? 'other';
}

/** Bounded diagnostic state contains no hook payload, exception or server path. */
function activity_mark_failure( string $code, int $lost = 0, string $reason = 'other' ): void {
	if ( ! in_array( $code, array( 'storage', 'write', 'buffer', 'snapshot', 'schedule', 'analysis', 'settings' ), true ) ) {
		$code = 'analysis';
	}
	$now = time();
	$GLOBALS['iguardian_activity_request_failure'] = $code;
	try {
		$before = get_option( ACTIVITY_HEALTH_OPTION, array() );
		$before = is_array( $before ) ? $before : array();
		$count = is_int( $before['lost_events'] ?? null ) ? $before['lost_events'] : 0;
		$value = array(
			'code' => $code,
			'last_error_at' => $now,
			// Best effort lower bound: simultaneous failed requests can overwrite a
			// diagnostic update. It must never be described as a complete loss count.
			'lost_events' => min( PHP_INT_MAX - ACTIVITY_COUNT_LIMIT, max( 0, $count ) + min( ACTIVITY_COUNT_LIMIT, max( 0, $lost ) ) ),
			'last_gap_at' => $lost > 0 ? $now : (int) ( $before['last_gap_at'] ?? 0 ),
		);
		if ( $lost > 0 ) {
			$reason = 'buffer' === $code ? 'buffer' : $reason;
			$value['last_gap_reason'] = in_array( $reason, ACTIVITY_GAP_REASONS, true ) ? $reason : 'other';
		} elseif ( in_array( $before['last_gap_reason'] ?? null, ACTIVITY_GAP_REASONS, true ) ) {
			$value['last_gap_reason'] = $before['last_gap_reason'];
		}
		if ( $value !== $before ) {
			update_option( ACTIVITY_HEALTH_OPTION, $value, false );
		}
	} catch ( Throwable $ignored ) {
		// Failure of observation must not fail a login, account change or email.
	}
}

/** Return only local numeric identity and a hash of a bounded privilege description. */
function activity_user_state( int $id ): array {
	$user = $id > 0 ? get_userdata( $id ) : false;
	if ( ! $user ) {
		return array( 'user_id' => max( 0, $id ), 'is_admin' => false, 'fingerprint' => hash( 'sha256', 'missing' ), 'complete' => true );
	}
	$roles = is_array( $user->roles ?? null ) ? $user->roles : array();
	$complete = count( $roles ) <= 32;
	$roles = array_slice( $roles, 0, 32 );
	$bounded = array();
	foreach ( $roles as $role ) {
		if ( ! is_string( $role ) || strlen( $role ) > 100 ) {
			$complete = false;
			continue;
		}
		$bounded[] = $role;
	}
	sort( $bounded, SORT_STRING );
	$caps = array();
	foreach ( ACTIVITY_SENSITIVE_CAPS as $cap ) {
		$caps[ $cap ] = (bool) user_can( $user, $cap );
	}
	return array(
		'user_id' => $id,
		'is_admin' => $caps['manage_options'],
		'fingerprint' => hash( 'sha256', json_encode( array( $bounded, $caps ), JSON_THROW_ON_ERROR ) ),
		'complete' => $complete,
	);
}

/** Per-request memory only. High-volume events are folded before touching SQLite. */
function &activity_buffer(): array {
	if ( ! isset( $GLOBALS['iguardian_activity_buffer'] ) || ! is_array( $GLOBALS['iguardian_activity_buffer'] ) ) {
		$GLOBALS['iguardian_activity_buffer'] = array();
	}
	return $GLOBALS['iguardian_activity_buffer'];
}

/** Defer overload diagnostics as well as events; a burst never writes per item. */
function activity_note_failure( string $code, int $lost = 0 ): void {
	$before = $GLOBALS['iguardian_activity_pending_failure'] ?? array();
	$before = is_array( $before ) ? $before : array();
	$GLOBALS['iguardian_activity_pending_failure'] = array(
		'code' => $code,
		'lost' => min( ACTIVITY_COUNT_LIMIT, max( 0, (int) ( $before['lost'] ?? 0 ) ) + max( 0, $lost ) ),
	);
}

function activity_queue( string $type, int $user_id = 0, int $actor_id = 0 ): void {
	if ( ! activity_enabled() ) {
		return;
	}
	try {
		$now = time();
		$buffer =& activity_buffer();
		$aggregate = in_array( $type, array( 'login_failed', 'mail_attempt' ), true );
		if ( ! in_array( $type, array( 'login_success', 'login_failed', 'mail_attempt', 'user_registered', 'privileges_changed' ), true ) ) {
			return;
		}
		if ( $aggregate ) {
			$user_id = 0;
			$actor_id = 0;
			$key = $type . ':' . intdiv( $now, 60 );
		} else {
			if ( $user_id <= 0 ) {
				return;
			}
			$key = $type . ':' . $user_id;
		}
		if ( 'privileges_changed' === $type && isset( $buffer['user_registered:' . $user_id] ) ) {
			return;
		}
		if ( 'user_registered' === $type ) {
			unset( $buffer['privileges_changed:' . $user_id] );
		}
		if ( isset( $buffer[ $key ] ) ) {
			if ( $aggregate || 'login_success' === $type ) {
				if ( $buffer[ $key ]['count'] >= ACTIVITY_COUNT_LIMIT ) {
					activity_note_failure( 'buffer', 1 );
					return;
				}
				++$buffer[ $key ]['count'];
			}
			if ( in_array( $type, array( 'privileges_changed', 'user_registered' ), true ) ) {
				$buffer[ $key ]['at'] = $now;
				if ( $buffer[ $key ]['actor_id'] !== max( 0, $actor_id ) ) {
					$buffer[ $key ]['actor_id'] = 0;
				}
			}
			// Metadata/role hooks for one change are deliberately deduplicated.
			return;
		}
		if ( count( $buffer ) >= ACTIVITY_BUFFER_LIMIT ) {
			// Retain a sensitive event in preference to repeated successful logins.
			if ( in_array( $type, array( 'privileges_changed', 'user_registered' ), true ) ) {
				foreach ( $buffer as $old_key => $row ) {
					if ( 'login_success' === $row['type'] ) {
						unset( $buffer[ $old_key ] );
						activity_note_failure( 'buffer', $row['count'] );
						break;
					}
				}
			}
			if ( count( $buffer ) >= ACTIVITY_BUFFER_LIMIT ) {
				activity_note_failure( 'buffer', 1 );
				return;
			}
		}
		$state = 'login_success' === $type ? activity_user_state( $user_id ) : null;
		$buffer[ $key ] = array( 'type' => $type, 'at' => $now, 'user_id' => $user_id, 'actor_id' => max( 0, $actor_id ), 'is_admin' => $state['is_admin'] ?? false, 'fingerprint' => $state['fingerprint'] ?? hash( 'sha256', $type ), 'count' => 1 );
	} catch ( Throwable $error ) {
		activity_note_failure( 'buffer', 1 );
	}
}

function activity_login_success( $login, $user ): void {
	if ( is_object( $user ) && isset( $user->ID ) ) {
		$id = (int) $user->ID;
		activity_queue( 'login_success', $id, $id );
	}
}

function activity_login_failed(): void {
	activity_queue( 'login_failed' );
}

function activity_user_registered( $user_id ): void {
	if ( activity_enabled() && is_numeric( $user_id ) ) {
		activity_queue( 'user_registered', (int) $user_id, (int) get_current_user_id() );
	}
}

function activity_privileges_changed( $user_id ): void {
	if ( activity_enabled() && is_numeric( $user_id ) ) {
		activity_queue( 'privileges_changed', (int) $user_id, (int) get_current_user_id() );
	}
}

/** The metadata key is compared in memory; the metadata value is never received. */
function activity_user_meta_changed( $meta_id, $user_id, $key ): void {
	global $wpdb;
	if ( activity_enabled() && is_string( $key ) && $key === $wpdb->get_blog_prefix() . 'capabilities' ) {
		activity_privileges_changed( $user_id );
	}
}

/** Count attempts only; preserve every original argument and short-circuit behavior. */
function activity_mail_attempt( $args ) {
	if ( empty( $GLOBALS['iguardian_activity_internal_mail'] ) ) {
		activity_queue( 'mail_attempt' );
	}
	return $args;
}

/** At most one bounded batch per request, with a short SQLite lock timeout. */
function activity_flush(): void {
	$buffer =& activity_buffer();
	$pending = $buffer;
	$buffer = array();
	$failure = $GLOBALS['iguardian_activity_pending_failure'] ?? array();
	unset( $GLOBALS['iguardian_activity_pending_failure'] );
	if ( ! activity_enabled() ) {
		return;
	}
	if ( is_array( $failure ) && isset( $failure['code'] ) ) {
		activity_mark_failure( $failure['code'], (int) ( $failure['lost'] ?? 0 ) );
	}
	if ( ! $pending ) {
		return;
	}
	$units = array_sum( array_column( $pending, 'count' ) );
	$sensitive = false;
	$archive_write = false;
	try {
		foreach ( $pending as &$event ) {
			if ( $event['user_id'] > 0 && 'login_success' !== $event['type'] ) {
				$state = activity_user_state( $event['user_id'] );
				$event['is_admin'] = $state['is_admin'];
				$event['fingerprint'] = $state['fingerprint'];
				if ( ! $state['complete'] ) {
					activity_mark_failure( 'snapshot' );
				}
			}
			if ( $event['is_admin'] && in_array( $event['type'], array( 'user_registered', 'privileges_changed' ), true ) ) {
				$sensitive = true;
			}
		}
		unset( $event );
		$archive_write = true;
		$store = activity_store();
		$result = $store->appendBatch( array_values( $pending ), time() );
		if ( (int) $result['dropped'] > 0 ) {
			// A discard can be due to age or capacity, not necessarily a failed write.
			activity_mark_failure( 'write', (int) $result['dropped'], 'discarded' );
		}
	} catch ( Throwable $error ) {
		$reason = $archive_write ? activity_write_gap_reason( $error ) : 'other';
		activity_mark_failure( 'write', (int) min( ACTIVITY_COUNT_LIMIT, $units ), $reason );
		return;
	}
	// A threshold crossing queues work only after the aggregate was committed.
	// Keep mail delivery, network calls and user inventory off the login path.
	$types = array_column( $pending, 'type' );
	$success = in_array( 'login_success', $types, true );
	if ( (int) $result['accepted'] > 0 && ( $success || in_array( 'login_failed', $types, true ) )
		&& function_exists( __NAMESPACE__ . '\\activity_queue_login_peak' ) ) {
		activity_queue_login_peak( $store, time(), $success );
	}
	// Privilege changes can create their local case before the next cron run.
	if ( $sensitive && (int) $result['accepted'] > 0 ) {
		activity_check_urgent( $store, time() );
	}
}

/**
 * Create a bounded local administrative case after its event was committed.
 * The separate urgent hook only requests delivery; no SMTP, AI or full inventory
 * runs here. The existing worker is the fallback for incomplete urgent analysis.
 */
function activity_check_urgent( ActivityStore $store, int $now ): void {
	if ( ! empty( $GLOBALS['iguardian_activity_urgent_running'] ) || ! activity_enabled() ) {
		return;
	}
	$GLOBALS['iguardian_activity_urgent_running'] = true;
	try {
		activity_ensure_schedule();
		$events = $store->recentEvents( max( 0, $now - 900 ), 1000, $now + 1 );
		if ( count( $events ) >= 1000 ) {
			activity_mark_failure( 'analysis' );
			activity_freeze_baseline( $store, 'analysis_limit', $now );
		}
		$end = intdiv( $now, 60 ) * 60;
		$signals = ActivityAnalyzer::analyze( array(
			'now' => $now, 'window_start' => max( 0, $end - 300 ), 'window_end' => $end,
			'counts' => array(), 'events' => $events, 'baseline' => null,
			'snapshot_before' => null, 'snapshot_after' => null,
		) );
		$changed = false;
		$processed = 0;
		// The analyzer returns events chronologically. Prioritize the newest
		// committed changes if old high-priority cases fill this request's budget.
		foreach ( array_reverse( $signals ) as $signal ) {
			if ( 'high' !== $signal['severity'] || ! in_array( $signal['kind'], array( 'new_admin', 'privileges_changed' ), true ) ) {
				continue;
			}
			if ( ++$processed > ACTIVITY_BUFFER_LIMIT ) {
				activity_mark_failure( 'analysis' );
				activity_freeze_baseline( $store, 'analysis_limit', $now );
				break;
			}
			$saved = $store->upsertIncident( $signal, $now );
			if ( ! empty( $saved['new'] ) || ! empty( $saved['changed'] ) ) {
				$changed = true;
			}
			if ( in_array( $saved['status'], array( 'new', 'planned' ), true ) || ! empty( $saved['changed'] ) ) {
				activity_freeze_baseline( $store, $signal['kind'], $now );
			}
		}
		if ( $changed ) {
			do_action( 'iguardian_activity_urgent' );
		}
	} catch ( Throwable $error ) {
		// Saved observations remain available for the worker. They are not lost
		// merely because case creation or an urgent listener failed afterwards.
		activity_mark_failure( 'analysis' );
	} finally {
		unset( $GLOBALS['iguardian_activity_urgent_running'] );
	}
}

/**
 * Bounded configuration picture, not a malware scan or proof that users are trusted.
 * Capability queries cover persisted roles/caps, not arbitrary runtime filters.
 */
function activity_snapshot(): array {
	$query = get_users( array( 'capability' => 'manage_options', 'number' => ACTIVITY_ADMIN_LIMIT + 1, 'fields' => 'ID', 'orderby' => 'ID', 'order' => 'ASC', 'count_total' => false ) );
	if ( ! is_array( $query ) ) {
		throw new RuntimeException( 'The local account inventory is unavailable.' );
	}
	$complete = count( $query ) <= ACTIVITY_ADMIN_LIMIT;
	$admins = array();
	foreach ( array_slice( $query, 0, ACTIVITY_ADMIN_LIMIT ) as $raw_id ) {
		$id = (int) $raw_id;
		$state = activity_user_state( $id );
		if ( $state['is_admin'] ) {
			$admins[ (string) $id ] = $state['fingerprint'];
		}
		$complete = $complete && $state['complete'];
	}
	ksort( $admins, SORT_NUMERIC );
	$role_name = get_option( 'default_role', 'subscriber' );
	$role = is_string( $role_name ) && strlen( $role_name ) <= 100 ? get_role( $role_name ) : null;
	$default_privileged = false;
	if ( $role ) {
		foreach ( ACTIVITY_SENSITIVE_CAPS as $cap ) {
			$default_privileged = $default_privileged || ! empty( $role->capabilities[ $cap ] );
		}
	}
	// site_url() rewrites the scheme for the current request, including HTTP in
	// CLI cron. Core checks the configured URLs without probing the network.
	$https_configured = wp_is_using_https();
	$snapshot = array(
		'captured_at' => time(),
		'admin_ids' => array_map( 'intval', array_keys( $admins ) ),
		'admins' => $admins,
		'complete' => $complete,
		'https' => $https_configured,
		'registration_open' => (bool) get_option( 'users_can_register', false ),
		'default_role_privileged' => $default_privileged,
		'wp_version' => substr( (string) get_bloginfo( 'version' ), 0, 40 ),
		'php_version' => PHP_VERSION,
	);
	$hashable = $snapshot;
	unset( $hashable['captured_at'] );
	$snapshot['snapshot_hash'] = hash( 'sha256', json_encode( $hashable, JSON_THROW_ON_ERROR ) );
	return $snapshot;
}

/** Freeze candidate learning without modifying the already approved reference. */
function activity_freeze_baseline( ActivityStore $store, string $reason, int $now ): void {
	if ( true !== $store->meta( 'baseline_frozen' ) ) {
		$store->setMeta( 'baseline_frozen', true );
		$store->setMeta( 'baseline_frozen_at', $now );
		$store->setMeta( 'baseline_frozen_reason', $reason );
	}
}

/** Persist deduplicated suggestions only. No recommendation is executed here. */
function activity_store_signals( ActivityStore $store, array $signals, int $now, ?array &$current = null ): bool {
	$clean = true;
	foreach ( $signals as $signal ) {
		$saved = $store->upsertIncident( $signal, $now );
		// The same daily case can be touched again by an older window in this
		// pass. Keep just the current, already saved volume signals in memory.
		if ( null !== $current && isset( $signal['evidence']['window_end'] ) && 'new' === $saved['status'] && $saved['changed'] ) {
			$current[ $saved['id'] ] = $saved;
		}
		if ( in_array( $signal['kind'], array( 'new_admin', 'privileges_changed', 'login_burst', 'mail_burst', 'mail_anomaly', 'suspicious_sequence', 'admin_inventory_changed', 'unsafe_registration' ), true ) ) {
			$clean = false;
			if ( in_array( $saved['status'], array( 'new', 'planned' ), true ) || ! empty( $saved['changed'] ) ) {
				activity_freeze_baseline( $store, $signal['kind'], $now );
			}
		}
	}
	return $clean;
}

/** Protect reads already in flight from a late collector commit before cursor advance. */
function activity_mark_analysis_range( ActivityStore $store, int $end ): void {
	$high_water = $store->meta( 'analysis_inflight_until' );
	if ( ! is_int( $high_water ) || $high_water < $end ) {
		$store->setMeta( 'analysis_inflight_until', $end );
	}
}

/** Give the single aggregate alert snapshot the same retention as minute counters. */
function activity_cleanup( ActivityStore $store, int $now ): void {
	$store->cleanup( $now );
	$peak = $store->meta( 'live_login_peak' );
	if ( is_array( $peak ) && (int) ( $peak['at'] ?? 0 ) < $now - 30 * 86400 ) {
		$store->setMeta( 'live_login_peak', null );
	}
}

/**
 * Analyze current state first. Keep interactive passes at twelve windows and let
 * a background worker catch up four times as fast within the same time budget.
 * The cursor, not merely a successful worker timestamp, proves backlog progress.
 */
function activity_run_worker(): void {
	if ( ! activity_enabled() ) {
		// Pausing observation does not pause retention. Do not inspect users,
		// collect events, evaluate rules or notify while this switch is off.
		$maintenance_store = null;
		$maintenance_lease = null;
		try {
			$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
			if ( ! is_multisite() && is_array( $settings ) && (int) ( $settings['started_at'] ?? 0 ) > 0 ) {
				$maintenance_store = activity_store();
				$maintenance_lease = $maintenance_store->acquireLease( time(), 60 );
				if ( is_string( $maintenance_lease ) ) {
					activity_cleanup( $maintenance_store, time() );
				}
			}
		} catch ( Throwable $ignored ) {
			// Retained history remains unavailable until storage can be read again.
		} finally {
			if ( $maintenance_store instanceof ActivityStore && is_string( $maintenance_lease ) ) {
				try {
					$maintenance_store->releaseLease( $maintenance_lease );
				} catch ( Throwable $ignored ) {
					// The lease expires; a paused collector does not notify or mutate users.
				}
			}
		}
		return;
	}
	$started_clock = hrtime( true );
	$store = null;
	$lease = null;
	$completed = false;
	$current = array();
	$background = function_exists( 'wp_doing_cron' ) && wp_doing_cron();
	try {
		activity_flush();
		$store = activity_store();
		$now = time();
		$lease = $store->acquireLease( $now, 120 );
		if ( null === $lease ) {
			return;
		}
		// A long-running request can flush an older minute after it was analyzed.
		// Claim its dirty marker atomically; later concurrent markers stay queued.
		$store->rewindLateAnalysis();
		$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
		$started = max( 1, (int) ( $settings['started_at'] ?? $now ) );
		$resumed = max( $started, (int) ( $settings['resumed_at'] ?? $started ) );
		$learning_resumed = max( $resumed, (int) ( $store->meta( 'baseline_resume_at' ) ?? 0 ) );
		$before = $store->meta( 'last_snapshot' );
		$before = is_array( $before ) ? $before : null;
		$snapshot = activity_snapshot();
		if ( null === $store->meta( 'initial_snapshot' ) ) {
			$store->setMeta( 'initial_snapshot', $snapshot );
		}
		if ( ! $snapshot['complete'] ) {
			activity_mark_failure( 'snapshot' );
			activity_freeze_baseline( $store, 'snapshot', $now );
		}
		$health = get_option( ACTIVITY_HEALTH_OPTION, array() );
		$health = is_array( $health ) ? $health : array();
		$last_analysis = (int) ( $store->meta( 'last_analysis' ) ?? 0 );
		$recent_gap = (int) ( $health['last_gap_at'] ?? 0 ) >= max( $started, $last_analysis );
		if ( $recent_gap ) {
			activity_freeze_baseline( $store, 'collection_gap', $now );
		}
		$profile = $store->baseline();
		$end = intdiv( $now, 60 ) * 60;
		activity_mark_analysis_range( $store, $end );
		$events = $store->recentEvents( max( 0, $now - 900 ), 1000, $now + 1 );
		$events_complete = count( $events ) < 1000;
		if ( ! $events_complete ) {
			activity_mark_failure( 'analysis' );
			activity_freeze_baseline( $store, 'analysis_limit', $now );
		}
		$signals = ActivityAnalyzer::analyze( array(
			'now' => $now, 'window_start' => max( 0, $end - 300 ), 'window_end' => $end,
			'counts' => $store->windowCounts( max( 0, $end - 300 ), $end ),
			'events' => $events, 'baseline' => $profile,
			'snapshot_before' => $before, 'snapshot_after' => $snapshot,
		) );
		activity_store_signals( $store, $signals, $now, $current );
		$store->setMeta( 'last_snapshot', $snapshot );

		$target = intdiv( $now, 300 ) * 300;
		$raw_cursor = $store->meta( 'analysis_window' );
		$cursor = is_int( $raw_cursor ) && $raw_cursor >= 0 && 0 === $raw_cursor % 300 ? $raw_cursor : intdiv( $started, 300 ) * 300;
		$oldest = intdiv( max( 0, $now - 30 * 86400 ), 300 ) * 300;
		if ( $cursor < $oldest || $cursor > $target ) {
			$cursor = min( $target, max( $oldest, intdiv( $started, 300 ) * 300 ) );
			activity_mark_failure( 'analysis' );
			activity_freeze_baseline( $store, 'analysis_gap', $now );
		}
		$processed = 0;
		$limit = $background ? 48 : 12;
		while ( $cursor + 300 <= $target && $processed < $limit && ( hrtime( true ) - $started_clock ) < 2000000000 ) {
			$window_end = $cursor + 300;
			activity_mark_analysis_range( $store, $window_end );
			$counts = $store->windowCounts( $cursor, $window_end );
			$window_events = $store->recentEvents( max( 0, $window_end - 900 ), 1000, $window_end );
			$window_complete = count( $window_events ) < 1000 && $cursor >= $now - 7 * 86400;
			$historic_profile = is_array( $profile ) && (int) ( $profile['approved_at'] ?? 0 ) <= $window_end ? $profile : null;
			$window_signals = ActivityAnalyzer::analyze( array(
				'now' => $window_end, 'window_start' => $cursor, 'window_end' => $window_end,
				'counts' => $counts, 'events' => $window_events, 'baseline' => $historic_profile,
				'snapshot_before' => null, 'snapshot_after' => null,
			) );
			$clean = activity_store_signals( $store, $window_signals, $now );
			$eligible = $clean && $window_complete && $snapshot['complete'] && ! $recent_gap
				&& $cursor >= $learning_resumed && $last_analysis >= $cursor - 1200
				&& true !== $store->meta( 'baseline_frozen' );
			$store->sampleWindow( $cursor, $counts, $eligible );
			$cursor = $window_end;
			$store->setMeta( 'analysis_window', $cursor );
			++$processed;
		}
		// A fresh install has no closed window yet, but still needs a truthful cursor.
		if ( null === $raw_cursor || $raw_cursor !== $cursor ) {
			$store->setMeta( 'analysis_window', $cursor );
		}
		activity_cleanup( $store, $now );
		$previous = $store->meta( 'worker_progress' );
		$remaining = max( 0, $target - $cursor );
		$stalled = 0;
		if ( $remaining > 0 && is_array( $previous ) && ( $previous['remaining'] ?? 0 ) > 0
			&& $remaining >= $previous['remaining'] ) {
			// A moving cursor can still be falling behind the volume of new work.
			$stalled = (int) ( $previous['stalled_since'] ?? 0 ) ?: $last_analysis;
		}
		$store->setMeta( 'worker_progress', array(
			'processed' => $processed,
			'remaining' => $remaining,
			'elapsed_ms' => (int) ( ( hrtime( true ) - $started_clock ) / 1000000 ),
			'stalled_since' => $stalled,
		) );
		$store->setMeta( 'last_analysis', $now );
		$completed = $cursor >= $target;
	} catch ( Throwable $error ) {
		activity_mark_failure( 'analysis' );
	} finally {
		if ( $store instanceof ActivityStore && is_string( $lease ) ) {
			try {
				$store->releaseLease( $lease );
			} catch ( Throwable $error ) {
				$completed = false;
				activity_mark_failure( 'analysis' );
			}
		}
	}
	// Notification policy, consent and delivery are separate; this hook only says
	// an entire bounded analysis pass completed and no worker lease remains held.
	if ( $completed ) {
		do_action( 'iguardian_activity_checked' );
	}
	if ( $background && function_exists( __NAMESPACE__ . '\\activity_worker_notices' ) ) {
		activity_worker_notices( $current );
	}
}

/** Local health, with explicit missing-history and delayed-analysis states. */
function activity_status(): array {
	$enabled = activity_enabled();
	$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
	$settings = is_array( $settings ) ? $settings : array();
	$now = time();
	// Keep the last known write failure and loss counter accessible even if
	// SQLite itself cannot be opened. Never copy exception messages or paths.
	$health = get_option( ACTIVITY_HEALTH_OPTION, array() );
	$health = is_array( $health ) ? $health : array();
	$status = array(
		'enabled' => $enabled, 'ready' => false, 'degraded' => false, 'reasons' => array(),
		'started_at' => (int) ( $settings['started_at'] ?? 0 ), 'resumed_at' => (int) ( $settings['resumed_at'] ?? 0 ),
		'last_analysis' => 0, 'last_event' => 0, 'last_collection' => 0,
		'analysis_window' => 0, 'backlog_windows' => 0, 'backlog_seconds' => 0,
		'last_processed' => 0, 'last_duration_ms' => 0, 'stalled_since' => 0,
		'next_check' => $enabled ? (int) wp_next_scheduled( ACTIVITY_HOOK ) : 0,
		'last_gap_at' => (int) ( $health['last_gap_at'] ?? 0 ),
		'last_gap_reason' => in_array( $health['last_gap_reason'] ?? null, ACTIVITY_GAP_REASONS, true ) ? $health['last_gap_reason'] : '',
		'lost_events' => max( 0, (int) ( $health['lost_events'] ?? 0 ) ),
		'last_error_at' => (int) ( $health['last_error_at'] ?? 0 ),
		'last_error_code' => in_array( $health['code'] ?? '', array( 'storage', 'write', 'buffer', 'snapshot', 'schedule', 'analysis', 'settings' ), true ) ? $health['code'] : '',
		'baseline_status' => $enabled ? 'learning' : 'off',
	);
	try {
		$store = activity_store();
		$status['ready'] = true;
		foreach ( array( 'last_analysis', 'last_event', 'last_collection', 'analysis_window' ) as $key ) {
			$raw = $store->meta( $key );
			$status[ $key ] = is_int( $raw ) && $raw >= 0 && $raw <= $now ? $raw : 0;
		}
		$progress = $store->meta( 'worker_progress' );
		$status['last_processed'] = (int) ( $progress['processed'] ?? 0 );
		$status['last_duration_ms'] = (int) ( $progress['elapsed_ms'] ?? 0 );
		$status['stalled_since'] = (int) ( $progress['stalled_since'] ?? 0 );
		$profile = $store->baseline();
		$candidate = $store->baselineCandidate( $now );
		if ( $enabled ) {
			$status['baseline_status'] = true === $store->meta( 'baseline_frozen' ) ? 'frozen' : ( is_array( $profile ) ? 'ready' : ( ! empty( $candidate['ready'] ) ? 'candidate' : 'learning' ) );
			$cursor = $status['analysis_window'];
			$status['backlog_windows'] = $cursor > 0 ? max( 0, intdiv( intdiv( $now, 300 ) * 300 - $cursor, 300 ) ) : 0;
			$dirty = $store->meta( 'dirty_from' );
			if ( null !== $dirty ) {
				$status['backlog_windows'] = max( 1, $status['backlog_windows'], intdiv( $now, 300 ) - intdiv( (int) $dirty, 300 ) );
			}
			$status['backlog_seconds'] = 300 * $status['backlog_windows'];
			if ( ! $status['next_check'] ) {
				$status['reasons'][] = 'schedule_missing';
			}
			if ( 0 === $status['last_analysis'] || $status['last_analysis'] < $now - 1200 ) {
				$status['reasons'][] = 'analysis_delayed';
			}
			// A window can close before the next five-minute worker is due. Allow
			// that single new window one interval plus a one-minute cron tick, only
			// when the previous pass had caught up. Retained backlog and late commits
			// remain incomplete even if a worker updated last_analysis recently.
			$ordinary_pending = 1 === $status['backlog_windows'] && null === $dirty
				&& $status['last_analysis'] > 0 && $now - $status['last_analysis'] <= 360
				&& $cursor >= intdiv( $status['last_analysis'], 300 ) * 300;
			if ( $status['backlog_windows'] > 0 && ! $ordinary_pending ) {
				$status['reasons'][] = 'analysis_backlog';
			}
			$snapshot = $store->meta( 'last_snapshot' );
			if ( ! is_array( $snapshot ) || true !== ( $snapshot['complete'] ?? false ) ) {
				$status['reasons'][] = 'snapshot_incomplete';
			}
			if ( (int) ( $health['last_error_at'] ?? 0 ) >= max( 1, $status['last_analysis'] ) ) {
				$status['reasons'][] = 'collection_error';
			}
			if ( $status['last_gap_at'] > $now - 1800 ) {
				$status['reasons'][] = 'collection_gap';
			}
			$status['degraded'] = (bool) $status['reasons'];
		}
	} catch ( Throwable $error ) {
		$status['ready'] = false;
		$status['baseline_status'] = $enabled ? 'unavailable' : 'off';
		$status['degraded'] = $enabled;
		$status['reasons'][] = 'storage_unavailable';
	}
	return $status;
}

<?php
/** Opt-in, deduplicated email summaries. Never includes log payloads or account names. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

add_action( 'iguardian_activity_checked', __NAMESPACE__ . '\\activity_notify_summary' );
add_action( 'iguardian_activity_urgent', __NAMESPACE__ . '\\activity_queue_urgent', 10, 0 );
add_action( 'iguardian_activity_urgent_delivery', __NAMESPACE__ . '\\activity_deliver_urgent' );
add_action( 'shutdown', __NAMESPACE__ . '\\activity_spawn_urgent', 99 );
add_action( 'admin_init', __NAMESPACE__ . '\\activity_retry_urgent_queue' );
add_action( 'iguardian_activity_checked', __NAMESPACE__ . '\\activity_retry_urgent_queue', 5 );
add_action( 'iguardian_recover_wp_notifications', __NAMESPACE__ . '\\activity_retry_urgent_queue' );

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

function activity_email_enabled(): bool {
	$settings = get_option( 'iguardian_activity_email_alerts', array() );
	return is_array( $settings ) && true === ( $settings['enabled'] ?? false );
}

function activity_notify_summary( bool $urgent = false ): void {
	if ( ( ! activity_enabled() && ! $urgent ) || ! activity_email_enabled() || ! notification_test_confirmed() ) { return; }
	$store = null;
	$lease = null;
	try {
		$store = activity_store();
		$lease = $store->acquireLease( time(), 60 );
		if ( ! $lease ) { if ( $urgent ) { activity_queue_urgent( time() + 60 ); } return; }
		$cases = array_values( array_filter( $store->incidents( 'new', 500 ), static fn( array $row ): bool => in_array( $row['severity'], array( 'medium', 'high' ), true ) ) );
		if ( $urgent ) { $cases = array_values( array_filter( $cases, static fn( array $row ): bool => 'high' === $row['severity'] || 'login_throttled' === ( $row['kind'] ?? '' ) ) ); }
		if ( ! $cases ) { return; }
		$recipient = notification_recipient();
		$state = $store->meta( 'notification_state' );
		$state = is_array( $state ) ? $state : array();
		$recipient_hash = hash( 'sha256', $recipient );
		$accepted_occurrences = ( $state['recipient_hash'] ?? '' ) === $recipient_hash && is_array( $state['accepted_occurrences'] ?? null ) ? $state['accepted_occurrences'] : array();
		$pending = array();
		foreach ( $cases as $case ) {
			// A late window may add an occurrence while the latest evidence stays unchanged.
			// Human decisions change the version, not the observation count.
			$occurrence = hash( 'sha256', $case['last_seen'] . ':' . (int) ( $case['occurrences'] ?? 1 ) . ':' . wp_json_encode( $case['evidence'] ) );
			if ( ( $accepted_occurrences[ $case['id'] ] ?? '' ) !== $occurrence ) { $pending[ $case['id'] ] = $occurrence; }
		}
		if ( ! $pending ) { return; }
		$cooldown_key = $urgent ? 'urgent_attempted_at' : 'attempted_at';
		$cooldown = $urgent ? 5 * MINUTE_IN_SECONDS : 15 * MINUTE_IN_SECONDS;
		$next_attempt = (int) ( $state[ $cooldown_key ] ?? 0 ) + $cooldown;
		if ( $next_attempt > time() ) { if ( $urgent ) { activity_queue_urgent( $next_attempt ); } return; }

		// Reserve the cooldown before transport. A slow or failed sender cannot cause a retry storm.
		$state['attempted_at'] = time();
		if ( $urgent ) { $state['urgent_attempted_at'] = time(); }
		$state['status'] = 'pending';
		$store->setMeta( 'notification_state', $state );
		$url = add_query_arg( 'page', 'i-guardian', admin_url( 'tools.php' ) ) . '#ig-activity';
		$message = sprintf(
			/* translators: 1: number of open cases, 2: public website address, 3: authenticated review page. */
			__( "FreeFuture AI Secure Monitoring has %1\$d activity cases to review on %2\$s.\n\nThese are signals to check, not proof of an attack. Sign in to read the facts and recommended actions:\n%3\$s\n\nNo repair or account change has been performed automatically. Decide in the panel whether to act and who will carry it out.", 'freefuture-ai-secure-monitoring' ),
			count( $pending ), home_url( '/' ), $url
		);
		$previous_internal = $GLOBALS['iguardian_activity_internal_mail'] ?? false;
		$GLOBALS['iguardian_activity_internal_mail'] = true;
		try { $accepted = (bool) wp_mail( $recipient, __( 'FreeFuture AI Secure Monitoring: activity to review', 'freefuture-ai-secure-monitoring' ), $message ); }
		catch ( \Throwable $error ) { $accepted = false; }
		finally { $GLOBALS['iguardian_activity_internal_mail'] = $previous_internal; }
		$state['status'] = $accepted ? 'accepted' : 'failed';
		if ( $accepted ) {
			foreach ( $pending as $id => $occurrence ) { unset( $accepted_occurrences[ $id ] ); $accepted_occurrences[ $id ] = $occurrence; }
			$state['accepted_occurrences'] = array_slice( $accepted_occurrences, -500, null, true );
			$state['recipient_hash'] = $recipient_hash;
			$state['accepted_at'] = time();
		}
		$store->setMeta( 'notification_state', $state );
		if ( $urgent && ! $accepted ) { activity_queue_urgent( time() + 5 * MINUTE_IN_SECONDS ); }
	} catch ( \Throwable $error ) {
		// A notification problem must not change login, mail or export permissions.
		do_action( 'iguardian_activity_notification_error' );
		if ( $urgent ) { try { activity_queue_urgent( time() + 5 * MINUTE_IN_SECONDS ); } catch ( \Throwable $ignored ) {} }
	} finally {
		if ( $store && $lease ) { try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) {} }
	}
}

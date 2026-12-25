<?php
/**
 * Installation and lifecycle of the WordPress adapter.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

const RECOVERY_HOOK = 'iguardian_recover_wp_notifications';

/**
 * Stop activation before WordPress adds the plugin to the active list.
 *
 * @param string $message Translated, plain-text instructions for the administrator.
 */
function activation_error( string $message ): void {
	wp_die(
		esc_html( $message ),
		esc_html__( 'FreeFuture AI Secure Monitoring could not be activated', 'freefuture-ai-secure-monitoring' ),
		array(
			'response'  => 500,
			'back_link' => true,
		)
	);
}

/**
 * Validate the site's capabilities and its private audit storage.
 *
 * @param bool $network_wide Whether activation was requested for a whole network.
 */
function activate( bool $network_wide = false ): void {
	// Plugins activated from wp-admin are loaded after init has already run.
	if ( did_action( 'init' ) ) {
		load_translations();
	}

	check_initial_compatibility();

	if ( $network_wide || is_multisite() ) {
		activation_error( __( 'This release supports single-site WordPress installations only. It requires one private audit database per site.', 'freefuture-ai-secure-monitoring' ) );
	}
	// Storage/hosting failures must leave the setup guide reachable. guard_export()
	// continues to pause exports until open_store() can verify the private archive.
	provision_private_storage();
	ensure_recovery_schedule();
}

/**
 * Also install the recurring job for an update to a plugin that is already active.
 *
 * WordPress does not run the activation hook when it upgrades an active plugin.
 */
function ensure_recovery_schedule(): bool {
	if ( is_multisite() || ! storage_status()['ready'] ) {
		return false;
	}
	if ( wp_next_scheduled( RECOVERY_HOOK ) ) {
		return true;
	}
	$scheduled = wp_schedule_event( time() + 2 * MINUTE_IN_SECONDS, 'hourly', RECOVERY_HOOK, array(), true );
	return true === $scheduled;
}

/**
 * Retry undelivered WordPress notices after a crash or a plugin reactivation.
 */
function recover_notifications(): void {
	try {
		$store        = open_store();
		$actor_prefix = 'wp:' . get_current_blog_id() . ':';
		foreach ( $store->pendingNotificationIds() as $id ) {
			$request = $store->find( $id );
			if ( null !== $request && 0 === strpos( $request['actor'], $actor_prefix ) ) {
				retry_notification( $id );
			}
		}
	} catch ( \Throwable $error ) {
		// Leave the audit queue intact. WP-Cron will try again on its next run.
		return;
	}
}

/**
 * Remove all scheduled callbacks, including retries whose arguments contain IDs.
 */
function deactivate(): void {
	wp_unschedule_hook( 'iguardian_ai_worker' );
	wp_unschedule_hook( 'iguardian_coverage_worker' );
	wp_unschedule_hook( 'iguardian_integrity_worker' );
	delete_option( 'iguardian_account_grant' );
	wp_unschedule_hook( 'iguardian_activity_worker' );
	wp_unschedule_hook( 'iguardian_activity_urgent_delivery' );
	wp_unschedule_hook( RETRY_HOOK );
	wp_unschedule_hook( RECOVERY_HOOK );
}

/**
 * Supply suggested text for the site's Privacy Policy Guide.
 */
function add_privacy_policy_content(): void {
	if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
		return;
	}

	$text = array(
		__( 'When external coverage is separately enabled, the linked site sends a minimal connection signal to FreeFuture approximately every fifteen minutes, using the existing scoped service credential. No activity logs or AI input are sent by this feature. FreeFuture records when the signal was last seen; the site stores the preference and latest acknowledgement. Pausing immediately stops new heartbeat signals and queues a remote pause. If the pause is not acknowledged, use your SicurezzaAI account to pause or revoke the connection. Removing the plugin stops reporting, but does not confirm a remote pause. Scheduled tasks and service availability determine when a signal arrives.', 'freefuture-ai-secure-monitoring' ),
		__( 'If the administrator enables optional AI reports, bounded activity counts, time windows, configuration signals and report-specific account aliases are sent to FreeFuture and OpenAI. Email contents, passwords, IP addresses, names and raw logs are excluded. FreeFuture verifies the licensed site and stores connection credentials as hashes, report results and usage records. OpenAI abuse-monitoring data may be retained for up to thirty days; response storage is disabled but this is not zero retention. The latest report and its minimized input remain in the private local archive until replaced or managed by the site operator. Pausing stops future submissions; a request already accepted may finish. Administrators decide whether and how to act on suggestions.', 'freefuture-ai-secure-monitoring' ),
		__( 'Local monitoring groups sign-in events by hour, channel, country and network for the current hour and 23 preceding hours. A rotating keyed identifier estimates distinct sources across five minute buckets. Old buckets and identifiers expire on collection or scheduled cleanup. Optional Cloudflare headers supply aggregate location without an external lookup. Summary emails can include country and network codes.', 'freefuture-ai-secure-monitoring' ),
		__( 'Optional automatic sign-in protection uses a site-specific keyed hash of the visitor network address, failure counts and timestamps. It stores no clear address, username or password. Source records are removed after one hour of inactivity during bounded cleanup or later scheduled cleanup; at most 11,000 sources are retained. At capacity, expired or single-failure records can be removed sooner. Shared networks can share the temporary pause. Cases and backups follow the activity retention policy. Urgent alerts use the same verified email contact and contain no source address or account details.', 'freefuture-ai-secure-monitoring' ),
		__( 'When local activity observation is enabled, FreeFuture AI Secure Monitoring records supported sign-in events, local account identifiers and privilege fingerprints, administration changes and aggregate counts of failed sign-ins and email sending requests. It does not retain attempted usernames, email contents or recipients, passwords or complete IP addresses. Initial and latest site-administration inventories, a deliberately approved comparison reference, cases and administrator decisions are kept in the private archive. Optional summaries go only to the configured, test-confirmed contact through the site mail system. Local observation alone sends no activity to an AI service. Optional AI analysis has separate activation and a data-transfer notice.', 'freefuture-ai-secure-monitoring' ),
		__( 'Scheduled cleanup removes raw activity older than seven days, counters and comparison samples older than thirty days, and closed cases older than ninety days. Capacity limits may remove older observations sooner. Cleanup continues when observation is paused while the plugin remains active; deactivation or uninstall stops scheduled cleanup. Open cases, initial and latest inventories and an approved reference remain until managed by the site operator. Uninstall preserves the private archive; backups follow the operator’s own retention policy. Personal data tools export only the matching account’s participation and report retained records for review.', 'freefuture-ai-secure-monitoring' ),
		__( 'To protect site exports, FreeFuture AI Secure Monitoring stores a local audit record with the request ID, WordPress account identifier, role, type and scope of operation, reason for review, decision and timestamps. Decisions record the confirming administrator identifier. A site owner can confirm their own request by re-entering their current WordPress password; the plugin verifies it through WordPress without storing it. The audit contains security metadata. WordPress delivers the requested file.', 'freefuture-ai-secure-monitoring' ),
		__( 'The site sends notices with the request identifier, account, reason and a local review link to the configured security contact using WordPress mail. The site’s mail provider processes these messages. The plugin processes the audit locally and sends notices only through the site’s mail system.', 'freefuture-ai-secure-monitoring' ),
		__( 'Approval requests expire after 24 hours. The audit history is retained independently of that expiry. The site operator defines a retention period for the audit and its backups. Removing the plugin preserves this external database for the operator to manage.', 'freefuture-ai-secure-monitoring' ),
		__( 'Optional connection monitoring stores up to 100 recent destination origins, local decisions, approximate counts and timestamps in the WordPress database. It does not store URL paths, queries, bodies, headers, credentials or user identifiers. Origins may identify service providers. Entries inactive for seven days are removed on the next observation, admin visit or scheduled recovery; counts for active entries may span longer periods. Uninstalling removes this inventory and its settings. Database backups follow the site operator’s retention policy.', 'freefuture-ai-secure-monitoring' ),
	);

	$content = '';
	foreach ( $text as $paragraph ) {
		$content .= '<p>' . esc_html( $paragraph ) . '</p>';
	}
	wp_add_privacy_policy_content( 'FreeFuture AI Secure Monitoring', $content );
}

<?php
/**
 * Integrate the private audit log with the WordPress personal data tools.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

use Throwable;
use WP_Error;

defined( 'ABSPATH' ) || exit;

add_filter( 'wp_privacy_personal_data_exporters', __NAMESPACE__ . '\\register_audit_exporter' );
add_filter( 'wp_privacy_personal_data_erasers', __NAMESPACE__ . '\\register_audit_eraser' );

/**
 * Add the audit exporter to confirmed WordPress personal data requests.
 *
 * @param array $exporters Registered personal data exporters.
 */
function register_audit_exporter( array $exporters ): array {
	$exporters['i-guardian'] = array(
		'exporter_friendly_name' => __( 'FreeFuture AI Secure Monitoring security audit', 'freefuture-ai-secure-monitoring' ),
		'callback'               => __NAMESPACE__ . '\\export_account_audit',
	);
	$exporters['i-guardian-activity'] = array(
		'exporter_friendly_name' => __( 'FreeFuture AI Secure Monitoring activity observations', 'freefuture-ai-secure-monitoring' ),
		'callback' => __NAMESPACE__ . '\\export_account_activity',
	);
	return $exporters;
}

/**
 * Report retained audit items during the WordPress personal data erasure.
 *
 * @param array $erasers Registered personal data erasers.
 */
function register_audit_eraser( array $erasers ): array {
	$erasers['i-guardian'] = array(
		'eraser_friendly_name' => __( 'FreeFuture AI Secure Monitoring security audit', 'freefuture-ai-secure-monitoring' ),
		'callback'             => __NAMESPACE__ . '\\report_retained_account_audit',
	);
	$erasers['i-guardian-activity'] = array(
		'eraser_friendly_name' => __( 'FreeFuture AI Secure Monitoring activity observations', 'freefuture-ai-secure-monitoring' ),
		'callback' => __NAMESPACE__ . '\\report_retained_account_activity',
	);
	return $erasers;
}

/**
 * Match the validated email supplied by WordPress to a local audit actor.
 *
 * @param string $email_address Email address in the WordPress privacy request.
 */
function privacy_actor( string $email_address ): string {
	$user = is_email( $email_address ) ? get_user_by( 'email', $email_address ) : false;
	return $user ? 'wp:' . get_current_blog_id() . ':' . $user->ID : '';
}

/**
 * Tell WordPress to stop instead of completing an incomplete export or erasure.
 */
function audit_privacy_error(): WP_Error {
	return new WP_Error(
		'iguardian_privacy_log_unavailable',
		__( 'FreeFuture AI Secure Monitoring could not read the private audit log. Check the database configuration and try again.', 'freefuture-ai-secure-monitoring' )
	);
}

/**
 * Export only this account's participation; keep all other identities and file data private.
 *
 * @param string $email_address Email address in the WordPress privacy request.
 * @param int    $page          One-based page number assigned by WordPress.
 * @return array|WP_Error Items for the requested page, or a recoverable storage error.
 */
function export_account_audit( string $email_address, int $page = 1 ) {
	$actor = privacy_actor( $email_address );
	if ( '' === $actor ) {
		return array(
			'data' => array(),
			'done' => true,
		);
	}
	try {
		$rows = open_store()->auditForAccount( $actor, max( 1, $page ) );
	} catch ( Throwable $error ) {
		return audit_privacy_error();
	}

	$items = array();
	foreach ( $rows as $row ) {
		// Export UTC ISO timestamps directly, preserving the log's time zone and precision.
		$fields = array(
			__( 'Request ID', 'freefuture-ai-secure-monitoring' )            => $row['id'],
			__( 'Your role in this request', 'freefuture-ai-secure-monitoring' ) => $actor === $row['actor'] ? __( 'Requester', 'freefuture-ai-secure-monitoring' ) : __( 'Reviewer', 'freefuture-ai-secure-monitoring' ),
			__( 'Status', 'freefuture-ai-secure-monitoring' )                => $row['status'],
			__( 'Requested at', 'freefuture-ai-secure-monitoring' )          => $row['created_at'],
			__( 'Expires at', 'freefuture-ai-secure-monitoring' )            => $row['expires_at'],
			__( 'Reviewed at', 'freefuture-ai-secure-monitoring' )           => $row['decided_at'],
			__( 'Authorization used at', 'freefuture-ai-secure-monitoring' ) => $row['consumed_at'],
		);
		$data   = array();
		foreach ( $fields as $name => $value ) {
			if ( null !== $value && '' !== $value ) {
				$data[] = array(
					'name'  => $name,
					'value' => $value,
				);
			}
		}
		$items[] = array(
			'group_id'    => 'i-guardian-security-audit',
			'group_label' => __( 'FreeFuture AI Secure Monitoring security audit', 'freefuture-ai-secure-monitoring' ),
			'item_id'     => 'i-guardian-' . $row['id'],
			'data'        => $data,
		);
	}
	return array(
		'data' => $items,
		'done' => count( $rows ) < 50,
	);
}

/**
 * Report retained audit records once, without deleting or anonymizing active authorizations.
 *
 * @param string $email_address Email address in the WordPress privacy request.
 * @return array|WP_Error Erasure summary for the administrator, or a recoverable storage error.
 */
function report_retained_account_audit( string $email_address ) {
	$actor    = privacy_actor( $email_address );
	$retained = false;
	if ( '' !== $actor ) {
		try {
			$retained = ! empty( open_store()->auditForAccount( $actor, 1 ) );
		} catch ( Throwable $error ) {
			return audit_privacy_error();
		}
	}
	return array(
		'items_removed'  => false,
		'items_retained' => $retained,
		'messages'       => $retained ? array( __( 'Security audit records for this account were retained. The site administrator manages their retention and can review the request.', 'freefuture-ai-secure-monitoring' ) ) : array(),
		'done'           => true,
	);
}

/** Export only the matching account's participation, without other identities or case evidence. */
function export_account_activity( string $email_address, int $page = 1 ) {
	$user = is_email( $email_address ) ? get_user_by( 'email', $email_address ) : false;
	if ( ! $user ) { return array( 'data' => array(), 'done' => true ); }
	try {
		$store = activity_store();
		$events = $store->accountEvents( (int) $user->ID, max( 1, $page ) );
		$decisions = $store->accountTransitions( (int) $user->ID, max( 1, $page ) );
		$references = activity_privacy_references( $store, (int) $user->ID, max( 1, $page ) );
	} catch ( Throwable $error ) {
		$settings = get_option( 'iguardian_activity_settings', array() );
		// Existing audit exporter already reports an inaccessible main archive.
		// A never-enabled activity module has no initialized activity schema to export.
		return is_array( $settings ) && ! empty( $settings['started_at'] ) ? audit_privacy_error() : array( 'data' => array(), 'done' => true );
	}
	$items = array();
	foreach ( array( 'event' => $events['items'], 'decision' => $decisions['items'], 'reference' => $references['items'] ) as $category => $rows ) {
		foreach ( $rows as $row ) {
			$data = array(
				array( 'name' => __( 'Observed at (UTC)', 'freefuture-ai-secure-monitoring' ), 'value' => gmdate( 'Y-m-d\TH:i:s\Z', $row['at'] ) ),
				array( 'name' => __( 'Your participation', 'freefuture-ai-secure-monitoring' ), 'value' => $row['participation'] ),
				array( 'name' => __( 'Observation or decision type', 'freefuture-ai-secure-monitoring' ), 'value' => $row['type'] ?? $row['status'] ),
			);
			if ( isset( $row['fingerprint'] ) ) { $data[] = array( 'name' => __( 'Your saved privilege fingerprint', 'freefuture-ai-secure-monitoring' ), 'value' => $row['fingerprint'] ); }
			$items[] = array( 'group_id' => 'i-guardian-activity', 'group_label' => __( 'FreeFuture AI Secure Monitoring activity observations', 'freefuture-ai-secure-monitoring' ), 'item_id' => 'ig-activity-' . $category . '-' . $row['id'], 'data' => $data );
		}
	}
	return array( 'data' => $items, 'done' => $events['done'] && $decisions['done'] && $references['done'] );
}

/** Retained security observations are reported for the site operator's review. */
function report_retained_account_activity( string $email_address ) {
	$result = export_account_activity( $email_address, 1 );
	if ( is_wp_error( $result ) ) { return $result; }
	$retained = ! empty( $result['data'] );
	return array( 'items_removed' => false, 'items_retained' => $retained,
		'messages' => $retained ? array( __( 'Local activity observations or administrator decisions for this account remain in the private archive. The site operator can review retention and this request; automatic cleanup applies while the plugin is active.', 'freefuture-ai-secure-monitoring' ) ) : array(), 'done' => true );
}

/** Include retained case/inventory references after raw events or transitions expire. */
function activity_privacy_references( \IGuardian\ActivityStore $store, int $user_id, int $page ): array {
	$rows = array();
	foreach ( $store->incidents( null, 500 ) as $case ) {
		$evidence = $case['evidence'];
		$participation = array();
		if ( (int) $case['assignee'] === $user_id ) { $participation[] = 'responsible'; }
		foreach ( array( 'user_id', 'actor_id', 'login_user_id', 'admin_user_id' ) as $key ) {
			if ( ( $evidence[ $key ] ?? null ) === $user_id ) { $participation[] = $key; }
		}
		foreach ( array( 'user_ids', 'added_ids', 'removed_ids', 'changed_ids' ) as $key ) {
			if ( is_array( $evidence[ $key ] ?? null ) && in_array( $user_id, $evidence[ $key ], true ) ) { $participation[] = $key; }
		}
		if ( $participation ) { $rows[] = array( 'id' => 'case-' . $case['id'], 'at' => $case['last_seen'], 'type' => $case['kind'], 'participation' => implode( ', ', $participation ) ); }
	}
	foreach ( array( 'initial_snapshot', 'last_snapshot' ) as $key ) {
		$snapshot = $store->meta( $key );
		if ( is_array( $snapshot ) && in_array( $user_id, $snapshot['admin_ids'] ?? array(), true ) ) {
			$rows[] = array( 'id' => $key, 'at' => $snapshot['captured_at'], 'type' => $key, 'participation' => 'inventory_subject', 'fingerprint' => $snapshot['admins'][ $user_id ] ?? '' );
		}
	}
	$reference = $store->baseline();
	if ( is_array( $reference ) && ( $reference['approved_by'] ?? null ) === $user_id ) { $rows[] = array( 'id' => 'reference-approval', 'at' => $reference['approved_at'], 'type' => 'reference_approval', 'participation' => 'approver' ); }
	$mail = get_option( 'iguardian_mail_check', array() );
	if ( is_array( $mail ) && ( $mail['confirmed_by'] ?? null ) === $user_id ) { $rows[] = array( 'id' => 'notification-confirmation', 'at' => $mail['confirmed_at'], 'type' => 'notification_test_confirmed', 'participation' => 'confirmed_by' ); }
	return array( 'items' => array_slice( $rows, ( $page - 1 ) * 50, 50 ), 'done' => $page * 50 >= count( $rows ) );
}

<?php
/**
 * Enforce approval before WordPress sends a native WXR export.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

use IGuardian\Guardian;
use IGuardian\RequestStore;
use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

const RETRY_HOOK    = 'iguardian_retry_wp_notification';
const EXPORT_ACTION = 'wordpress.export';

add_action( 'export_wp', __NAMESPACE__ . '\\guard_export', PHP_INT_MIN, 1 );
add_action( 'export_filters', __NAMESPACE__ . '\\export_form_nonce' );
add_action( RETRY_HOOK, __NAMESPACE__ . '\\retry_notification', 10, 1 );

/**
 * Add CSRF protection to the standard export form.
 */
function export_form_nonce(): void {
	wp_nonce_field( 'iguardian-export-request', 'ig_export_nonce', false );
}

/**
 * Resolve the verified private archive, preserving an administrator's explicit path.
 *
 * @throws RuntimeException When this installation cannot protect its audit file.
 */
function private_database_path(): string {
	return storage_database_path();
}

/**
 * Open the audit database for this single-site installation.
 *
 * @throws RuntimeException When this site cannot use the private database.
 */
function open_store(): RequestStore {
	if ( is_multisite() ) {
		throw new RuntimeException( esc_html__( 'This edition requires a single-site WordPress installation.', 'freefuture-ai-secure-monitoring' ) );
	}
	require_once dirname( __DIR__, 2 ) . '/src/RequestStore.php';
	require_once dirname( __DIR__, 2 ) . '/src/Guardian.php';

	return RequestStore::open( private_database_path() );
}

/**
 * Describe the protected action using the current WordPress locale.
 *
 * @param array $request Stored request or decision with a reason.
 */
function request_reason( array $request ): string {
	if ( 0 === strpos( $request['reason'], EXPORT_ACTION . ' ' ) ) {
		return __( 'A native WordPress export was requested for delivery to the requesting account’s browser. Its WXR file can include site content, comments and author email addresses. An administrator must confirm it using their own WordPress password before delivery; the requester can do this without a second account. This rule explains the pause; it does not establish that the request is an attack. The file contents and number of records have not been inspected.', 'freefuture-ai-secure-monitoring' );
	}
	return $request['reason'];
}

/**
 * Retry one site's email notification without exposing other requests.
 *
 * @param string $id Request ID passed to the scheduled event.
 */
function retry_notification( string $id ): void {
	try {
		$store    = open_store();
		$guardian = new Guardian( $store, __NAMESPACE__ . '\\notify_reviewer' );
		if ( ! $guardian->retryNotification( $id ) ) {
			$row = $store->find( $id );
			if ( null !== $row && 'pending' === $row['status'] && null === $row['notified_at'] ) {
				schedule_retry( $id );
			}
		}
	} catch ( Throwable $error ) {
		// Give the site's mail/monitoring integration a local diagnostic without revealing the database path.
		do_action( 'iguardian_delivery_error', $id );
	}
}

/**
 * Schedule one retry per request; WP-Cron runs when the site receives traffic.
 *
 * @param string $id Request ID awaiting notification.
 */
function schedule_retry( string $id ): void {
	$args = array( $id );
	if ( ! wp_next_scheduled( RETRY_HOOK, $args ) ) {
		wp_schedule_single_event( time() + 2 * MINUTE_IN_SECONDS, RETRY_HOOK, $args );
	}
}

/** Resolve the notification recipient for administration, export requests and cron. */
function notification_recipient(): string {
	$recipient = defined( 'IGUARDIAN_NOTIFY_EMAIL' ) ? IGUARDIAN_NOTIFY_EMAIL : get_option( 'iguardian_notify_email', get_option( 'admin_email' ) );
	return is_string( $recipient ) && is_email( $recipient ) ? $recipient : '';
}

/** The administrator confirmed the current test recipient, not every future delivery. */
function notification_test_confirmed(): bool {
	$check = get_option( 'iguardian_mail_check', array() );
	$recipient = notification_recipient();
	return is_array( $check ) && '' !== $recipient && ( $check['recipient'] ?? '' ) === $recipient
		&& true === ( $check['accepted'] ?? false ) && is_int( $check['confirmed_at'] ?? null ) && $check['confirmed_at'] > 0;
}

/**
 * Email the reason and a read-only link; visiting it cannot grant approval.
 *
 * @param array $request Pending request and its audit metadata.
 * @throws RuntimeException If the recipient is invalid or wp_mail() rejects the message.
 * @throws Throwable Propagates delivery errors after scheduling the next attempt.
 */
function notify_reviewer( array $request ): void {
	$recipient = notification_recipient();
	$review    = add_query_arg(
		array(
			'page'       => 'i-guardian',
			'request_id' => $request['id'],
		),
		admin_url( 'tools.php' )
	);
	$message   = sprintf(
		/* translators: 1: site URL, 2: request ID, 3: requester ID, 4: reason for review, 5: review page URL. */
		__( "A file export is waiting for review.\nSite: %1\$s\nRequest: %2\$s\nAccount: %3\$s\n\n%4\$s\n\nReview this request: %5\$s", 'freefuture-ai-secure-monitoring' ),
		home_url( '/' ),
		$request['id'],
		$request['actor'],
		request_reason( $request ),
		$review
	);
	try {
		if ( ! is_string( $recipient ) || ! is_email( $recipient ) || ! wp_mail( $recipient, __( 'FreeFuture AI Secure Monitoring: export awaiting review', 'freefuture-ai-secure-monitoring' ), $message ) ) {
			throw new RuntimeException( esc_html__( 'The reviewer notification could not be sent.', 'freefuture-ai-secure-monitoring' ) );
		}
	} catch ( Throwable $error ) {
		schedule_retry( $request['id'] );
		throw $error;
	}
}

/**
 * End a protected export before core sends download headers or data.
 *
 * @param string $message Safe markup for the pending or refused response.
 * @param int    $status  HTTP status code.
 */
function stop_export( string $message, int $status ): void {
	nocache_headers();
	$allowed = array(
		'p'      => array(),
		'a'      => array( 'href' => true, 'target' => true, 'rel' => true ),
		'strong' => array(),
		'form'   => array(
			'method' => true,
			'action' => true,
		),
		'input'  => array(
			'type'  => true,
			'name'  => true,
			'value' => true,
			'id'    => true,
		),
		'button' => array( 'type' => true ),
	);
	wp_die( wp_kses( $message, $allowed ), 'FreeFuture AI Secure Monitoring', array( 'response' => absint( $status ) ) );
	exit;
}

/**
 * Build a POST confirmation so link scanners cannot spend a one-time approval.
 *
 * @param string $id Pending request ID.
 */
function retry_form( string $id ): string {
	$query   = array( 'download' => 'true' );
	$filters = array(
		'content',
		'cat',
		'post_author',
		'post_start_date',
		'post_end_date',
		'post_status',
		'page_author',
		'page_start_date',
		'page_end_date',
		'page_status',
		'attachment_start_date',
		'attachment_end_date',
	);
	foreach ( $filters as $key ) {
		// Nonces are checked by guard_export() before this form is rendered.
		if ( isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$query[ $key ] = sanitize_text_field( wp_unslash( $_GET[ $key ] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}
	}
	$url = admin_url( 'export.php' ) . '?' . http_build_query( $query, '', '&', PHP_QUERY_RFC3986 );

	return '<form method="post" action="' . esc_url( $url ) . '">'
		. '<input type="hidden" name="ig_request_id" value="' . esc_attr( $id ) . '">'
		. wp_nonce_field( 'iguardian-export-retry-' . $id, 'ig_retry_nonce', false, false )
		. '<button type="submit">' . esc_html__( 'Resume this export after approval', 'freefuture-ai-secure-monitoring' ) . '</button></form>';
}

/**
 * Enforce the gate on the server, for the exact arguments resolved by WordPress.
 *
 * @param array $args Export arguments supplied by export_wp().
 */
function guard_export( array $args ): void {
	$user    = wp_get_current_user();
	$session = wp_get_session_token();
	if ( ! $user->exists() || ! current_user_can( 'export' ) || '' === $session ) {
		stop_export( esc_html__( 'Sign in with an account that has permission to export.', 'freefuture-ai-secure-monitoring' ), 403 );
	}

	$approval_id = null;
	if ( isset( $_POST['ig_request_id'] ) || isset( $_POST['ig_retry_nonce'] ) ) {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- An exact HTTP method comparison cannot grant access through coercion or rewriting.
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			stop_export( esc_html__( 'Invalid confirmation. Open Tools → Export and try again.', 'freefuture-ai-secure-monitoring' ), 403 );
		}
		$approval_id = isset( $_POST['ig_request_id'] ) && is_string( $_POST['ig_request_id'] ) ? sanitize_key( wp_unslash( $_POST['ig_request_id'] ) ) : '';
		$nonce       = isset( $_POST['ig_retry_nonce'] ) && is_string( $_POST['ig_retry_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['ig_retry_nonce'] ) ) : '';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches the approval check.
		if ( $approval_id !== ( $_POST['ig_request_id'] ?? null ) || 1 !== preg_match( '/\A[a-f0-9]{32}\z/', $approval_id ) ) {
			stop_export( esc_html__( 'Invalid confirmation. Open Tools → Export and try again.', 'freefuture-ai-secure-monitoring' ), 403 );
		}
		if ( ! wp_verify_nonce( $nonce, 'iguardian-export-retry-' . $approval_id ) ) {
			stop_export( esc_html__( 'Invalid confirmation. Open Tools → Export and try again.', 'freefuture-ai-secure-monitoring' ), 403 );
		}
	} else {
		$nonce = isset( $_GET['ig_export_nonce'] ) && is_string( $_GET['ig_export_nonce'] ) ? sanitize_text_field( wp_unslash( $_GET['ig_export_nonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'iguardian-export-request' ) ) {
			stop_export( esc_html__( 'Open Tools → Export to request the file.', 'freefuture-ai-secure-monitoring' ), 403 );
		}
	}

	try {
		ksort( $args, SORT_STRING );
		$roles = array_values( $user->roles );
		sort( $roles, SORT_STRING );
		$role     = implode( ',', $roles );
		$store    = open_store();
		$guardian = new Guardian( $store, __NAMESPACE__ . '\\notify_reviewer' );
		$outcome  = $guardian->check(
			'wp:' . get_current_blog_id() . ':' . $user->ID,
			array(
				'action'      => EXPORT_ACTION,
				'role'        => '' === $role ? 'wordpress-user' : $role,
				'resource'    => 'wordpress.content',
				'destination' => 'browser',
				'quantity'    => 1,
				'context'     => hash_hmac( 'sha256', maybe_serialize( array( $session, $args ) ), wp_salt( 'auth' ) ),
				'policy'      => 'review',
			),
			$approval_id
		);
	} catch ( Throwable $error ) {
		stop_export( esc_html__( 'Export paused. FreeFuture AI Secure Monitoring is unavailable. Please contact the site administrator.', 'freefuture-ai-secure-monitoring' ), 503 );
	}

	if ( null !== $approval_id && 'allow' === $outcome['status'] ) {
		return;
	}
	if ( 'hold' === $outcome['status'] && ! empty( $outcome['request_id'] ) ) {
		$id = $outcome['request_id'];
		stop_export(
			'<p>' . esc_html__( 'Export on hold. Request ID:', 'freefuture-ai-secure-monitoring' ) . ' <strong>' . esc_html( $id ) . '</strong>.</p>'
			. '<p>' . esc_html( request_reason( $outcome ) ) . '</p>'
			. ( current_user_can( 'manage_options' ) ? '<p><a href="' . esc_url( review_page_url( $id ) ) . '" target="_blank" rel="noopener">' . esc_html__( 'Confirm this export in a new tab', 'freefuture-ai-secure-monitoring' ) . '</a></p>' : '' )
			. retry_form( $id ),
			202
		);
	}
	stop_export( esc_html__( 'This request cannot be used for this export. Open Tools → Export to start again.', 'freefuture-ai-secure-monitoring' ), 403 );
}

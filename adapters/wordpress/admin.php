<?php
/**
 * WordPress administration for export review.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

add_action( 'admin_menu', __NAMESPACE__ . '\\register_review_page' );
add_action( 'admin_post_iguardian_decide_request', __NAMESPACE__ . '\\handle_review_decision' );
add_action( 'admin_enqueue_scripts', __NAMESPACE__ . '\\setup_enqueue_styles' );
add_filter( 'plugin_action_links', __NAMESPACE__ . '\\setup_plugin_link', 10, 2 );

function setup_enqueue_styles( string $hook ): void {
	if ( in_array( $hook, array( 'tools_page_i-guardian', 'toplevel_page_i-guardian' ), true ) ) {
		wp_enqueue_style( 'iguardian-setup', plugins_url( 'adapters/wordpress/setup.css', PLUGIN_FILE ), array(), '0.9.0' );
		wp_enqueue_style( 'iguardian-traffic', plugins_url( 'adapters/wordpress/traffic.css', PLUGIN_FILE ), array( 'iguardian-setup' ), '0.9.0' );
		wp_enqueue_script( 'iguardian-activity', plugins_url( 'adapters/wordpress/activity.js', PLUGIN_FILE ), array(), '0.9.0', true );
	}
}

function setup_plugin_link( array $links, string $file ): array {
	if ( $file === plugin_basename( PLUGIN_FILE ) && current_user_can( 'manage_options' ) ) {
		array_unshift( $links, '<a href="' . esc_url( review_page_url() ) . '">' . esc_html__( 'Guided setup', 'freefuture-ai-secure-monitoring' ) . '</a>' );
	}
	return $links;
}

/**
 * Add the review queue under Tools for site administrators.
 */
function register_review_page(): void {
	add_menu_page( __( 'FreeFuture AI Secure Monitoring', 'freefuture-ai-secure-monitoring' ), __( 'FreeFuture AI Secure Monitoring', 'freefuture-ai-secure-monitoring' ), 'manage_options', 'i-guardian', __NAMESPACE__ . '\\render_review_page', 'dashicons-shield', 80 );
	add_management_page(
		__( 'FreeFuture AI Secure Monitoring', 'freefuture-ai-secure-monitoring' ),
		__( 'FreeFuture AI Secure Monitoring', 'freefuture-ai-secure-monitoring' ),
		'manage_options',
		'i-guardian',
		__NAMESPACE__ . '\\render_review_page'
	);
}

/**
 * Stop the request even if a custom wp_die handler returns.
 *
 * @param string $message Plain-text error shown to the reviewer.
 * @param int    $status  HTTP response status.
 */
function review_error( string $message, int $status ): void {
	wp_die( esc_html( $message ), '', array( 'response' => absint( $status ) ) );
	exit;
}

/**
 * Require the same capability for reading incidents and submitting decisions.
 */
function require_reviewer(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		review_error( __( 'You do not have permission to review export requests.', 'freefuture-ai-secure-monitoring' ), 403 );
	}
}

/** Never ask for a password over an unencrypted public connection. */
function review_password_transport_available(): bool {
	return is_ssl() || ( 'local' === wp_get_environment_type()
		&& in_array( wp_parse_url( home_url( '/' ), PHP_URL_HOST ), array( '127.0.0.1', 'localhost', '::1' ), true ) );
}

/**
 * Build a read-only review URL, suitable for links in notification emails.
 *
 * @param string $id Request ID, or an empty string for the queue.
 */
function review_page_url( string $id = '' ): string {
	$url = admin_url( 'tools.php?page=i-guardian' );
	return '' === $id ? $url : add_query_arg( 'request_id', $id, $url );
}

/**
 * Return the WordPress ID of the requesting user on this site, or zero.
 *
 * @param string $actor Authenticated actor stored when the export was requested.
 */
function request_user_id( string $actor ): int {
	$prefix = 'wp:' . get_current_blog_id() . ':';
	if ( 0 !== strpos( $actor, $prefix ) ) {
		return 0;
	}
	$id = substr( $actor, strlen( $prefix ) );
	return preg_match( '/\A[1-9][0-9]*\z/', $id ) ? (int) $id : 0;
}

/**
 * Present an account identifier in the site administrator's language.
 *
 * @param string $actor Identifier from the private audit trail.
 */
function review_account_label( string $actor ): string {
	$id   = request_user_id( $actor );
	$user = $id ? get_userdata( $id ) : false;
	if ( $user ) {
		/* translators: 1: WordPress display name, 2: WordPress user ID. */
		return sprintf( __( '%1$s (user #%2$d)', 'freefuture-ai-secure-monitoring' ), $user->display_name, $id );
	}
	return $actor;
}

/**
 * Return the localized state of a request.
 *
 * @param string $status Audit state.
 */
function review_status_label( string $status ): string {
	$labels = array(
		'pending'  => __( 'Awaiting review', 'freefuture-ai-secure-monitoring' ),
		'approved' => __( 'Approved for one export', 'freefuture-ai-secure-monitoring' ),
		'denied'   => __( 'Denied', 'freefuture-ai-secure-monitoring' ),
		'blocked'  => __( 'Blocked by policy', 'freefuture-ai-secure-monitoring' ),
		'consumed' => __( 'Authorization used', 'freefuture-ai-secure-monitoring' ),
		'expired'  => __( 'Expired', 'freefuture-ai-secure-monitoring' ),
	);
	return $labels[ $status ] ?? $status;
}

/**
 * Format a UTC timestamp from the store in the site's timezone.
 *
 * @param string $utc ISO-8601 UTC timestamp.
 */
function review_time_label( string $utc ): string {
	$timestamp = strtotime( $utc );
	if ( false === $timestamp ) {
		return $utc;
	}
	return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $timestamp );
}

/**
 * Render an export request or the read-only queue.
 */
function render_review_page(): void {
	require_reviewer();

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only navigation after the administrator capability check.
	$raw_id = isset( $_GET['request_id'] ) && is_string( $_GET['request_id'] ) ? sanitize_key( wp_unslash( $_GET['request_id'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	$valid_id = $raw_id === ( $_GET['request_id'] ?? null ) && 1 === preg_match( '/\A[a-f0-9]{32}\z/', $raw_id );
	// phpcs:enable WordPress.Security.NonceVerification.Recommended
	?>
	<div class="wrap ig-review">
		<h1><?php esc_html_e( 'FreeFuture AI Secure Monitoring', 'freefuture-ai-secure-monitoring' ); ?></h1>
		<?php
		if ( '' === $raw_id ) {
			render_setup_panel();
		}
		try {
			$store = open_store();
			if ( '' === $raw_id ) {
				render_review_queue( $store->recent() );
			} else {
				$request = $valid_id ? $store->find( $raw_id ) : null;
				if ( null === $request || 0 === request_user_id( $request['actor'] ) ) {
					echo '<p>' . esc_html__( 'This export request could not be found.', 'freefuture-ai-secure-monitoring' ) . '</p>';
				} else {
					render_request_detail( $request );
				}
				echo '<p><a href="' . esc_url( review_page_url() ) . '">' . esc_html__( 'Back to export requests', 'freefuture-ai-secure-monitoring' ) . '</a></p>';
			}
		} catch ( \Throwable $error ) {
			if ( '' !== $raw_id ) {
				echo '<div class="notice notice-error"><p>' . esc_html__( 'The private archive is unavailable. Exports remain paused. Open guided setup for help.', 'freefuture-ai-secure-monitoring' ) . '</p></div>';
			}
		}
		?>
	</div>
	<?php
}

/**
 * Show the most recent requests for this site's WordPress users.
 *
 * @param array $requests Recent rows from the private store.
 */
function render_review_queue( array $requests ): void {
	$requests = array_filter(
		$requests,
		static fn ( array $row ): bool => request_user_id( $row['actor'] ) > 0
	);
	?>
	<h2><?php esc_html_e( 'Export requests', 'freefuture-ai-secure-monitoring' ); ?></h2>
	<?php if ( ! $requests ) : ?>
		<p><?php esc_html_e( 'No export requests yet. Requests from Tools → Export will appear here for review.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php return; ?>
	<?php endif; ?>
	<table class="widefat striped">
		<caption class="screen-reader-text"><?php esc_html_e( 'Latest export requests, newest first', 'freefuture-ai-secure-monitoring' ); ?></caption>
		<thead><tr>
			<th scope="col"><?php esc_html_e( 'Request', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Requested by', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Status', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Requested at', 'freefuture-ai-secure-monitoring' ); ?></th>
		</tr></thead>
		<tbody>
		<?php foreach ( $requests as $request ) : ?>
			<tr>
				<th scope="row"><a href="<?php echo esc_url( review_page_url( $request['id'] ) ); ?>">
					<?php
					/* translators: %s: first eight characters of a request ID. */
					printf( esc_html__( 'Export %s', 'freefuture-ai-secure-monitoring' ), esc_html( substr( $request['id'], 0, 8 ) ) );
					?>
				</a></th>
				<td><?php echo esc_html( review_account_label( $request['actor'] ) ); ?></td>
				<td><?php echo esc_html( review_status_label( $request['status'] ) ); ?></td>
				<td><?php echo esc_html( review_time_label( $request['created_at'] ) ); ?></td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	<?php
}

/**
 * Explain the operation, the decision and its expiry before offering any actions.
 *
 * @param array $request Request fetched from the private store.
 */
function render_request_detail( array $request ): void {
	$details = array(
		__( 'Operation', 'freefuture-ai-secure-monitoring' )       => __( 'Native WordPress content export (WXR)', 'freefuture-ai-secure-monitoring' ),
		__( 'Destination', 'freefuture-ai-secure-monitoring' )     => __( 'The requesting account’s browser', 'freefuture-ai-secure-monitoring' ),
		__( 'Review rule', 'freefuture-ai-secure-monitoring' )     => __( 'An administrator confirms each native export by re-entering their own WordPress password. You can confirm your own request; no second account is required. This is a precaution, not proof of an attack.', 'freefuture-ai-secure-monitoring' ),
		__( 'Data assessment', 'freefuture-ai-secure-monitoring' ) => __( 'The file may include content, comments and author emails. Its contents and number of records are not inspected by this control.', 'freefuture-ai-secure-monitoring' ),
		__( 'Request ID', 'freefuture-ai-secure-monitoring' )      => $request['id'],
		__( 'Status', 'freefuture-ai-secure-monitoring' )          => review_status_label( $request['status'] ),
		__( 'Requested by', 'freefuture-ai-secure-monitoring' )    => review_account_label( $request['actor'] ),
		__( 'Requested at', 'freefuture-ai-secure-monitoring' )    => review_time_label( $request['created_at'] ),
		__( 'Expires at', 'freefuture-ai-secure-monitoring' )      => review_time_label( $request['expires_at'] ),
	);
	if ( $request['decided_by'] ) {
		$details[ __( 'Reviewed by', 'freefuture-ai-secure-monitoring' ) ] = review_account_label( $request['decided_by'] );
		$details[ __( 'Reviewed at', 'freefuture-ai-secure-monitoring' ) ] = review_time_label( $request['decided_at'] );
	}
	if ( $request['consumed_at'] ) {
		$details[ __( 'Authorization used at', 'freefuture-ai-secure-monitoring' ) ] = review_time_label( $request['consumed_at'] );
	}
	?>
	<h2><?php esc_html_e( 'WordPress export', 'freefuture-ai-secure-monitoring' ); ?></h2>
	<p><strong><?php echo esc_html( review_status_label( $request['status'] ) ); ?></strong></p>
	<?php if ( 'approved' === $request['status'] && request_user_id( $request['actor'] ) === get_current_user_id() ) : ?>
		<p><?php esc_html_e( 'Confirmed. Return to the original export tab to download the file once.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php endif; ?>
	<p><?php echo esc_html( request_reason( $request ) ); ?></p>
	<details><summary><?php esc_html_e( 'Export request details', 'freefuture-ai-secure-monitoring' ); ?></summary>
	<table class="widefat striped">
		<caption class="screen-reader-text"><?php esc_html_e( 'Export request details', 'freefuture-ai-secure-monitoring' ); ?></caption>
		<tbody>
		<?php foreach ( $details as $label => $value ) : ?>
			<tr><th scope="row"><?php echo esc_html( $label ); ?></th><td><?php echo esc_html( $value ); ?></td></tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	</details>
	<?php
	if ( 'pending' !== $request['status'] ) {
		return;
	}
	if ( ! review_password_transport_available() ) {
		echo '<p>' . esc_html__( 'Open this dashboard over HTTPS before entering your password to confirm an export.', 'freefuture-ai-secure-monitoring' ) . '</p>';
		return;
	}
	?>
	<p><?php esc_html_e( 'Confirm only an export you recognize. Re-enter your own WordPress password, then return to the original export tab and resume the download. The permission works once, for that request and session.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="iguardian_decide_request" />
		<input type="hidden" name="iguardian_request_id" value="<?php echo esc_attr( $request['id'] ); ?>" />
		<?php wp_nonce_field( 'iguardian_decide_' . $request['id'], 'iguardian_nonce', false ); ?>
		<p><label for="iguardian-export-password"><?php esc_html_e( 'Your WordPress password', 'freefuture-ai-secure-monitoring' ); ?></label><br />
		<input id="iguardian-export-password" type="password" name="iguardian_password" autocomplete="current-password" maxlength="4096" required /></p>
		<p><?php esc_html_e( 'FreeFuture AI Secure Monitoring uses the password only to verify this confirmation and does not save it.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<button type="submit" name="iguardian_decision" value="approved" class="button button-primary"><?php esc_html_e( 'Confirm this export once', 'freefuture-ai-secure-monitoring' ); ?></button>
	</form>
	<details><summary><?php esc_html_e( 'Other sign-in methods', 'freefuture-ai-secure-monitoring' ); ?></summary>
		<p><?php esc_html_e( 'If you sign in only through SSO or a passkey, use the WordPress password reset flow first.', 'freefuture-ai-secure-monitoring' ); ?></p>
	</details>
	<form action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" method="post">
		<input type="hidden" name="action" value="iguardian_decide_request" />
		<input type="hidden" name="iguardian_request_id" value="<?php echo esc_attr( $request['id'] ); ?>" />
		<?php wp_nonce_field( 'iguardian_decide_' . $request['id'], 'iguardian_nonce', false ); ?>
		<button type="submit" name="iguardian_decision" value="denied" class="button"><?php esc_html_e( 'Deny export', 'freefuture-ai-secure-monitoring' ); ?></button>
	</form>
	<?php
}

/**
 * Record exactly one decision. A GET link can never authorize an export.
 */
function handle_review_decision(): void {
	require_reviewer();
	if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
		review_error( __( 'Use the review form to submit a decision.', 'freefuture-ai-secure-monitoring' ), 405 );
	}
	$id = isset( $_POST['iguardian_request_id'] ) && is_string( $_POST['iguardian_request_id'] )
		? sanitize_key( wp_unslash( $_POST['iguardian_request_id'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	if ( $id !== ( $_POST['iguardian_request_id'] ?? null ) || ! preg_match( '/\A[a-f0-9]{32}\z/', $id ) ) {
		review_error( __( 'Invalid export request.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	check_admin_referer( 'iguardian_decide_' . $id, 'iguardian_nonce' );
	$decision = isset( $_POST['iguardian_decision'] ) && is_string( $_POST['iguardian_decision'] )
		? sanitize_key( wp_unslash( $_POST['iguardian_decision'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	if ( $decision !== ( $_POST['iguardian_decision'] ?? null ) || ! in_array( $decision, array( 'approved', 'denied' ), true ) ) {
		review_error( __( 'Invalid review decision.', 'freefuture-ai-secure-monitoring' ), 400 );
	}

	try {
		$store   = open_store();
		$request = $store->find( $id );
		if ( null === $request || 0 === request_user_id( $request['actor'] ) ) {
			review_error( __( 'This export request could not be found.', 'freefuture-ai-secure-monitoring' ), 404 );
		}
		$reviewer = 'wp:' . get_current_blog_id() . ':' . get_current_user_id();
		if ( 'pending' !== $request['status'] ) {
			review_error( __( 'This request is no longer awaiting confirmation. Open the request to see its current status.', 'freefuture-ai-secure-monitoring' ), 409 );
		}
		$verified_self = false;
		if ( 'approved' === $decision ) {
			if ( ! review_password_transport_available() ) {
				review_error( __( 'Open this dashboard over HTTPS before entering your password to confirm an export.', 'freefuture-ai-secure-monitoring' ), 403 );
			}
			// Persistent and atomic across requests/sessions: five attempts in five minutes.
			$attempt = $store->reserveWindow( 'wordpress.export.reauthentication:' . $reviewer, 1, 5 );
			if ( ! $attempt['allowed'] ) {
				review_error( __( 'Too many password confirmation attempts. Wait five minutes and try again. Your export remains paused.', 'freefuture-ai-secure-monitoring' ), 429 );
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Bound the slashed input before decoding; never sanitize a password into a different credential.
			$password = isset( $_POST['iguardian_password'] ) && is_string( $_POST['iguardian_password'] ) && strlen( $_POST['iguardian_password'] ) <= 8192
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Preserve the exact password after WordPress unslashing; wp_check_password verifies it below.
				? wp_unslash( $_POST['iguardian_password'] ) : '';
			unset( $_POST['iguardian_password'], $_REQUEST['iguardian_password'] );
			$user = wp_get_current_user();
			$verified = '' !== $password && strlen( $password ) <= 4096 && $user->exists()
				&& wp_check_password( $password, $user->user_pass, $user->ID );
			unset( $password );
			if ( ! $verified ) {
				review_error( __( 'The password was not verified. Enter your current WordPress password; the export remains paused.', 'freefuture-ai-secure-monitoring' ), 403 );
			}
			$verified_self = $request['actor'] === $reviewer;
		}
		// A simultaneous decision or expiration wins atomically; the detail page shows the current audit state.
		if ( ! $store->decide( $id, $reviewer, $decision, $verified_self ) ) {
			review_error( __( 'This request is no longer awaiting confirmation. Open the request to see its current status.', 'freefuture-ai-secure-monitoring' ), 409 );
		}
	} catch ( \Throwable $error ) {
		review_error( __( 'The decision could not be saved. Check the private database and try again.', 'freefuture-ai-secure-monitoring' ), 503 );
	}

	wp_safe_redirect( review_page_url( $id ), 303 );
	exit;
}

<?php
/**
 * Readiness checks and gradual activation of outbound connection controls.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

add_action( 'admin_post_iguardian_save_outbound', __NAMESPACE__ . '\\handle_setup_save' );
add_action( 'admin_post_iguardian_test_notification', __NAMESPACE__ . '\\handle_setup_test_mail' );
add_action( 'admin_post_iguardian_save_contact', __NAMESPACE__ . '\\handle_setup_contact' );
add_action( 'admin_post_iguardian_confirm_notification', __NAMESPACE__ . '\\handle_setup_confirm_mail' );
add_action( 'admin_post_iguardian_start_observation', __NAMESPACE__ . '\\handle_setup_observe' );
add_action( 'admin_post_iguardian_prepare_storage', __NAMESPACE__ . '\\handle_setup_storage' );
require_once __DIR__ . '/setup-view.php';

/**
 * Use the same fixed recipient as the export review notifications.
 */
function setup_recipient(): string {
	return notification_recipient();
}

/**
 * Require an authenticated site administrator and POST.
 * Each handler checks its purpose-specific nonce immediately after this guard.
 */
function setup_require_admin_post(): void {
	require_reviewer();
	if ( is_multisite() ) {
		review_error( __( 'This edition requires a single-site WordPress installation.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
		review_error( __( 'Use the settings form to submit this action.', 'freefuture-ai-secure-monitoring' ), 405 );
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Reject malformed nonce types before each handler performs check_admin_referer.
	if ( ! isset( $_POST['iguardian_setup_nonce'] ) || ! is_string( $_POST['iguardian_setup_nonce'] ) ) {
		review_error( __( 'Use the settings form to submit this action.', 'freefuture-ai-secure-monitoring' ), 403 );
	}
}

/**
 * Redirect to a fixed local page using a predefined feedback code.
 *
 * @param string $status Feedback code understood by the setup panel.
 */
function setup_redirect( string $status ): void {
	wp_safe_redirect( add_query_arg( 'iguardian_setup', $status, review_page_url() ), 303 );
	exit;
}

/**
 * Save a deliberately configured origin policy; observing never adds permissions.
 */
function handle_setup_save(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-save-outbound', 'iguardian_setup_nonce' );
	$mode = isset( $_POST['iguardian_outbound_mode'] ) && is_string( $_POST['iguardian_outbound_mode'] )
		? sanitize_key( wp_unslash( $_POST['iguardian_outbound_mode'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	if ( $mode !== ( $_POST['iguardian_outbound_mode'] ?? null ) ) {
		review_error( __( 'Choose a valid connection mode and no more than 100 approved origins.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$raw  = isset( $_POST['iguardian_allowed_origins'] ) && is_string( $_POST['iguardian_allowed_origins'] )
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The bounded origins are strictly validated below, not repaired into allowed destinations.
		? wp_unslash( $_POST['iguardian_allowed_origins'] ) : null;
	if ( null === $raw || strlen( $raw ) > 32768 ) {
		review_error( __( 'Enter at most 100 exact origins, one per line.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$origins = array_values( array_filter( array_map( 'trim', preg_split( '/\r\n|\r|\n/', $raw ) ), static fn ( string $line ): bool => '' !== $line ) );
	$value   = outbound_validate_settings(
		array(
			'mode'            => $mode,
			'allowed_origins' => $origins,
		)
	);
	if ( is_wp_error( $value ) ) {
		review_error( $value->get_error_message(), 400 );
	}
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Exact literal consent has no slash encoding; arrays and altered tokens are rejected.
	if ( 'enforce' === $value['mode'] && ( ! isset( $_POST['iguardian_confirm_enforce'] ) || '1' !== $_POST['iguardian_confirm_enforce'] ) ) {
		review_error( __( 'Confirm that the approved destinations have been tested before enabling blocking.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only the exact literal grants relaxation; do not normalize an invalid token into consent.
	if ( 'enforce' === outbound_settings()['mode'] && 'enforce' !== $value['mode'] && ( $_POST['iguardian_confirm_relax'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that you want to stop blocking unapproved connections.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	// No observed origin or client-supplied mode can silently grant a permission.
	update_option( 'iguardian_outbound_settings', $value, false );
	if ( get_option( 'iguardian_outbound_settings' ) !== $value ) {
		review_error( __( 'The settings could not be saved. Try again before relying on the selected mode.', 'freefuture-ai-secure-monitoring' ), 503 );
	}
	setup_redirect( 'saved' );
}

/**
 * Test the existing mail route, never an address supplied by the form.
 */
function handle_setup_test_mail(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-test-notification', 'iguardian_setup_nonce' );
	$recipient = setup_recipient();
	if ( '' === $recipient ) {
		review_error( __( 'Set a valid reviewer email address before sending a test.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$rate_key = 'iguardian_mail_test_' . get_current_user_id();
	if ( get_transient( $rate_key ) ) {
		setup_redirect( 'mail_wait' );
	}
	set_transient( $rate_key, 1, MINUTE_IN_SECONDS );
	$check = array( 'recipient' => $recipient, 'test_id' => wp_generate_uuid4(), 'accepted' => false, 'sent_at' => time(), 'confirmed_at' => 0 );
	setup_save_option( 'iguardian_mail_check', $check );
	/* translators: %s: the website home URL. */
	$message = sprintf( __( "This is an FreeFuture AI Secure Monitoring notification test for %s.\nNo operation is awaiting approval in this test.\nIf this email arrived, return to FreeFuture AI Secure Monitoring and confirm that you received it. One site owner is enough.", 'freefuture-ai-secure-monitoring' ), home_url( '/' ) );
	try {
		$accepted = wp_mail( $recipient, __( 'FreeFuture AI Secure Monitoring: notification test', 'freefuture-ai-secure-monitoring' ), $message );
	} catch ( \Throwable $error ) {
		$accepted = false;
	}
	$check['accepted'] = (bool) $accepted;
	setup_save_option( 'iguardian_mail_check', $check );
	setup_redirect( $accepted ? 'mail_accepted' : 'mail_failed' );
}

/** Persist and read back setup state before reporting success. */
function setup_save_option( string $key, $value ): void {
	update_option( $key, $value, false );
	if ( get_option( $key ) !== $value ) {
		review_error( __( 'The change could not be saved. Please try again.', 'freefuture-ai-secure-monitoring' ), 503 );
	}
}

/** Save an explicit notification destination without changing anyone's permissions. */
function handle_setup_contact(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-save-contact', 'iguardian_setup_nonce' );
	if ( defined( 'IGUARDIAN_NOTIFY_EMAIL' ) ) {
		review_error( __( 'This email address is managed by your hosting configuration. Contact the person who configured it.', 'freefuture-ai-secure-monitoring' ), 409 );
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified above; is_email and the length limit below reject malformed addresses without rewriting the recipient.
	$email = isset( $_POST['iguardian_notify_email'] ) && is_string( $_POST['iguardian_notify_email'] ) ? trim( wp_unslash( $_POST['iguardian_notify_email'] ) ) : '';
	if ( strlen( $email ) > 254 || ! is_email( $email ) ) {
		review_error( __( 'Enter a valid email address for notifications.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	if ( $email !== setup_recipient() ) {
		setup_save_option( 'iguardian_mail_check', array() );
	}
	setup_save_option( 'iguardian_notify_email', $email );
	setup_redirect( 'contact_saved' );
}

/** Confirm only the current accepted test, never a submitted arbitrary email. */
function handle_setup_confirm_mail(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-confirm-notification', 'iguardian_setup_nonce' );
	$check = get_option( 'iguardian_mail_check', array() );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; only an exact match to the stored test token is accepted, with no normalization.
	$id = $_POST['iguardian_mail_test_id'] ?? '';
	if ( ! setup_mail_test_pending( $check ) || ! is_string( $id ) || ! hash_equals( $check['test_id'], $id ) ) {
		review_error( __( 'Send a new test to the current address before confirming receipt.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$check['confirmed_at'] = time();
	$check['confirmed_by'] = get_current_user_id();
	setup_save_option( 'iguardian_mail_check', $check );
	setup_redirect( 'mail_confirmed' );
}

/** A sent test is not proof of delivery. Confirmation is explicit and recipient-bound. */
function setup_mail_test_pending( $check ): bool {
	return is_array( $check ) && ( $check['recipient'] ?? '' ) === setup_recipient() && '' !== setup_recipient()
		&& true === ( $check['accepted'] ?? false ) && is_string( $check['test_id'] ?? null ) && '' !== $check['test_id']
		&& is_int( $check['sent_at'] ?? null ) && $check['sent_at'] <= time() && $check['sent_at'] > time() - DAY_IN_SECONDS;
}

function setup_mail_confirmed(): bool {
	return notification_test_confirmed();
}

/** A simple first step must never silently relax an existing blocking policy. */
function handle_setup_observe(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-start-observation', 'iguardian_setup_nonce' );
	$settings = outbound_settings();
	if ( 'enforce' === $settings['mode'] ) {
		review_error( __( 'Connection blocking is already active. Use the advanced controls to change it deliberately.', 'freefuture-ai-secure-monitoring' ), 409 );
	}
	$settings['mode'] = 'observe';
	setup_save_option( 'iguardian_outbound_settings', $settings );
	setup_redirect( 'observing' );
}

function handle_setup_storage(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-prepare-storage', 'iguardian_setup_nonce' );
	$status = provision_private_storage();
	ensure_recovery_schedule();
	setup_redirect( ! empty( $status['ready'] ) ? 'storage_ready' : 'storage_help' );
}

/**
 * Show the integration boundaries, installation checks and explicit origin rules.
 */
function render_setup_advanced(): void {
	require_reviewer();
	if ( is_multisite() ) {
		echo '<div class="notice notice-error"><p>' . esc_html__( 'This edition requires a single-site WordPress installation.', 'freefuture-ai-secure-monitoring' ) . '</p></div>';
		return;
	}
	$settings = outbound_settings();
	$modes    = array(
		'off'     => __( 'Off', 'freefuture-ai-secure-monitoring' ),
		'observe' => __( 'Observe without blocking', 'freefuture-ai-secure-monitoring' ),
		'enforce' => __( 'Block unapproved destinations', 'freefuture-ai-secure-monitoring' ),
	);
	?>
	<h3><?php esc_html_e( 'External connections: gradual activation', 'freefuture-ai-secure-monitoring' ); ?></h3>
	<p><?php esc_html_e( 'Start with observation during normal activity. Review the destinations used by updates, payments, shipping, backups and email services. Add only the origins you trust, test those integrations, then enable blocking.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<p><?php esc_html_e( 'Blocking stops HTTP API requests to origins outside the approved list before transport. It also disables automatic redirects: integrations must use the final destination URL. Allowing an origin permits every path on that origin; it does not inspect or approve the data sent.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="iguardian_save_outbound" />
		<?php wp_nonce_field( 'iguardian-save-outbound', 'iguardian_setup_nonce', false ); ?>
		<p><label for="iguardian-outbound-mode"><strong><?php esc_html_e( 'Connection control', 'freefuture-ai-secure-monitoring' ); ?></strong></label><br />
		<select name="iguardian_outbound_mode" id="iguardian-outbound-mode">
			<?php foreach ( $modes as $mode => $label ) : ?>
				<option value="<?php echo esc_attr( $mode ); ?>" <?php selected( $settings['mode'], $mode ); ?>><?php echo esc_html( $label ); ?></option>
			<?php endforeach; ?>
		</select></p>
		<p><label for="iguardian-allowed-origins"><strong><?php esc_html_e( 'Approved origins, one per line', 'freefuture-ai-secure-monitoring' ); ?></strong></label><br />
		<textarea class="large-text code" rows="5" id="iguardian-allowed-origins" name="iguardian_allowed_origins" maxlength="32768" aria-describedby="iguardian-origins-help"><?php echo esc_textarea( implode( "\n", $settings['allowed_origins'] ) ); ?></textarea></p>
		<?php // example.com addresses below are documentation placeholders, never service endpoints or default permissions. ?>
		<p id="iguardian-origins-help"><?php esc_html_e( 'Use exact origins such as https://api.example.com or https://api.example.com:8443. Do not include paths, query strings, credentials or wildcards. HTTP and HTTPS are different origins. An empty list blocks every covered connection in blocking mode.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<p><label><input type="checkbox" name="iguardian_confirm_enforce" value="1" /> <?php esc_html_e( 'When saving in blocking mode, I confirm that the approved destinations and affected integrations have been tested.', 'freefuture-ai-secure-monitoring' ); ?></label></p>
		<?php if ( 'enforce' === $settings['mode'] ) : ?>
			<p><label><input type="checkbox" name="iguardian_confirm_relax" value="1" /> <?php esc_html_e( 'If I choose observation or off, I understand that unapproved connections will no longer be blocked.', 'freefuture-ai-secure-monitoring' ); ?></label></p>
		<?php endif; ?>
		<button type="submit" class="button button-primary"><?php esc_html_e( 'Save connection controls', 'freefuture-ai-secure-monitoring' ); ?></button>
	</form>
	<?php render_setup_observations(); ?>
	<?php
}

/**
 * Present bounded diagnostic metadata separately from the export approval audit.
 */
function render_setup_observations(): void {
	$rows = outbound_observations();
	?>
	<h3><?php esc_html_e( 'Recent connection observations', 'freefuture-ai-secure-monitoring' ); ?></h3>
	<p><?php esc_html_e( 'Up to 100 entries. Entries inactive for seven days are removed on the next observation, admin visit or scheduled cleanup. Counts may span longer periods and are approximate, not a complete audit or proof of delivery. Origins can identify service providers; paths, request bodies, headers and credentials are not retained here.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php if ( ! $rows ) : ?>
		<p><?php esc_html_e( 'No observations yet. Enable observation and exercise the site’s normal integrations.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php return; ?>
	<?php endif; ?>
	<table class="widefat striped">
		<caption class="screen-reader-text"><?php esc_html_e( 'Observed connection origins and local decisions', 'freefuture-ai-secure-monitoring' ); ?></caption>
		<thead><tr>
			<th scope="col"><?php esc_html_e( 'Origin', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Explanation', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Attempts', 'freefuture-ai-secure-monitoring' ); ?></th>
			<th scope="col"><?php esc_html_e( 'Last observed', 'freefuture-ai-secure-monitoring' ); ?></th>
		</tr></thead>
		<tbody>
		<?php foreach ( $rows as $row ) : ?>
			<tr>
				<th scope="row"><code><?php echo esc_html( $row['origin'] ); ?></code></th>
				<td><?php echo esc_html( $row['reason'] ); ?></td>
				<td><?php echo esc_html( (string) $row['count'] ); ?></td>
				<td><?php echo esc_html( review_time_label( $row['last_seen'] ) ); ?></td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	<?php
}

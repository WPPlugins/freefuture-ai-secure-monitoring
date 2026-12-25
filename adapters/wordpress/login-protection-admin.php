<?php
/** Simple, explicit control of the automatic local sign-in safeguard. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

add_action( 'admin_post_iguardian_login_protection', __NAMESPACE__ . '\\handle_login_protection' );

function handle_login_protection(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-login-protection', 'iguardian_setup_nonce' );
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified above.
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- The strict allowlist below rejects altered tokens; valid actions contain no escaped characters.
	$mode = $_POST['iguardian_protection_mode'] ?? '';
	if ( ! is_string( $mode ) || ! in_array( $mode, array( 'enable', 'disable', 'configure' ), true ) ) {
		review_error( __( 'Choose a valid sign-in protection action.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Pausing requires the exact literal consent; never normalize invalid input into permission.
	if ( 'disable' === $mode && ( $_POST['iguardian_pause_confirm'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that automatic sign-in protection will be paused.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$settings = get_option( 'iguardian_login_protection', array() );
	$settings = is_array( $settings ) ? $settings : array();
	if ( 'configure' === $mode && true !== ( $settings['enabled'] ?? false ) ) {
		review_error( __( 'Sign-in protection is paused. Refresh the page before changing these settings.', 'freefuture-ai-secure-monitoring' ), 409 );
	}
	if ( 'configure' === $mode || ( 'enable' === $mode && ( isset( $_POST['iguardian_xmlrpc'] ) || isset( $_POST['iguardian_max_pause'] ) ) ) ) {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only exact strings from the two lists below are accepted. Altered or missing choices cannot change protection.
		$xmlrpc = $_POST['iguardian_xmlrpc'] ?? null;
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Checked against the exact allowlist before casting.
		$max_pause = $_POST['iguardian_max_pause'] ?? null;
		if ( ! in_array( $xmlrpc, array( '0', '1' ), true ) || ! in_array( $max_pause, array( '60', '300', '900' ), true ) ) {
			review_error( __( 'Choose a sign-in channel and a valid pause duration.', 'freefuture-ai-secure-monitoring' ), 400 );
		}
		$settings['xmlrpc'] = '1' === $xmlrpc;
		$settings['max_pause'] = (int) $max_pause;
	}
	// phpcs:enable WordPress.Security.NonceVerification.Missing
	if ( 'disable' !== $mode ) {
		if ( 'enable' === $mode && ! activity_enabled() ) {
			review_error( __( 'Start local monitoring in step 3 before enabling sign-in protection.', 'freefuture-ai-secure-monitoring' ), 409 );
		}
		try { \IGuardian\ActivityStore::initialize( private_database_path(), (int) get_current_blog_id() ); }
		catch ( \Throwable $error ) { review_error( __( 'The private archive is not ready. Your sign-in settings have not changed.', 'freefuture-ai-secure-monitoring' ), 503 ); }
	}
	$settings['enabled'] = 'disable' !== $mode;
	setup_save_option( 'iguardian_login_protection', $settings );
	wp_safe_redirect( add_query_arg( 'iguardian_login_saved', '1', review_page_url() ) . '#ig-login-protection', 303 );
	exit;
}

function render_login_protection(): void {
	$status = login_protection_status();
	$enabled = ! empty( $status['enabled'] );
	$degraded = ! empty( $status['degraded'] );
	?>
	<details id="ig-login-protection" class="ig-activity ig-control" <?php echo ! $enabled || $degraded ? 'open' : ''; ?>><summary class="ig-activity-heading"><span id="ig-login-title"><?php esc_html_e( 'Sign-in protection settings', 'freefuture-ai-secure-monitoring' ); ?></span><span class="ig-state <?php echo $enabled && ! $degraded ? 'ig-good' : 'ig-attention'; ?>"><?php echo esc_html( $enabled ? ( $degraded ? __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) : __( 'Active', 'freefuture-ai-secure-monitoring' ) ) : __( 'Not active', 'freefuture-ai-secure-monitoring' ) ); ?></span></summary><div class="ig-control-body">
		<p><?php esc_html_e( 'Repeated failed sign-ins are paused briefly and resume automatically. Your existing session and password recovery stay available.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<details>
			<summary><?php esc_html_e( 'How this protection works', 'freefuture-ai-secure-monitoring' ); ?></summary>
			<p><?php esc_html_e( 'After 20 failed sign-ins in five minutes from one connection, the first pause lasts one minute. A new pause within an hour can last longer. Attempts during a pause never extend it.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<p><?php esc_html_e( 'Browser and XML-RPC sign-ins are counted separately. People on the same network may share a pause. This safeguard does not cover custom forms, checkout, SSO or the REST API.', 'freefuture-ai-secure-monitoring' ); ?></p>
		</details>
		<?php if ( $degraded ) : ?><p class="ig-callout"><?php esc_html_e( 'Sign-in protection cannot work reliably right now. Ask support to check the hosting; you do not need to change technical settings yourself.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
		<?php if ( ! empty( $status['last_block'] ) ) : ?><p><?php esc_html_e( 'Last automatic pause:', 'freefuture-ai-secure-monitoring' ); ?> <strong><?php echo esc_html( activity_time( $status['last_block'] ) ); ?></strong></p><?php endif; ?>
		<?php if ( $enabled || activity_enabled() ) : ?>
			<?php setup_form_start( 'iguardian_login_protection', 'iguardian-login-protection' ); ?>
				<input type="hidden" name="iguardian_protection_mode" value="<?php echo $enabled ? 'configure' : 'enable'; ?>" />
				<p><label for="ig-login-channels"><strong><?php esc_html_e( 'Protected sign-ins', 'freefuture-ai-secure-monitoring' ); ?></strong></label><br />
					<select id="ig-login-channels" name="iguardian_xmlrpc" aria-describedby="ig-login-channel-advice" required>
						<option value="0" <?php selected( false, $status['xmlrpc'] ); ?>><?php esc_html_e( 'Standard WordPress login only', 'freefuture-ai-secure-monitoring' ); ?></option>
						<option value="1" <?php selected( true, $status['xmlrpc'] ); ?>><?php esc_html_e( 'Standard WordPress login and XML-RPC', 'freefuture-ai-secure-monitoring' ); ?></option>
					</select>
				</p>
				<p id="ig-login-channel-advice" class="description"><?php esc_html_e( 'XML-RPC is used by some publishing apps and remote services. Check that they still connect after enabling this option. It pauses repeated authentication failures without disabling XML-RPC.', 'freefuture-ai-secure-monitoring' ); ?></p>
				<p><label for="ig-login-duration"><strong><?php esc_html_e( 'Pause duration', 'freefuture-ai-secure-monitoring' ); ?></strong></label><br />
					<select id="ig-login-duration" name="iguardian_max_pause" required>
						<option value="60" <?php selected( 60, $status['max_pause'] ); ?>><?php esc_html_e( 'Always 1 minute', 'freefuture-ai-secure-monitoring' ); ?></option>
						<option value="300" <?php selected( 300, $status['max_pause'] ); ?>><?php esc_html_e( '1 minute, then 5 minutes', 'freefuture-ai-secure-monitoring' ); ?></option>
						<option value="900" <?php selected( 900, $status['max_pause'] ); ?>><?php esc_html_e( '1 minute, then 5, then 15 minutes', 'freefuture-ai-secure-monitoring' ); ?></option>
					</select>
				</p>
				<button type="submit" class="button button-primary"><?php echo esc_html( $enabled ? __( 'Save sign-in protection settings', 'freefuture-ai-secure-monitoring' ) : __( 'Enable automatic sign-in protection', 'freefuture-ai-secure-monitoring' ) ); ?></button>
			</form>
		<?php else : ?>
			<p><?php esc_html_e( 'Start local monitoring in step 3 before enabling sign-in protection.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php endif; ?>
		<?php if ( $enabled ) : ?>
			<?php if ( ! $degraded ) : ?><p class="ig-success"><?php esc_html_e( 'The sign-in safeguard is active. Pausing activity observation does not switch it off.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
			<details><summary><?php esc_html_e( 'Pause this safeguard', 'freefuture-ai-secure-monitoring' ); ?></summary>
			<?php setup_form_start( 'iguardian_login_protection', 'iguardian-login-protection' ); ?><input type="hidden" name="iguardian_protection_mode" value="disable" /><p><label><input type="checkbox" name="iguardian_pause_confirm" value="1" required /> <?php esc_html_e( 'I understand that repeated sign-ins will no longer be automatically paused by FreeFuture AI Secure Monitoring.', 'freefuture-ai-secure-monitoring' ); ?></label></p><button type="submit" class="button"><?php esc_html_e( 'Pause automatic sign-in protection', 'freefuture-ai-secure-monitoring' ); ?></button></form></details>
		<?php endif; ?>
		<?php $urgent_health = get_option( 'iguardian_urgent_notification_health', array() ); if ( activity_email_enabled() && is_array( $urgent_health ) && ! empty( $urgent_health['pending'] ) ) : ?><p class="ig-callout"><?php esc_html_e( 'Urgent email scheduling needs attention. The local protection and cases remain available; contact support to restore timely alerts.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
	</div></details>
	<?php
}

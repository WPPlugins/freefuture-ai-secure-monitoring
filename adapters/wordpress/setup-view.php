<?php
/** Plain-language, state-driven setup. No client-side setting changes. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

function setup_form_start( string $action, string $nonce ): void {
	echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '" />';
	wp_nonce_field( $nonce, 'iguardian_setup_nonce', false );
}

/** A visible opt-in after receipt is verified; viewing the card changes nothing. */
function render_setup_email_activation(): void {
	require_reviewer();
	if ( ! setup_mail_confirmed() || ! activity_enabled() || activity_email_enabled() ) { return; }
	echo '<div class="ig-email-activation">';
	setup_form_start( 'iguardian_activity_email_settings', 'iguardian-activity-email-settings' );
	echo '<input type="hidden" name="iguardian_activity_email_mode" value="critical" />';
	echo '<button class="button button-primary" type="submit">' . esc_html__( 'Enable critical email alerts', 'freefuture-ai-secure-monitoring' ) . '</button></form></div>';
}

function render_setup_panel(): void {
	require_reviewer();
	if ( is_multisite() ) {
		echo '<div class="notice notice-error"><p>' . esc_html__( 'This edition requires a single-site WordPress installation.', 'freefuture-ai-secure-monitoring' ) . '</p></div>';
		return;
	}
	$storage = storage_status();
	$compatible = ! version_requirements( get_bloginfo( 'version' ), PHP_VERSION );
	$archive_ready = ! empty( $storage['ready'] );
	$system_ready = $archive_ready && $compatible;
	$cron = (bool) wp_next_scheduled( RECOVERY_HOOK );
	$mail_confirmed = setup_mail_confirmed();
	$contact_ready = ! activity_email_enabled() || ( $mail_confirmed && $cron );
	$urgent_mail = get_option( 'iguardian_urgent_notification_health', array() );
	$mail_needs_attention = ! $cron || ( activity_email_enabled() && is_array( $urgent_mail ) && ! empty( $urgent_mail['pending'] ) );
	$settings = outbound_settings();
	$connections_observing = 'off' !== $settings['mode'];
	$activity = activity_status();
	$activity_open_count = 0;
	if ( ! empty( $activity['ready'] ) ) {
		try { $activity_open_count = count( array_filter( activity_page_cases(), static fn( array $row ): bool => in_array( $row['status'], array( 'new', 'planned' ), true ) ) ); }
		catch ( \Throwable $error ) { /* The activity panel reports an unavailable archive. */ }
	}
	$activity_started = ! empty( $activity['enabled'] );
	$observing = $connections_observing && $activity_started && ! empty( $activity['ready'] ) && empty( $activity['degraded'] );
	$steps = (int) $system_ready + (int) $contact_ready + (int) $observing;
	$next = ! $system_ready ? 1 : ( ! $contact_ready ? 2 : ( ! $observing ? 3 : 0 ) );
	$login = function_exists( __NAMESPACE__ . '\\login_protection_status' ) ? login_protection_status() : array();
	$login_ready = ! empty( $login['enabled'] ) && empty( $login['degraded'] );
	$activity_ready = ! empty( $activity['enabled'] ) && ! empty( $activity['ready'] ) && empty( $activity['degraded'] );
	$ai = function_exists( __NAMESPACE__ . '\\ai_dashboard_status' ) ? ai_dashboard_status() : array( 'enabled' => false, 'report' => false, 'attention' => false );
	$next_labels = array( 1 => __( 'Prepare your site automatically', 'freefuture-ai-secure-monitoring' ), 2 => __( 'Optional alert email', 'freefuture-ai-secure-monitoring' ), 3 => ( $activity_started ? __( 'See what needs checking', 'freefuture-ai-secure-monitoring' ) : __( 'Start monitoring', 'freefuture-ai-secure-monitoring' ) ) );
	$check = get_option( 'iguardian_mail_check', array() );
	$feedback = array(
		'saved' => __( 'Connection settings saved.', 'freefuture-ai-secure-monitoring' ),
		'contact_saved' => __( 'Notification address saved. Send a test to check it.', 'freefuture-ai-secure-monitoring' ),
		'mail_accepted' => __( 'The test was accepted for sending. Check the inbox and spam folder, then confirm receipt below.', 'freefuture-ai-secure-monitoring' ),
		'mail_failed' => __( 'The test could not be sent. Use the help link below to fix notifications.', 'freefuture-ai-secure-monitoring' ),
		'mail_wait' => __( 'Wait one minute before sending another notification test.', 'freefuture-ai-secure-monitoring' ),
		'mail_confirmed' => __( 'Thank you. Receipt of this test has been confirmed.', 'freefuture-ai-secure-monitoring' ),
		'observing' => __( 'Observation started. Connections continue normally; no destination is approved automatically.', 'freefuture-ai-secure-monitoring' ),
		'storage_ready' => __( 'The private archive is ready.', 'freefuture-ai-secure-monitoring' ),
		'storage_help' => __( 'The archive could not be prepared automatically. Contact support using the link below; you do not need to edit any files.', 'freefuture-ai-secure-monitoring' ),
	);
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display-only feedback, no state mutation.
	$notice = isset( $_GET['iguardian_setup'] ) && is_string( $_GET['iguardian_setup'] ) ? sanitize_key( wp_unslash( $_GET['iguardian_setup'] ) ) : '';
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reject altered feedback codes instead of normalizing them into success notices.
	if ( isset( $_GET['iguardian_setup'] ) && $notice !== $_GET['iguardian_setup'] ) { $notice = ''; }
	if ( isset( $feedback[ $notice ] ) ) {
		echo '<div class="notice notice-info" role="status"><p>' . esc_html( $feedback[ $notice ] ) . '</p></div>';
	}
	?>
	<div class="ig-setup">
		<section class="ig-intro" aria-labelledby="ig-setup-title">
			<div><p class="ig-eyebrow"><?php esc_html_e( 'YOUR SITE, AT A GLANCE', 'freefuture-ai-secure-monitoring' ); ?></p>
			<h2 id="ig-setup-title"><?php echo esc_html( $activity_open_count > 0 ? __( 'Some activity needs your attention.', 'freefuture-ai-secure-monitoring' ) : ( 3 === $steps ? __( 'Your protection, at a glance.', 'freefuture-ai-secure-monitoring' ) : __( 'Let’s get your site ready.', 'freefuture-ai-secure-monitoring' ) ) ); ?></h2>
			<p><?php esc_html_e( 'See what is active and what still needs attention. You can manage this site on your own, without editing code.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php if ( $activity_open_count > 0 ) : ?><a class="ig-attention-link" href="#ig-activity"><?php
			/* translators: %d: number of open activity cases. */
			echo esc_html( sprintf( __( '%d activity cases need your review', 'freefuture-ai-secure-monitoring' ), $activity_open_count ) );
			?> →</a><?php elseif ( $next > 0 ) : ?><a class="ig-attention-link" href="<?php echo esc_url( 3 === $next && $activity_started ? '#ig-activity' : '#ig-step-' . $next ); ?>"><?php echo esc_html( $next_labels[ $next ] ); ?> →</a><?php elseif ( ! $login_ready ) : ?><a class="ig-attention-link" href="#ig-login-protection"><?php esc_html_e( 'Check sign-in protection', 'freefuture-ai-secure-monitoring' ); ?> →</a><?php endif; ?></div>
			<p class="ig-progress"><strong><?php echo esc_html( (string) $steps ); ?><span> / 3</span></strong><?php esc_html_e( 'setup steps completed', 'freefuture-ai-secure-monitoring' ); ?></p>
		</section>
		<div class="ig-coverage" aria-label="<?php esc_attr_e( 'Current coverage', 'freefuture-ai-secure-monitoring' ); ?>">
			<section class="ig-card"><span class="ig-state <?php echo $login_ready ? 'ig-good' : 'ig-attention'; ?>"><?php echo esc_html( $login_ready ? __( 'Active', 'freefuture-ai-secure-monitoring' ) : ( ! empty( $login['enabled'] ) ? __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) : __( 'To activate', 'freefuture-ai-secure-monitoring' ) ) ); ?></span><h3><?php esc_html_e( 'Sign-in protection', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php esc_html_e( 'Temporarily pauses repeated failures on the login page and optionally on XML-RPC.', 'freefuture-ai-secure-monitoring' ); ?></p><a href="#ig-login-protection"><?php echo esc_html( $login_ready ? __( 'Manage', 'freefuture-ai-secure-monitoring' ) : __( 'Check what is needed', 'freefuture-ai-secure-monitoring' ) ); ?> →</a></section>
			<section class="ig-card"><span class="ig-state <?php echo $activity_ready ? 'ig-good' : 'ig-attention'; ?>"><?php echo esc_html( $activity_ready ? __( 'Monitoring active', 'freefuture-ai-secure-monitoring' ) : ( ! empty( $activity['enabled'] ) ? __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) : __( 'To activate', 'freefuture-ai-secure-monitoring' ) ) ); ?></span><h3><?php esc_html_e( 'Changes and email activity', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php esc_html_e( 'Flags sensitive account changes and unusual email sending activity in WordPress.', 'freefuture-ai-secure-monitoring' ); ?></p><p class="ig-card-note"><?php echo esc_html( ! $mail_confirmed ? __( 'Email alerts still need confirmation.', 'freefuture-ai-secure-monitoring' ) : ( $mail_needs_attention ? __( 'Email delivery needs attention.', 'freefuture-ai-secure-monitoring' ) : ( activity_email_enabled() ? __( 'Email alerts enabled.', 'freefuture-ai-secure-monitoring' ) : __( 'Email summaries are paused.', 'freefuture-ai-secure-monitoring' ) ) ) ); ?></p><?php render_setup_email_activation(); ?><a href="<?php echo $activity_started ? '#ig-activity' : '#ig-step-3'; ?>"><?php echo esc_html( $activity_started ? __( 'See what needs checking', 'freefuture-ai-secure-monitoring' ) : __( 'Start monitoring', 'freefuture-ai-secure-monitoring' ) ); ?> →</a></section>
			<section class="ig-card"><span class="ig-state <?php echo $ai['attention'] ? 'ig-attention' : ( $ai['enabled'] ? 'ig-good' : 'ig-neutral' ); ?>"><?php echo esc_html( $ai['attention'] ? __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) : ( $ai['enabled'] ? ( $ai['report'] ? __( 'Report available', 'freefuture-ai-secure-monitoring' ) : __( 'First report pending', 'freefuture-ai-secure-monitoring' ) ) : __( 'Optional · not active', 'freefuture-ai-secure-monitoring' ) ) ); ?></span><h3><?php esc_html_e( 'AI review', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php esc_html_e( 'Explains the observed signals and recommends your next checks. You decide what to change.', 'freefuture-ai-secure-monitoring' ); ?></p><a href="#ig-ai"><?php echo esc_html( $ai['enabled'] ? __( 'Open AI review', 'freefuture-ai-secure-monitoring' ) : __( 'Discover and activate', 'freefuture-ai-secure-monitoring' ) ); ?> →</a></section>
			<section class="ig-card"><span class="ig-state <?php echo $archive_ready ? 'ig-good' : 'ig-attention'; ?>"><?php echo esc_html( $archive_ready ? __( 'Owner confirmation', 'freefuture-ai-secure-monitoring' ) : __( 'Exports paused', 'freefuture-ai-secure-monitoring' ) ); ?></span><h3><?php esc_html_e( 'Content exports', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php echo esc_html( $archive_ready ? __( 'Your password is required before downloading a built-in WordPress content export.', 'freefuture-ai-secure-monitoring' ) : __( 'Prepare the private archive before downloading a WordPress content export.', 'freefuture-ai-secure-monitoring' ) ); ?></p><a href="<?php echo esc_url( $archive_ready ? admin_url( 'export.php' ) : '#ig-step-1' ); ?>"><?php echo esc_html( $archive_ready ? __( 'Open exports', 'freefuture-ai-secure-monitoring' ) : __( 'Complete setup', 'freefuture-ai-secure-monitoring' ) ); ?> →</a></section>
		</div>
		<?php if ( $compatible && ( version_compare( get_bloginfo( 'version' ), '7.1.4', '<' ) || version_compare( PHP_VERSION, '8.3', '<' ) ) ) : ?><p class="ig-callout"><?php esc_html_e( 'Your site can use FreeFuture AI Secure Monitoring, but older software still needs updates. Protection does not replace them.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
		<details class="ig-onboarding" <?php echo $steps < 3 ? 'open' : ''; ?>><summary><?php echo esc_html( $steps < 3 ? __( 'Finish setup in three simple steps', 'freefuture-ai-secure-monitoring' ) : __( 'Setup completed · review settings', 'freefuture-ai-secure-monitoring' ) ); ?></summary><div class="ig-onboarding-body">
		<h2 class="ig-section-title"><?php esc_html_e( 'Guided setup', 'freefuture-ai-secure-monitoring' ); ?></h2>
		<details class="ig-step" id="ig-step-1" <?php echo 1 === $next ? 'open' : ''; ?>>
			<summary><span class="ig-number">1</span><span><?php esc_html_e( 'Prepare the private archive', 'freefuture-ai-secure-monitoring' ); ?></span><span class="ig-step-state"><?php echo esc_html( $system_ready ? __( 'Ready', 'freefuture-ai-secure-monitoring' ) : __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) ); ?></span></summary>
			<div class="ig-step-body"><p><?php esc_html_e( 'We prepare a private space on your hosting for security activity and export confirmations.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php if ( ! $compatible ) : ?><p><?php esc_html_e( 'Your hosting needs a WordPress or PHP update. Support can help you arrange it.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
			<?php if ( $archive_ready ) : ?><p class="ig-success"><?php esc_html_e( 'The private archive is available. You do not need to configure anything here.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php elseif ( 'sqlite_version' === $storage['code'] ) : ?><div class="ig-callout"><strong><?php esc_html_e( 'Your hosting needs a database update', 'freefuture-ai-secure-monitoring' ); ?></strong><p><?php esc_html_e( 'The database module is present, but its version cannot run these controls. We checked this before preparing the archive. Use the help link below: support can arrange the hosting update, then finish setup. You do not need to change permissions or edit files.', 'freefuture-ai-secure-monitoring' ); ?></p></div>
			<?php elseif ( 'moved' === $storage['code'] ) : ?><p><?php esc_html_e( 'The site has moved. Ask support to reconnect the existing archive.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php else : ?>
				<?php setup_form_start( 'iguardian_prepare_storage', 'iguardian-prepare-storage' ); ?>
				<button class="button button-primary" type="submit"><?php esc_html_e( 'Prepare automatically', 'freefuture-ai-secure-monitoring' ); ?></button></form>
				<p><?php esc_html_e( 'If this step cannot complete, ask for help below. Exports stay paused; do not change server permissions yourself.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php endif; ?></div>
		</details>
		<details class="ig-step" id="ig-step-2" <?php echo 2 === $next ? 'open' : ''; ?>>
			<summary><span class="ig-number">2</span><span><?php esc_html_e( 'Optional alert email', 'freefuture-ai-secure-monitoring' ); ?></span><span class="ig-step-state"><?php echo esc_html( $contact_ready ? __( 'Ready', 'freefuture-ai-secure-monitoring' ) : __( 'To complete', 'freefuture-ai-secure-monitoring' ) ); ?></span></summary>
			<div class="ig-step-body"><p><?php esc_html_e( 'Choose the email address where you want to receive alerts. Send a test and confirm that it arrived.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php if ( defined( 'IGUARDIAN_NOTIFY_EMAIL' ) ) : ?><p><?php esc_html_e( 'Notification address managed by your hosting configuration:', 'freefuture-ai-secure-monitoring' ); ?> <strong><?php echo esc_html( setup_recipient() ); ?></strong></p>
			<?php else : ?>
				<?php setup_form_start( 'iguardian_save_contact', 'iguardian-save-contact' ); ?>
				<label for="ig-notify-email"><strong><?php esc_html_e( 'Email for alerts', 'freefuture-ai-secure-monitoring' ); ?></strong></label>
				<div class="ig-input-row"><input type="email" id="ig-notify-email" name="iguardian_notify_email" maxlength="254" required value="<?php echo esc_attr( setup_recipient() ); ?>" /><button class="button" type="submit"><?php esc_html_e( 'Save address', 'freefuture-ai-secure-monitoring' ); ?></button></div></form>
			<?php endif; ?>
			<div class="ig-mail-actions"><?php setup_form_start( 'iguardian_test_notification', 'iguardian-test-notification' ); ?><button class="button <?php echo $mail_confirmed ? '' : 'button-primary'; ?>" type="submit"><?php esc_html_e( 'Send a test email', 'freefuture-ai-secure-monitoring' ); ?></button></form>
			<?php if ( ! $mail_confirmed && setup_mail_test_pending( $check ) ) : ?>
				<?php setup_form_start( 'iguardian_confirm_notification', 'iguardian-confirm-notification' ); ?><input type="hidden" name="iguardian_mail_test_id" value="<?php echo esc_attr( $check['test_id'] ); ?>" /><button class="button button-primary" type="submit"><?php esc_html_e( 'I received the test email', 'freefuture-ai-secure-monitoring' ); ?></button></form>
			<?php endif; ?></div>
			<p><?php echo esc_html( $mail_confirmed ? __( 'You confirmed receipt of the test at this address. This does not guarantee delivery of every future alert.', 'freefuture-ai-secure-monitoring' ) : __( 'After sending, check the inbox and spam folder. Then return here and confirm receipt. Sending alone does not prove that the email arrived.', 'freefuture-ai-secure-monitoring' ) ); ?></p>
			<?php if ( ! $cron ) : ?><p class="ig-callout"><?php esc_html_e( 'Automatic notification retries need attention. Contact support to complete this step.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
			<p class="ig-muted"><?php esc_html_e( 'Automatic retries depend on your site’s scheduled tasks. Alerts in this plugin are sent by email; phone push notifications are not included.', 'freefuture-ai-secure-monitoring' ); ?></p>
			</div>
		</details>
		<details class="ig-step" id="ig-step-3" <?php echo 3 === $next && 3 !== $steps ? 'open' : ''; ?>>
			<summary><span class="ig-number">3</span><span><?php echo esc_html( $activity_started ? __( 'Monitoring active', 'freefuture-ai-secure-monitoring' ) : __( 'Start monitoring', 'freefuture-ai-secure-monitoring' ) ); ?></span><span class="ig-step-state"><?php echo esc_html( $observing ? __( 'Active', 'freefuture-ai-secure-monitoring' ) : ( $activity_started ? __( 'Needs attention', 'freefuture-ai-secure-monitoring' ) : __( 'To complete', 'freefuture-ai-secure-monitoring' ) ) ); ?></span></summary>
			<div class="ig-step-body"><p><?php esc_html_e( 'We check the starting situation and watch for sensitive account changes, sign-ins and unusual email activity. Your site keeps working.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php if ( ! $activity_started ) : ?><?php setup_form_start( 'iguardian_start_monitoring', 'iguardian-start-monitoring' ); ?><p><label><input type="checkbox" name="iguardian_enable_login_protection" value="1" checked /> <?php esc_html_e( 'Protect sign-ins automatically when repeated attempts fail.', 'freefuture-ai-secure-monitoring' ); ?></label></p><?php render_activity_email_choice(); ?><button class="button button-primary" type="submit"><?php esc_html_e( 'Start recommended protection', 'freefuture-ai-secure-monitoring' ); ?></button></form>
			<?php else : ?><p<?php echo $observing ? ' class="ig-success"' : ''; ?>><?php esc_html_e( 'Local monitoring is active. Review the initial situation and recommended actions below.', 'freefuture-ai-secure-monitoring' ); ?></p><?php if ( ! empty( $activity['degraded'] ) || empty( $activity['ready'] ) ) : ?><p class="ig-callout"><?php esc_html_e( 'Some activity may not have been analysed.', 'freefuture-ai-secure-monitoring' ); ?> <?php esc_html_e( 'A delayed check or a collection problem can leave gaps. No open cases does not mean that everything is safe.', 'freefuture-ai-secure-monitoring' ); ?></p><p><a class="button" href="#ig-activity"><?php esc_html_e( 'See what needs checking', 'freefuture-ai-secure-monitoring' ); ?> →</a></p><?php endif; ?><?php endif; ?>
			<?php if ( 'enforce' === $settings['mode'] ) : ?><p><?php esc_html_e( 'You already enabled connection blocking. This guide keeps your existing rules.', 'freefuture-ai-secure-monitoring' ); ?></p><?php elseif ( $connections_observing ) : ?><p><?php esc_html_e( 'Connections are observed without blocking. Any later blocking policy is a separate, deliberate choice.', 'freefuture-ai-secure-monitoring' ); ?></p><?php else : ?><p><?php esc_html_e( 'External connection monitoring is not active.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
			<p><?php esc_html_e( 'You can also activate the optional AI review below. It explains the signals and suggests checks; you choose any changes.', 'freefuture-ai-secure-monitoring' ); ?> <a href="#ig-ai"><?php esc_html_e( 'Go to AI review', 'freefuture-ai-secure-monitoring' ); ?> →</a></p>
			</div>
		</details>
		</div></details>
		<?php if ( function_exists( __NAMESPACE__ . '\\render_ai_panel' ) ) { render_ai_panel(); } ?>
		<?php if ( function_exists( __NAMESPACE__ . '\\render_account_guard_panel' ) ) { render_account_guard_panel(); } ?>
		<?php if ( function_exists( __NAMESPACE__ . '\\render_file_integrity_panel' ) ) { render_file_integrity_panel(); } ?>
		<?php render_activity_panel(); ?>
		<?php if ( function_exists( __NAMESPACE__ . '\\render_login_protection' ) ) { render_login_protection(); } ?>
		<section class="ig-help"><div><h3><?php esc_html_e( 'Stuck? We’ll help you finish.', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php esc_html_e( 'Tell support which step needs attention. Do not send passwords, private keys or a copy of the archive.', 'freefuture-ai-secure-monitoring' ); ?></p></div><a class="button" href="https://www.freefuture.eu/assistenza/richiesta/?progetto=sicurezzaai.it"><?php esc_html_e( 'Get help with setup', 'freefuture-ai-secure-monitoring' ); ?></a></section>
		<details class="ig-advanced"><summary><?php esc_html_e( 'Coverage details and advanced controls', 'freefuture-ai-secure-monitoring' ); ?></summary>
		<?php if ( $compatible && ( version_compare( get_bloginfo( 'version' ), '7.1.4', '<' ) || version_compare( PHP_VERSION, '8.3', '<' ) ) ) : ?>
		<div class="ig-callout"><strong><?php esc_html_e( 'Compatible with FreeFuture AI Secure Monitoring; updates still matter', 'freefuture-ai-secure-monitoring' ); ?></strong><p><?php esc_html_e( 'This site meets the plugin’s minimum requirements and can use the available controls. Ask your technician to plan WordPress and PHP updates. Compatibility is not a security assessment, and FreeFuture AI Secure Monitoring does not repair vulnerabilities in older software.', 'freefuture-ai-secure-monitoring' ); ?></p></div>
		<?php endif; ?>
		<p><?php echo esc_html( 'enforce' === $settings['mode'] ? __( 'External connection blocking is active for WordPress connections outside your approved list.', 'freefuture-ai-secure-monitoring' ) : ( $connections_observing ? __( 'External connections are observed, without blocking.', 'freefuture-ai-secure-monitoring' ) : __( 'External connection monitoring is not active.', 'freefuture-ai-secure-monitoring' ) ) ); ?></p>
		<?php if ( ! $archive_ready ) :
			$diagnostic = storage_provision_diagnostic();
			$storage_code = 'missing' === $storage['code'] ? ( $diagnostic['code'] ?? $storage['code'] ) : $storage['code'];
			$storage_reasons = array(
				'extension' => __( 'The hosting needs the PHP PDO SQLite module for this archive.', 'freefuture-ai-secure-monitoring' ),
				'sqlite_version' => __( 'The SQLite library used by PHP is too old or its version could not be verified. A recent PHP version alone does not guarantee a compatible database library.', 'freefuture-ai-secure-monitoring' ),
				'unsupported' => __( 'Automatic setup needs a single-site installation and PHP POSIX support on Linux.', 'freefuture-ai-secure-monitoring' ),
				'unsafe' => __( 'The private location could not pass the ownership and permission checks. Support must check the hosting layout.', 'freefuture-ai-secure-monitoring' ),
				'moved' => __( 'The site has moved. Ask support to reconnect the existing archive.', 'freefuture-ai-secure-monitoring' ),
				'missing' => __( 'The private archive has not been prepared or is no longer available.', 'freefuture-ai-secure-monitoring' ),
				'write_failed' => __( 'WordPress could not save the private archive configuration.', 'freefuture-ai-secure-monitoring' ),
				'unavailable' => __( 'The hosting could not open the private archive. Support needs to check storage access and database availability.', 'freefuture-ai-secure-monitoring' ),
			);
			?>
			<h3><?php esc_html_e( 'Technical details for support', 'freefuture-ai-secure-monitoring' ); ?></h3>
			<p><?php echo esc_html( $storage_reasons[ $storage_code ] ?? $storage_reasons['unavailable'] ); ?></p>
			<p><?php esc_html_e( 'Archive diagnostic code:', 'freefuture-ai-secure-monitoring' ); ?> <code><?php echo esc_html( isset( $storage_reasons[ $storage_code ] ) ? $storage_code : 'unavailable' ); ?></code></p>
			<?php if ( 'sqlite_version' === $storage['code'] ) : $sqlite_runtime = storage_sqlite_runtime(); ?>
			<p><?php
			/* translators: 1: detected SQLite library version, 2: minimum supported SQLite library version. */
			printf( esc_html__( 'SQLite: detected %1$s; required %2$s or later in both web PHP and scheduled tasks.', 'freefuture-ai-secure-monitoring' ), esc_html( $sqlite_runtime['version'] ?: __( 'unknown version', 'freefuture-ai-secure-monitoring' ) ), esc_html( MIN_SQLITE_VERSION ) );
			?></p>
			<?php endif; ?>
		<?php endif; ?>
		<p><?php esc_html_e( 'Native WordPress exports and connections through the WordPress HTTP API are covered as described above. Other export plugins, direct database access, direct cURL/SMTP and server commands need separate integrations.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php render_setup_advanced(); ?>
		</details>
	</div>
	<?php
}

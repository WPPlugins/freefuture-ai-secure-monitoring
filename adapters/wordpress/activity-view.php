<?php
/** Plain-language observations, evidence and administrator-owned action plans. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

function activity_case_states(): array {
	return array( 'new' => __( 'To review', 'freefuture-ai-secure-monitoring' ), 'planned' => __( 'Intervention planned', 'freefuture-ai-secure-monitoring' ), 'expected' => __( 'Recognised activity', 'freefuture-ai-secure-monitoring' ), 'resolved' => __( 'Intervention verified by administrator', 'freefuture-ai-secure-monitoring' ) );
}
function activity_executors(): array {
	return array( 'unassigned' => __( 'To decide', 'freefuture-ai-secure-monitoring' ), 'administrator' => __( 'Site administrator', 'freefuture-ai-secure-monitoring' ), 'technician' => __( 'Chosen technician', 'freefuture-ai-secure-monitoring' ), 'hosting' => __( 'Hosting support', 'freefuture-ai-secure-monitoring' ) );
}
function activity_priority_label( string $severity ): string {
	return array( 'high' => __( 'Review soon', 'freefuture-ai-secure-monitoring' ), 'medium' => __( 'Review recommended', 'freefuture-ai-secure-monitoring' ), 'info' => __( 'Initial check', 'freefuture-ai-secure-monitoring' ) )[ $severity ] ?? __( 'To review', 'freefuture-ai-secure-monitoring' );
}
function activity_time( $timestamp ): string {
	return is_numeric( $timestamp ) && (int) $timestamp > 0 ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $timestamp ) : __( 'Not yet available', 'freefuture-ai-secure-monitoring' );
}
function activity_user_label( int $id ): string {
	if ( $id < 1 ) { return __( 'Not identified', 'freefuture-ai-secure-monitoring' ); }
	$user = get_userdata( $id );
	/* translators: %d: numeric WordPress account ID; the account is no longer available. */
	return $user ? $user->display_name . ' (#' . $id . ')' : sprintf( __( 'Account #%d (no longer available)', 'freefuture-ai-secure-monitoring' ), $id );
}

/** Reuse the bounded case list in the page summary and detailed panel. */
function activity_page_cases(): array {
	static $cases = null;
	if ( null === $cases ) { $cases = activity_store()->incidents( null, 500 ); }
	return $cases;
}

/** Only allowlisted numeric/boolean evidence is presented, never arbitrary log text. */
function activity_evidence_lines( array $evidence ): array {
	$labels = array(
		'user_id' => __( 'Account involved', 'freefuture-ai-secure-monitoring' ), 'actor_id' => __( 'Account used for the change', 'freefuture-ai-secure-monitoring' ),
		'user_ids' => __( 'Accounts to check', 'freefuture-ai-secure-monitoring' ), 'added_ids' => __( 'New privileged accounts', 'freefuture-ai-secure-monitoring' ), 'removed_ids' => __( 'Accounts no longer privileged', 'freefuture-ai-secure-monitoring' ), 'changed_ids' => __( 'Accounts with changed privileges', 'freefuture-ai-secure-monitoring' ),
		'login_user_id' => __( 'Account used to sign in', 'freefuture-ai-secure-monitoring' ), 'admin_user_id' => __( 'Administrator account affected', 'freefuture-ai-secure-monitoring' ),
		'login_failed' => __( 'Failed sign-in attempts', 'freefuture-ai-secure-monitoring' ), 'login_success' => __( 'Observed successful sign-ins', 'freefuture-ai-secure-monitoring' ), 'mail_attempt' => __( 'Email sending requests (not deliveries)', 'freefuture-ai-secure-monitoring' ),
		'source_count' => __( 'Estimated sources', 'freefuture-ai-secure-monitoring' ),
		'pause_seconds' => __( 'Pause in seconds', 'freefuture-ai-secure-monitoring' ),
		'channel' => __( 'Sign-in channel', 'freefuture-ai-secure-monitoring' ),
		'threshold' => __( 'Signal threshold', 'freefuture-ai-secure-monitoring' ), 'baseline_mail_max' => __( 'Highest email count in the approved reference', 'freefuture-ai-secure-monitoring' ), 'baseline_samples' => __( 'Reference periods observed', 'freefuture-ai-secure-monitoring' ),
		'window_start' => __( 'Observation period starts', 'freefuture-ai-secure-monitoring' ), 'window_end' => __( 'Observation period ends', 'freefuture-ai-secure-monitoring' ), 'snapshot_at' => __( 'Situation checked at', 'freefuture-ai-secure-monitoring' ),
		'baseline_approved_at' => __( 'Reference approved at', 'freefuture-ai-secure-monitoring' ), 'related_login_at' => __( 'Related sign-in time', 'freefuture-ai-secure-monitoring' ), 'related_admin_at' => __( 'Related account change time', 'freefuture-ai-secure-monitoring' ),
		'https' => __( 'HTTPS detected', 'freefuture-ai-secure-monitoring' ), 'registration_open' => __( 'Public account registration enabled', 'freefuture-ai-secure-monitoring' ), 'default_role_privileged' => __( 'New accounts receive privileged access', 'freefuture-ai-secure-monitoring' ), 'complete' => __( 'Privileged account inventory complete', 'freefuture-ai-secure-monitoring' ), 'is_admin' => __( 'Account has site administration access', 'freefuture-ai-secure-monitoring' ),
	);
	$users = array( 'user_id', 'actor_id', 'login_user_id', 'admin_user_id' );
	$lists = array( 'user_ids', 'added_ids', 'removed_ids', 'changed_ids' );
	$times = array( 'window_start', 'window_end', 'snapshot_at', 'baseline_approved_at', 'related_login_at', 'related_admin_at' );
	$lines = array();
	foreach ( $labels as $key => $label ) {
		if ( ! array_key_exists( $key, $evidence ) ) { continue; }
		$value = $evidence[ $key ];
		if ( 'channel' === $key && in_array( $value, array( 'wp_login', 'xmlrpc' ), true ) ) {
			$value = 'xmlrpc' === $value ? 'XML-RPC' : 'wp-login.php';
		} elseif ( in_array( $key, $lists, true ) && is_array( $value ) ) {
			$names = array();
			foreach ( array_slice( $value, 0, 100 ) as $id ) { if ( is_int( $id ) && $id > 0 ) { $names[] = activity_user_label( $id ); } }
			$value = $names ? implode( ', ', $names ) : __( 'None observed', 'freefuture-ai-secure-monitoring' );
		} elseif ( in_array( $key, $users, true ) && is_int( $value ) ) { $value = activity_user_label( $value );
		} elseif ( in_array( $key, $times, true ) && is_int( $value ) ) { $value = activity_time( $value );
		} elseif ( is_bool( $value ) ) { $value = $value ? __( 'Yes', 'freefuture-ai-secure-monitoring' ) : __( 'No', 'freefuture-ai-secure-monitoring' );
		} elseif ( is_int( $value ) ) { $value = number_format_i18n( $value );
		} else { continue; }
		$lines[ $label ] = $value;
	}
	return $lines;
}

function render_activity_panel(): void {
	require_reviewer();
	$health = activity_status();
	$notices = array(
		'started' => __( 'Local observation has started. Review the initial situation below; it is not automatically trusted.', 'freefuture-ai-secure-monitoring' ),
		'unavailable' => __( 'Observation needs attention. Some data may be missing. Use the help link to complete the setup.', 'freefuture-ai-secure-monitoring' ),
		'checked' => __( 'The local check has finished. Review the observations below.', 'freefuture-ai-secure-monitoring' ),
		'wait' => __( 'Wait one minute before requesting another check.', 'freefuture-ai-secure-monitoring' ),
		'decision_saved' => __( 'Your decision has been recorded. No repair, permission change or message to another person has been performed.', 'freefuture-ai-secure-monitoring' ),
		'baseline_saved' => __( 'The reference period was approved. Future activity will be compared with this fixed reference.', 'freefuture-ai-secure-monitoring' ),
		'traffic_saved' => __( 'Location settings saved. The change applies to future observations.', 'freefuture-ai-secure-monitoring' ),
		'email_saved' => __( 'Email summary preferences saved. Summaries require a confirmed recipient.', 'freefuture-ai-secure-monitoring' ),
		'reference_resumed' => __( 'Collection of reference periods has resumed after your review. Existing approved limits have not changed.', 'freefuture-ai-secure-monitoring' ),
		'paused' => __( 'New activity collection is paused. Existing export and connection controls keep their settings.', 'freefuture-ai-secure-monitoring' ),
	);
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only feedback/filter navigation.
	$notice = isset( $_GET['iguardian_activity'] ) && is_string( $_GET['iguardian_activity'] ) ? sanitize_key( wp_unslash( $_GET['iguardian_activity'] ) ) : '';
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Reject altered feedback codes instead of normalizing them into success notices.
	if ( isset( $_GET['iguardian_activity'] ) && $notice !== $_GET['iguardian_activity'] ) { $notice = ''; }
	?>
	<section id="ig-activity" class="ig-activity" aria-labelledby="ig-activity-title">
	<div class="ig-activity-heading"><div><p class="ig-eyebrow"><?php esc_html_e( 'CHECK WHAT NEEDS ATTENTION', 'freefuture-ai-secure-monitoring' ); ?></p><h2 id="ig-activity-title"><?php esc_html_e( 'What needs your attention', 'freefuture-ai-secure-monitoring' ); ?></h2></div><span class="ig-state <?php echo ! empty( $health['degraded'] ) ? 'ig-attention' : 'ig-neutral'; ?>"><?php echo esc_html( empty( $health['enabled'] ) ? __( 'Observation paused', 'freefuture-ai-secure-monitoring' ) : ( ! empty( $health['degraded'] ) ? __( 'Incomplete observation', 'freefuture-ai-secure-monitoring' ) : __( 'Local observation', 'freefuture-ai-secure-monitoring' ) ) ); ?></span></div>
	<?php if ( isset( $notices[ $notice ] ) ) : ?><div class="ig-callout" role="status"><?php echo esc_html( $notices[ $notice ] ); ?></div><?php endif; ?>
	<p><?php esc_html_e( 'These checks run on your site without waiting for AI. Review unfamiliar activity, then decide whether to handle it yourself or ask for help.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php if ( empty( $health['enabled'] ) ) : ?>
		<p><?php esc_html_e( 'Start monitoring in step 3. Any earlier observations remain available here while monitoring is paused.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php elseif ( ! empty( $health['degraded'] ) ) : ?>
		<p class="ig-callout"><strong><?php esc_html_e( 'Some activity may not have been analysed.', 'freefuture-ai-secure-monitoring' ); ?></strong> <?php esc_html_e( 'A delayed check or a collection problem can leave gaps. No open cases does not mean that everything is safe.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php endif; ?>
	<?php if ( ! empty( $health['enabled'] ) ) : ?>
		<div class="ig-activity-meta"><p><?php esc_html_e( 'Last completed check:', 'freefuture-ai-secure-monitoring' ); ?> <strong><?php echo esc_html( activity_time( $health['last_analysis'] ?? 0 ) ); ?></strong></p><?php setup_form_start( 'iguardian_check_activity', 'iguardian-check-activity' ); ?><button class="button" type="submit"><?php esc_html_e( 'Check now', 'freefuture-ai-secure-monitoring' ); ?></button></form></div>
	<?php endif; ?>
	<?php
	try { $store = activity_store(); $cases = activity_page_cases(); }
	catch ( \Throwable $error ) {
		if ( ! empty( $health['enabled'] ) ) { echo '<p>' . esc_html__( 'The activity archive cannot be read right now. Previous decisions have not been replaced.', 'freefuture-ai-secure-monitoring' ) . '</p>'; }
		echo '</section>'; return;
	}
	render_traffic_monitor( $store, $health );
	$open = array_filter( $cases, static fn( array $row ): bool => in_array( $row['status'], array( 'new', 'planned' ), true ) );
	$urgent = count( array_filter( $open, static fn( array $row ): bool => 'high' === $row['severity'] ) );
	?>
	<div class="ig-case-totals"><p><strong><?php echo esc_html( (string) count( $open ) ); ?></strong> <?php esc_html_e( 'open cases', 'freefuture-ai-secure-monitoring' ); ?></p><p><strong><?php echo esc_html( (string) $urgent ); ?></strong> <?php esc_html_e( 'to review soon', 'freefuture-ai-secure-monitoring' ); ?></p></div>
	<?php
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display-only filter.
	$filter = isset( $_GET['iguardian_cases'] ) && 'closed' === $_GET['iguardian_cases'] ? 'closed' : 'open';
	$visible = array_values( array_filter( $cases, static fn( array $row ): bool => ( 'open' === $filter ) === in_array( $row['status'], array( 'new', 'planned' ), true ) ) );
	usort( $visible, static function( array $a, array $b ): int { $rank = array( 'high' => 0, 'medium' => 1, 'info' => 2 ); return ( $rank[ $a['severity'] ] <=> $rank[ $b['severity'] ] ) ?: ( $b['last_seen'] <=> $a['last_seen'] ); } );
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Bounded read-only pagination.
	$page = isset( $_GET['iguardian_cases_page'] ) && is_scalar( $_GET['iguardian_cases_page'] ) ? max( 1, min( 84, absint( $_GET['iguardian_cases_page'] ) ) ) : 1;
	$page = min( $page, max( 1, (int) ceil( count( $visible ) / 6 ) ) );
	$admins = get_users( array( 'capability' => 'manage_options', 'number' => 100 ) );
	$admins = array_filter( $admins, static fn( $user ): bool => user_can( $user, 'manage_options' ) );
	?>
	<nav class="ig-case-nav" aria-label="<?php esc_attr_e( 'Case list', 'freefuture-ai-secure-monitoring' ); ?>"><a <?php echo 'open' === $filter ? 'aria-current="page"' : ''; ?> href="<?php echo esc_url( add_query_arg( 'iguardian_cases', 'open', review_page_url() ) . '#ig-activity' ); ?>"><?php esc_html_e( 'To follow up', 'freefuture-ai-secure-monitoring' ); ?></a><a <?php echo 'closed' === $filter ? 'aria-current="page"' : ''; ?> href="<?php echo esc_url( add_query_arg( 'iguardian_cases', 'closed', review_page_url() ) . '#ig-activity' ); ?>"><?php esc_html_e( 'Reviewed cases', 'freefuture-ai-secure-monitoring' ); ?></a></nav>
	<?php if ( ! $visible ) : ?><p class="ig-empty"><?php echo esc_html( 'open' === $filter ? __( 'No open alerts in the activity we could check. Keep the protections and backups up to date.', 'freefuture-ai-secure-monitoring' ) : __( 'No reviewed cases yet.', 'freefuture-ai-secure-monitoring' ) ); ?></p><?php endif; ?>
	<?php foreach ( array_slice( $visible, ( $page - 1 ) * 6, 6 ) as $case ) { render_activity_case( $case, $admins, $store ); } ?>
	<?php if ( count( $visible ) > 6 ) : ?><nav class="ig-case-nav" aria-label="<?php esc_attr_e( 'More cases', 'freefuture-ai-secure-monitoring' ); ?>">
		<?php if ( $page > 1 ) : ?><a href="<?php echo esc_url( add_query_arg( array( 'iguardian_cases' => $filter, 'iguardian_cases_page' => $page - 1 ), review_page_url() ) . '#ig-activity' ); ?>"><?php esc_html_e( 'Previous cases', 'freefuture-ai-secure-monitoring' ); ?></a><?php endif; ?>
		<?php if ( $page * 6 < count( $visible ) ) : ?><a href="<?php echo esc_url( add_query_arg( array( 'iguardian_cases' => $filter, 'iguardian_cases_page' => $page + 1 ), review_page_url() ) . '#ig-activity' ); ?>"><?php esc_html_e( 'Next cases', 'freefuture-ai-secure-monitoring' ); ?></a><?php endif; ?>
	</nav><?php endif; ?>
	<?php render_activity_reference( $store, $health ); ?>
	<p class="ig-muted"><?php esc_html_e( 'These checks cover the activity visible to the plugin. Some checks and email alerts depend on your hosting’s scheduled tasks.', 'freefuture-ai-secure-monitoring' ); ?></p>
	</section>
	<?php
}

function render_activity_case( array $case, array $admins, \IGuardian\ActivityStore $store ): void {
	$book = activity_playbook( $case['kind'] );
	$states = activity_case_states();
	$executors = activity_executors();
	$evidence = activity_evidence_lines( is_array( $case['evidence'] ) ? $case['evidence'] : array() );
	$brief = $book['title'] . "\n\n" . $book['why'] . "\n\n";
	foreach ( $evidence as $name => $value ) { $brief .= $name . ': ' . $value . "\n"; }
	$brief .= "\n" . __( 'Recommended checks:', 'freefuture-ai-secure-monitoring' ) . "\n";
	foreach ( $book['steps'] as $index => $step ) { $brief .= ( $index + 1 ) . '. ' . $step . "\n"; }
	$brief .= "\n" . __( 'Who can help:', 'freefuture-ai-secure-monitoring' ) . ' ' . $book['executor'] . "\n";
	$brief .= "\n" . __( 'How to verify the result:', 'freefuture-ai-secure-monitoring' ) . ' ' . $book['verification'];
	?>
	<article class="ig-case" id="ig-case-<?php echo esc_attr( (string) $case['id'] ); ?>">
		<div class="ig-case-heading"><span class="ig-state <?php echo 'high' === $case['severity'] ? 'ig-attention' : 'ig-neutral'; ?>"><?php echo esc_html( activity_priority_label( $case['severity'] ) ); ?></span><span class="ig-muted"><?php echo esc_html( $states[ $case['status'] ] ); ?></span></div>
		<h3><?php echo esc_html( $book['title'] ); ?></h3><p><?php echo esc_html( $book['why'] ); ?></p>
		<p class="ig-muted"><?php esc_html_e( 'Last observed:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( activity_time( $case['last_seen'] ) ); ?><?php if ( ! empty( $case['assignee'] ) ) : ?> · <?php esc_html_e( 'Responsible:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( activity_user_label( (int) $case['assignee'] ) ); ?><?php endif; ?></p>
		<?php if ( (int) ( $case['occurrences'] ?? 1 ) > 1 ) : ?><p class="ig-muted"><?php
		/* translators: %d: number of observations grouped into this activity case. */
		printf( esc_html__( '%d observations grouped in this case.', 'freefuture-ai-secure-monitoring' ), (int) $case['occurrences'] );
		?></p><?php endif; ?>
		<?php if ( ! empty( $book['steps'][0] ) ) : ?><p class="ig-case-next"><strong><?php esc_html_e( 'Next step:', 'freefuture-ai-secure-monitoring' ); ?></strong> <?php echo esc_html( $book['steps'][0] ); ?></p><?php endif; ?>
		<details><summary><?php esc_html_e( 'Review details and record your decision', 'freefuture-ai-secure-monitoring' ); ?></summary>
			<?php if ( $evidence ) : ?><dl class="ig-facts"><?php foreach ( $evidence as $name => $value ) : ?><div><dt><?php echo esc_html( $name ); ?></dt><dd><?php echo esc_html( $value ); ?></dd></div><?php endforeach; ?></dl><?php endif; ?>
			<h4><?php esc_html_e( 'What to do next', 'freefuture-ai-secure-monitoring' ); ?></h4><ol class="ig-action-steps"><?php foreach ( $book['steps'] as $step ) : ?><li><?php echo esc_html( $step ); ?></li><?php endforeach; ?></ol>
			<p><strong><?php esc_html_e( 'Who can help:', 'freefuture-ai-secure-monitoring' ); ?></strong> <?php echo esc_html( $book['executor'] ); ?></p>
			<p><strong><?php esc_html_e( 'How to verify the result:', 'freefuture-ai-secure-monitoring' ); ?></strong> <?php echo esc_html( $book['verification'] ); ?></p>
			<p class="ig-muted"><?php echo esc_html( $book['limitations'] ); ?></p>
			<h4><?php esc_html_e( 'Your decision', 'freefuture-ai-secure-monitoring' ); ?></h4>
			<?php setup_form_start( 'iguardian_review_activity', 'iguardian-review-activity' ); ?>
			<input type="hidden" name="iguardian_incident_id" value="<?php echo esc_attr( (string) $case['id'] ); ?>" /><input type="hidden" name="iguardian_incident_version" value="<?php echo esc_attr( (string) $case['version'] ); ?>" />
			<div class="ig-decision-fields">
			<label><?php esc_html_e( 'Decision', 'freefuture-ai-secure-monitoring' ); ?><select name="iguardian_case_status"><?php foreach ( $states as $value => $label ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( $case['status'], $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select></label>
			<label><?php esc_html_e( 'Responsible administrator', 'freefuture-ai-secure-monitoring' ); ?><select name="iguardian_assignee"><option value="0"><?php esc_html_e( 'To assign', 'freefuture-ai-secure-monitoring' ); ?></option><?php foreach ( $admins as $user ) : ?><option value="<?php echo esc_attr( (string) $user->ID ); ?>" <?php selected( (int) ( $case['assignee'] ?? 0 ), (int) $user->ID ); ?>><?php echo esc_html( $user->display_name ); ?></option><?php endforeach; ?></select></label>
			<label><?php esc_html_e( 'Who will carry it out', 'freefuture-ai-secure-monitoring' ); ?><select name="iguardian_executor"><?php foreach ( $executors as $value => $label ) : ?><option value="<?php echo esc_attr( $value ); ?>" <?php selected( $case['executor'] ?? 'unassigned', $value ); ?>><?php echo esc_html( $label ); ?></option><?php endforeach; ?></select></label>
			</div>
			<p><label><input type="checkbox" name="iguardian_verified_result" value="1" /> <?php esc_html_e( 'If I mark the intervention as verified, I confirm that its result was checked. FreeFuture AI Secure Monitoring has not performed or certified the repair.', 'freefuture-ai-secure-monitoring' ); ?></label></p>
			<button class="button button-primary" type="submit"><?php esc_html_e( 'Record decision', 'freefuture-ai-secure-monitoring' ); ?></button>
			<p class="ig-muted"><?php esc_html_e( 'Recording a decision does not change accounts, permissions or services, contact the assigned person or change the reference profile.', 'freefuture-ai-secure-monitoring' ); ?></p></form>
			<details class="ig-handoff"><summary><?php esc_html_e( 'Instructions to share with your technician', 'freefuture-ai-secure-monitoring' ); ?></summary><p><?php esc_html_e( 'Review this text before sharing it. It includes the observed account names and facts, but no passwords or email contents.', 'freefuture-ai-secure-monitoring' ); ?></p><textarea class="large-text" rows="8" readonly aria-label="<?php esc_attr_e( 'Intervention brief', 'freefuture-ai-secure-monitoring' ); ?>"><?php echo esc_textarea( $brief ); ?></textarea><button type="button" class="button ig-copy-brief" data-copied="<?php esc_attr_e( 'Copied. You choose whom to send it to.', 'freefuture-ai-secure-monitoring' ); ?>" data-fallback="<?php esc_attr_e( 'Text selected. Use your device’s Copy command.', 'freefuture-ai-secure-monitoring' ); ?>"><?php esc_html_e( 'Copy instructions', 'freefuture-ai-secure-monitoring' ); ?></button><span class="ig-copy-status" role="status"></span></details>
			<?php try { $history = $store->incidentHistory( (int) $case['id'], 10 ); } catch ( \Throwable $error ) { $history = array(); } ?>
			<?php if ( $history ) : ?><details><summary><?php esc_html_e( 'Decision history', 'freefuture-ai-secure-monitoring' ); ?></summary><ul><?php foreach ( $history as $entry ) : ?><li><?php echo esc_html( activity_time( $entry['at'] ?? 0 ) . ' — ' . activity_user_label( (int) ( $entry['actor'] ?? 0 ) ) . ': ' . ( $states[ $entry['to_status'] ?? '' ] ?? __( 'Decision recorded', 'freefuture-ai-secure-monitoring' ) ) ); ?></li><?php endforeach; ?></ul></details><?php endif; ?>
		</details>
	</article>
	<?php
}

/** Quiet is an available, fully functional local monitoring mode. */
function render_activity_email_choice(): void {
	$mode = activity_email_mode();
	$choices = array(
		'quiet' => __( 'Dashboard only (no activity emails)', 'freefuture-ai-secure-monitoring' ),
		'critical' => __( 'Critical events only (recommended if you want email)', 'freefuture-ai-secure-monitoring' ),
		'summary' => __( 'Critical events, unusual activity and one daily routine summary', 'freefuture-ai-secure-monitoring' ),
	);
	foreach ( $choices as $key => $label ) {
		echo '<p><label><input type="radio" name="iguardian_activity_email_mode" value="' . esc_attr( $key ) . '"' . ( $mode === $key ? ' checked' : '' ) . ' /> ' . esc_html( $label ) . '</label></p>';
	}
	echo '<p class="ig-muted">' . esc_html__( 'Every recorded case remains in the dashboard. Email requires a separately confirmed address; this does not change standard WordPress emails.', 'freefuture-ai-secure-monitoring' ) . '</p>';
}

function render_activity_reference( \IGuardian\ActivityStore $store, array $health ): void {
	try { $initial = $store->meta( 'initial_snapshot' ); $reference = $store->baseline(); $candidate = $store->baselineCandidate( time() ); $frozen = (bool) $store->meta( 'baseline_frozen' ); $notification = $store->meta( 'notification_state' ); }
	catch ( \Throwable $error ) { return; }
	?>
	<details class="ig-reference"><summary><?php esc_html_e( 'Initial situation and comparison over time', 'freefuture-ai-secure-monitoring' ); ?></summary>
	<p><?php esc_html_e( 'The initial picture records what exists, including anything that may already be wrong. It does not automatically make accounts or activity trustworthy.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php if ( is_array( $initial ) ) : ?><p><?php esc_html_e( 'Initial check:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( activity_time( $initial['captured_at'] ?? 0 ) ); ?></p><ul><?php foreach ( array_slice( $initial['admin_ids'] ?? array(), 0, 100 ) as $id ) : ?><li><?php echo esc_html( activity_user_label( (int) $id ) ); ?></li><?php endforeach; ?></ul><?php if ( empty( $initial['complete'] ) ) : ?><p class="ig-callout"><?php esc_html_e( 'The privileged account inventory is incomplete. Ask your technician to review it before trusting this picture.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?><?php endif; ?>
	<?php if ( $frozen ) : ?><p class="ig-callout"><?php esc_html_e( 'Collection of reference periods is paused after a sensitive change, unusual activity or a gap. Observations continue; an already approved reference is preserved.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php if ( ! empty( $health['enabled'] ) && empty( $health['degraded'] ) ) : ?><?php setup_form_start( 'iguardian_resume_reference', 'iguardian-resume-reference' ); ?><p><label><input type="checkbox" name="iguardian_reference_reviewed" value="1" required /> <?php esc_html_e( 'I reviewed the initial situation and the cause of the interruption. Resume collecting reference periods from now on.', 'freefuture-ai-secure-monitoring' ); ?></label></p><button class="button" type="submit"><?php esc_html_e( 'Resume after review', 'freefuture-ai-secure-monitoring' ); ?></button></form><?php endif; ?>
	<?php endif; ?>
	<?php if ( $reference ) : ?><p><strong><?php esc_html_e( 'A fixed reference period is in use.', 'freefuture-ai-secure-monitoring' ); ?></strong> <?php echo esc_html( activity_time( $reference['approved_at'] ?? 0 ) ); ?></p><p><?php esc_html_e( 'New peaks and recognised cases do not automatically raise its limits. An unfamiliar pattern is a reason to check, not proof of an attack.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php else : ?><p><strong><?php echo esc_html( ! empty( $candidate['ready'] ) ? __( 'A reference period is ready for your review.', 'freefuture-ai-secure-monitoring' ) : __( 'Still collecting reliable history.', 'freefuture-ai-secure-monitoring' ) ); ?></strong></p><p><?php esc_html_e( 'We need enough complete observation periods across several days. Sensitive changes are still flagged while this history is being collected.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php if ( ! $frozen && ! empty( $candidate['ready'] ) && ! empty( $health['enabled'] ) && empty( $health['degraded'] ) ) : ?>
		<?php setup_form_start( 'iguardian_approve_baseline', 'iguardian-approve-baseline' ); ?><p><label><input type="checkbox" name="iguardian_baseline_confirm" value="1" required /> <?php esc_html_e( 'I reviewed the initial situation and recognise the activity in this period. Use it as the comparison reference.', 'freefuture-ai-secure-monitoring' ); ?></label></p><button class="button" type="submit"><?php esc_html_e( 'Approve reference period', 'freefuture-ai-secure-monitoring' ); ?></button></form>
		<?php endif; ?>
	<?php endif; ?>
	<p class="ig-muted"><?php esc_html_e( 'Only observed WordPress activity is covered. Direct email connections, database edits, server logs and some custom sign-in systems need separate checks. Optional AI receives only a minimized summary when you activate it.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<h4><?php esc_html_e( 'Email summaries', 'freefuture-ai-secure-monitoring' ); ?></h4>
	<p><?php echo esc_html( notification_test_confirmed() ? __( 'The notification address has a confirmed test. Accepted messages are not a guarantee of inbox delivery.', 'freefuture-ai-secure-monitoring' ) : __( 'Confirm receipt of the test email in step 2 before activity summaries can be sent.', 'freefuture-ai-secure-monitoring' ) ); ?></p>
	<?php if ( is_array( $notification ) && ( 'failed' === ( $notification['status'] ?? '' ) || ! empty( $notification['daily']['failed'] ) ) ) : ?><p class="ig-callout"><?php esc_html_e( 'The latest summary could not be sent. Check the notification test or contact support. Cases remain visible in this panel.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
	<?php setup_form_start( 'iguardian_activity_email_settings', 'iguardian-activity-email-settings' ); ?><?php render_activity_email_choice(); ?><button class="button" type="submit"><?php esc_html_e( 'Save summary preferences', 'freefuture-ai-secure-monitoring' ); ?></button></form>
	<?php if ( ! empty( $health['enabled'] ) ) : ?><details><summary><?php esc_html_e( 'Pause new activity collection', 'freefuture-ai-secure-monitoring' ); ?></summary><?php setup_form_start( 'iguardian_pause_activity', 'iguardian-pause-activity' ); ?><p><label><input type="checkbox" name="iguardian_pause_confirm" value="1" required /> <?php esc_html_e( 'I understand that new activity will no longer be observed. Saved records remain in the private archive.', 'freefuture-ai-secure-monitoring' ); ?></label></p><button class="button" type="submit"><?php esc_html_e( 'Pause observation', 'freefuture-ai-secure-monitoring' ); ?></button></form></details><?php endif; ?>
	</details>
	<?php
}

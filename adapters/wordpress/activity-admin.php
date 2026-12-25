<?php
/** Administrator decisions for observations. Never executes remediation. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/activity-copy.php';
require_once __DIR__ . '/activity-view.php';

add_action( 'admin_post_iguardian_start_monitoring', __NAMESPACE__ . '\\handle_activity_enable' );
add_action( 'admin_post_iguardian_review_activity', __NAMESPACE__ . '\\handle_activity_review' );
add_action( 'admin_post_iguardian_check_activity', __NAMESPACE__ . '\\handle_activity_check' );
add_action( 'admin_post_iguardian_approve_baseline', __NAMESPACE__ . '\\handle_activity_baseline' );
add_action( 'admin_post_iguardian_pause_activity', __NAMESPACE__ . '\\handle_activity_pause' );
add_action( 'admin_post_iguardian_resume_reference', __NAMESPACE__ . '\\handle_activity_resume_reference' );
add_action( 'admin_post_iguardian_activity_email_settings', __NAMESPACE__ . '\\handle_activity_email_settings' );

/** Parse a positive form identifier without silently coercing arrays or other strings. */
function activity_post_id( string $key, bool $allow_zero = false ): int {
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- Every caller checks its action nonce before parsing identifiers.
	$raw = isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
	// These identifiers contain no escaped characters. Never repair an altered ID into another item.
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	if ( $raw !== ( $_POST[ $key ] ?? null ) || ! preg_match( $allow_zero ? '/\A(?:0|[1-9][0-9]{0,9})\z/' : '/\A[1-9][0-9]{0,9}\z/', $raw )
		|| false === filter_var( $raw, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => $allow_zero ? 0 : 1 ) ) ) ) {
		review_error( __( 'Refresh the page and choose a valid item.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	// phpcs:enable WordPress.Security.NonceVerification.Missing
	return (int) $raw;
}

function activity_admin_redirect( string $notice ): void {
	wp_safe_redirect( add_query_arg( 'iguardian_activity', $notice, review_page_url() ) . '#ig-activity', 303 );
	exit;
}

function handle_activity_enable(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-start-monitoring', 'iguardian_setup_nonce' );
	$result = activity_enable();
	if ( empty( $result['ready'] ) ) {
		activity_admin_redirect( 'unavailable' );
	}
	// The recommended-start form explicitly offers this safeguard. Older forms
	// and unchecked submissions never disable a previously enabled protection.
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; only the exact literal opts in, without normalizing altered input.
	if ( ( $_POST['iguardian_enable_login_protection'] ?? '' ) === '1' ) {
		setup_save_option( 'iguardian_login_protection', array( 'enabled' => true ) + (array) get_option( 'iguardian_login_protection', array() ) );
	}
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; only the exact literal opts into summaries, never arrays or altered tokens.
	activity_save_email_choice( true );
	// Preserve an existing blocking policy. The simple start action never relaxes it.
	$settings = outbound_settings();
	if ( 'off' === $settings['mode'] ) {
		$settings['mode'] = 'observe';
		setup_save_option( 'iguardian_outbound_settings', $settings );
	}
	activity_admin_redirect( 'started' );
}

/** Preserve an existing preference during a legacy start; new forms send explicit modes. */
function activity_save_email_choice( bool $starting ): void {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Both callers verified their nonce; accept exact tokens only.
	$mode = $_POST['iguardian_activity_email_mode'] ?? null;
	if ( null === $mode ) {
		// Legacy form explicitly offered summaries; preserve its deliberate opt-in.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Exact literal only.
		if ( ( $_POST['iguardian_activity_email_alerts'] ?? '' ) === '1' ) { $mode = 'summary'; }
		elseif ( $starting && is_array( get_option( 'iguardian_activity_email_alerts', false ) ) ) { return; }
		else { $mode = 'quiet'; }
	}
	if ( ! in_array( $mode, array( 'quiet', 'critical', 'summary' ), true ) ) { review_error( __( 'Choose a valid email preference.', 'freefuture-ai-secure-monitoring' ), 400 ); }
	setup_save_option( 'iguardian_activity_email_alerts', array( 'enabled' => 'quiet' !== $mode, 'mode' => $mode ) );
}

function handle_activity_email_settings(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-activity-email-settings', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; exact literal opt-in needs no unslashing or normalization.
	activity_save_email_choice( false );
	activity_admin_redirect( 'email_saved' );
}

/** A bounded explicit refresh; scheduling is normally handled in the background. */
function handle_activity_check(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-check-activity', 'iguardian_setup_nonce' );
	if ( ! activity_enabled() ) {
		review_error( __( 'Start observation before requesting a check.', 'freefuture-ai-secure-monitoring' ), 409 );
	}
	$key = 'iguardian_activity_check_' . get_current_user_id();
	if ( get_transient( $key ) ) {
		activity_admin_redirect( 'wait' );
	}
	set_transient( $key, 1, MINUTE_IN_SECONDS );
	activity_run_worker();
	$status = activity_status();
	activity_admin_redirect( ! empty( $status['ready'] ) && empty( $status['degraded'] ) ? 'checked' : 'unavailable' );
}

/** Assigning responsibility records a plan; it never grants WordPress privileges. */
function handle_activity_review(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-review-activity', 'iguardian_setup_nonce' );
	$id = activity_post_id( 'iguardian_incident_id' );
	$version = activity_post_id( 'iguardian_incident_version' );
	$assignee = activity_post_id( 'iguardian_assignee', true );
	$status = isset( $_POST['iguardian_case_status'] ) && is_string( $_POST['iguardian_case_status'] ) ? sanitize_key( wp_unslash( $_POST['iguardian_case_status'] ) ) : '';
	$executor = isset( $_POST['iguardian_executor'] ) && is_string( $_POST['iguardian_executor'] ) ? sanitize_key( wp_unslash( $_POST['iguardian_executor'] ) ) : '';
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
	if ( $status !== ( $_POST['iguardian_case_status'] ?? null ) || ! in_array( $status, array( 'new', 'planned', 'resolved', 'expected' ), true )
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compare the original token only to reject changes made by sanitization; only the sanitized value reaches storage.
		|| $executor !== ( $_POST['iguardian_executor'] ?? null ) || ! in_array( $executor, array( 'unassigned', 'administrator', 'technician', 'hosting' ), true ) ) {
		review_error( __( 'Choose a valid decision and who will carry it out.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	if ( $assignee > 0 ) {
		$user = get_userdata( $assignee );
		if ( ! $user || ! user_can( $user, 'manage_options' ) ) {
			review_error( __( 'Choose an existing site administrator as the responsible person. No permissions are added here.', 'freefuture-ai-secure-monitoring' ), 400 );
		}
	}
	if ( 'planned' === $status && ( 0 === $assignee || 'unassigned' === $executor ) ) {
		review_error( __( 'For a planned intervention, choose a responsible administrator and who will carry it out.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only the exact literal confirms a checked result; altered tokens must not become consent.
	if ( 'resolved' === $status && ( $_POST['iguardian_verified_result'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that the result was checked before marking the intervention as verified.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	try {
		$store = activity_store();
		$changed = $store->updateIncident( $id, $version, $status, $assignee, $executor, get_current_user_id(), time() );
	} catch ( \Throwable $error ) {
		review_error( __( 'The decision could not be saved. Nothing was changed on your site. Please try again.', 'freefuture-ai-secure-monitoring' ), 503 );
	}
	if ( ! $changed ) {
		review_error( __( 'This case changed while you were reviewing it. Refresh the page and check the latest information before saving.', 'freefuture-ai-secure-monitoring' ), 409 );
	}
	activity_admin_redirect( 'decision_saved' );
}

/** Signals a user-review prerequisite, separate from a storage failure. */
final class ActivityReviewConflict extends \RuntimeException {}

/** A reference is chosen deliberately; closing an individual case never changes it. */
function handle_activity_baseline(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-approve-baseline', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; exact literal confirmation rejects escaped or malformed tokens.
	if ( ( $_POST['iguardian_baseline_confirm'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that this period represents activity you recognise before using it as a reference.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$store = null;
	$lease = null;
	$error_message = '';
	$error_status = 503;
	try {
		$health = activity_status();
		if ( empty( $health['enabled'] ) || empty( $health['ready'] ) || ! empty( $health['degraded'] ) ) {
			throw new ActivityReviewConflict( __( 'Observation must be working and up to date before approving a reference period.', 'freefuture-ai-secure-monitoring' ) );
		}
		$store = activity_store();
		$lease = $store->acquireLease( time(), 60 );
		if ( ! $lease ) {
			throw new ActivityReviewConflict( __( 'A check is already running. Please try again shortly.', 'freefuture-ai-secure-monitoring' ) );
		}
		$candidate = $store->baselineCandidate( time() );
		if ( $store->meta( 'baseline_frozen' ) ) {
			throw new ActivityReviewConflict( __( 'Review the interruption and resume reference collection before approving a period.', 'freefuture-ai-secure-monitoring' ) );
		}
		if ( empty( $candidate['ready'] ) ) {
			throw new ActivityReviewConflict( __( 'There is not enough reliable history yet. Keep observation active and review the initial situation.', 'freefuture-ai-secure-monitoring' ) );
		}
		if ( $store->baseline() ) {
			throw new ActivityReviewConflict( __( 'A reference period has already been approved. It is not replaced automatically.', 'freefuture-ai-secure-monitoring' ) );
		}
		foreach ( $store->incidents( null, 500 ) as $incident ) {
			if ( in_array( $incident['status'], array( 'new', 'planned' ), true ) && ( 'high' === $incident['severity'] || 'initial_review' === $incident['kind'] ) ) {
				throw new ActivityReviewConflict( __( 'Review the initial situation and the high-priority cases before approving a reference period.', 'freefuture-ai-secure-monitoring' ) );
			}
		}
		$candidate['approved_at'] = time();
		$candidate['approved_by'] = get_current_user_id();
		$store->saveBaseline( $candidate );
	} catch ( ActivityReviewConflict $error ) {
		$error_message = $error->getMessage();
		$error_status = 409;
	} catch ( \Throwable $error ) {
		$error_message = __( 'The reference period could not be saved. Please try again.', 'freefuture-ai-secure-monitoring' );
	} finally {
		if ( $store && $lease ) {
			try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) { /* Lease expires without granting permissions. */ }
		}
	}
	if ( '' !== $error_message ) {
		review_error( $error_message, $error_status );
	}
	activity_admin_redirect( 'baseline_saved' );
}

function handle_activity_pause(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-pause-activity', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; only the exact literal may pause collection.
	if ( ( $_POST['iguardian_pause_confirm'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that you want to pause collection of new activity.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$settings = get_option( 'iguardian_activity_settings', array() );
	$settings = is_array( $settings ) ? $settings : array();
	$settings['enabled'] = false;
	setup_save_option( 'iguardian_activity_settings', $settings );
	// The scheduled worker retains bounded cleanup while collection is paused.
	activity_admin_redirect( 'paused' );
}

/** Resume collecting candidate history only after an explicit administrator review. */
function handle_activity_resume_reference(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-resume-reference', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce verified above; only the exact literal confirms review, without normalization.
	if ( ( $_POST['iguardian_reference_reviewed'] ?? '' ) !== '1' ) {
		review_error( __( 'Confirm that you reviewed the cause of the interruption before collecting a new reference period.', 'freefuture-ai-secure-monitoring' ), 400 );
	}
	$store = null;
	$lease = null;
	$error_message = '';
	$error_status = 503;
	try {
		$health = activity_status();
		if ( empty( $health['enabled'] ) || empty( $health['ready'] ) || ! empty( $health['degraded'] ) ) {
			throw new ActivityReviewConflict( __( 'Observation must be working and up to date before approving a reference period.', 'freefuture-ai-secure-monitoring' ) );
		}
		$store = activity_store();
		$lease = $store->acquireLease( time(), 60 );
		if ( ! $lease ) { throw new ActivityReviewConflict( __( 'A check is already running. Please try again shortly.', 'freefuture-ai-secure-monitoring' ) ); }
		foreach ( $store->incidents( null, 500 ) as $incident ) {
			if ( in_array( $incident['status'], array( 'new', 'planned' ), true ) && ( 'high' === $incident['severity'] || 'initial_review' === $incident['kind'] ) ) {
				throw new ActivityReviewConflict( __( 'Review the initial situation and the high-priority cases before approving a reference period.', 'freefuture-ai-secure-monitoring' ) );
			}
		}
		$store->setMeta( 'baseline_resume_at', time() );
		$store->setMeta( 'baseline_frozen', false );
	} catch ( ActivityReviewConflict $error ) {
		$error_message = $error->getMessage(); $error_status = 409;
	} catch ( \Throwable $error ) {
		$error_message = __( 'Reference collection could not be resumed. Please try again.', 'freefuture-ai-secure-monitoring' );
	} finally {
		if ( $store && $lease ) { try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) {} }
	}
	if ( '' !== $error_message ) { review_error( $error_message, $error_status ); }
	activity_admin_redirect( 'reference_resumed' );
}

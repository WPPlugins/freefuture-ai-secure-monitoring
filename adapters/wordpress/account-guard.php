<?php
/** Optional, narrowly scoped protection for new privileged application passwords. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

const ACCOUNT_GUARD_OPTION = 'iguardian_account_guard';
const ACCOUNT_GRANT_OPTION = 'iguardian_account_grant';
const ACCOUNT_GUARD_STATUS = 'iguardian_account_guard_status';
const ACCOUNT_GUARD_REVIEW = 'iguardian_account_guard_review';
const ACCOUNT_GRANT_TTL = 300;

add_filter( 'rest_pre_insert_application_password', __NAMESPACE__ . '\\account_guard_rest_create', 100, 2 );
// Core's non-JS POST creates the password before its later validation hook.
add_action( 'load-authorize-application.php', __NAMESPACE__ . '\\account_guard_native_create', 1 );
// Do NOT receive the item or raw generated password arguments.
add_action( 'wp_create_application_password', __NAMESPACE__ . '\\account_guard_created', 10, 1 );
add_action( 'admin_post_iguardian_account_guard', __NAMESPACE__ . '\\handle_account_guard' );

function account_guard_enabled(): bool {
	$settings = get_option( ACCOUNT_GUARD_OPTION, array() );
	return ! is_multisite() && is_array( $settings ) && true === ( $settings['enabled'] ?? false );
}

function account_guard_privileged( int $id ): bool {
	$user = $id > 0 ? get_userdata( $id ) : false;
	return $user && user_can( $user, 'manage_options' );
}

/** Never persist the cookie or its raw session token. */
function account_guard_session(): string {
	$token = wp_get_session_token();
	$id = (int) get_current_user_id();
	return $id > 0 && is_string( $token ) && '' !== $token
		? hash_hmac( 'sha256', get_current_blog_id() . ':' . $id . ':' . $token, wp_salt( 'auth' ) ) : '';
}

/** Fixed, one-slot grant; authorization for one selected user only. */
function account_guard_grant( int $target, int $now ): bool {
	$actor = (int) get_current_user_id();
	$session = account_guard_session();
	if ( ! account_guard_enabled() || ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $target )
		|| ! account_guard_privileged( $target ) || '' === $session ) { return false; }
	$grant = array( 'actor' => $actor, 'target' => $target, 'session' => $session, 'expires' => $now + ACCOUNT_GRANT_TTL, 'id' => bin2hex( random_bytes( 16 ) ) );
	return update_option( ACCOUNT_GRANT_OPTION, $grant, false ) || $grant === get_option( ACCOUNT_GRANT_OPTION, false );
}

/** The private store atomically reserves one use for a random grant ID in its five-minute window. */
function account_guard_consume( int $target, int $now ): bool {
	$grant = get_option( ACCOUNT_GRANT_OPTION, false );
	$session = account_guard_session();
	if ( ! is_array( $grant ) || '' === $session || ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $target )
		|| (int) get_current_user_id() !== ( $grant['actor'] ?? 0 ) || $target !== ( $grant['target'] ?? 0 )
		|| ! is_string( $grant['session'] ?? null ) || ! hash_equals( $grant['session'], $session )
		|| ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= $now || $grant['expires'] > $now + ACCOUNT_GRANT_TTL ) { return false; }
	if ( ! is_string( $grant['id'] ?? null ) || ! preg_match( '/\A[a-f0-9]{32}\z/D', $grant['id'] ) ) { return false; }
	try {
		$use = open_store()->reserveWindow( 'wordpress.application-grant:' . get_current_blog_id() . ':' . $grant['id'], 1, 1 );
		if ( empty( $use['allowed'] ) ) { return false; }
	} catch ( \Throwable $ignored ) { return false; }
	// Never clear someone else's newer grant. The SQLite reservation remains the authoritative one-use record.
	if ( $grant === get_option( ACCOUNT_GRANT_OPTION, false ) ) { delete_option( ACCOUNT_GRANT_OPTION ); }
	$GLOBALS['iguardian_account_guard_authorized_target'] = $target;
	return true;
}

/** Low-volume bounded local evidence. No email for a blocked attempt. */
function account_guard_record( string $property ): void {
	$now = time();
	try {
		$status = get_option( ACCOUNT_GUARD_STATUS, array() );
		$status = is_array( $status ) ? $status : array();
		if ( ( 'blocked_at' === $property && (int) ( $status[$property] ?? 0 ) > $now - 60 ) || ( 'unreviewed_at' === $property && (int) ( $status[$property] ?? 0 ) > $now - 900 && account_guard_unreviewed( $status ) ) ) { return; }
		$status[$property] = $now;
		if ( 'unreviewed_at' === $property ) { $status['marker'] = bin2hex( random_bytes( 16 ) ); }
		update_option( ACCOUNT_GUARD_STATUS, $status, false );
	} catch ( \Throwable $ignored ) { /* A diagnostic cannot change the gate decision. */ }
}

function account_guard_error(): \WP_Error {
	account_guard_record( 'blocked_at' );
	return new \WP_Error( 'iguardian_application_password_locked', __( 'New administrator application passwords are locked. Open FreeFuture AI Secure Monitoring and confirm one new connection first.', 'freefuture-ai-secure-monitoring' ), array( 'status' => 403 ) );
}

/** Only native collection POST; leave existing credentials, use, revocation and editing alone. */
function account_guard_rest_create( $prepared, $request ) {
	if ( ! account_guard_enabled() || is_wp_error( $prepared ) || 'POST' !== $request->get_method()
		|| ! preg_match( '~^/wp/v2/users/([0-9]+|me)/application-passwords/?$~D', $request->get_route(), $match ) ) { return $prepared; }
	// Use the same user parameter as the core controller. Also require an unambiguous route target.
	$raw = $request['user_id'];
	$route_id = 'me' === $match[1] ? (int) get_current_user_id() : (int) $match[1];
	$target = 'me' === $raw ? (int) get_current_user_id() : ( ( is_int( $raw ) || is_string( $raw ) && ctype_digit( $raw ) ) ? (int) $raw : 0 );
	if ( ! account_guard_privileged( $target ) && ! account_guard_privileged( $route_id ) ) { return $prepared; }
	if ( $target !== $route_id || ! account_guard_consume( $target, time() ) ) { return account_guard_error(); }
	return $prepared;
}

/** Core invokes load-authorize-application.php during the admin bootstrap, before the file's POST handling. */
function account_guard_native_create(): void {
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Inspect only control parameters; check core nonce before consuming a grant.
	if ( ! account_guard_enabled() || 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || 'authorize_application_password' !== ( $_POST['action'] ?? '' ) || ! isset( $_POST['approve'] ) || isset( $_POST['reject'] ) ) { return; }
	$target = (int) get_current_user_id();
	if ( ! account_guard_privileged( $target ) ) { return; }
	check_admin_referer( 'authorize_application_password' );
	if ( ! account_guard_consume( $target, time() ) ) {
		$error = account_guard_error();
		review_error( $error->get_error_message(), 403 );
	}
}

/** A successful unreviewed creation matters; a simple block requires no email. */
function account_guard_created( $id ): void {
	try {
		if ( ! ( account_guard_enabled() || activity_enabled() ) || ! is_numeric( $id ) || ! account_guard_privileged( (int) $id ) ) { return; }
		if ( (int) $id === ( $GLOBALS['iguardian_account_guard_authorized_target'] ?? 0 ) ) {
			unset( $GLOBALS['iguardian_account_guard_authorized_target'] );
			account_guard_record( 'approved_at' );
			return;
		}
		account_guard_record( 'unreviewed_at' );
		// This merely schedules existing background delivery; never SMTP here.
		activity_queue_urgent();
	} catch ( \Throwable $ignored ) { /* The core creation already succeeded. */ }
}

/** A separate review marker cannot overwrite a concurrently recorded new creation. */
function account_guard_unreviewed( array $status ): bool {
	return ! empty( $status['unreviewed_at'] ) && is_string( $status['marker'] ?? null ) && ( $status['marker'] !== get_option( ACCOUNT_GUARD_REVIEW, '' ) );
}

function account_guard_critical_case( int $now ): ?array {
	$status = get_option( ACCOUNT_GUARD_STATUS, array() );
	$at = is_array( $status ) ? (int) ( $status['unreviewed_at'] ?? 0 ) : 0;
	return $at > 0 && $at <= $now && account_guard_unreviewed( $status ) && $at >= $now - DAY_IN_SECONDS
		? array( 'kind' => 'account_credential', 'id' => 'account_credential:' . $status['marker'], 'severity' => 'high', 'last_seen' => $at, 'evidence' => array() ) : null;
}

/** Shared recent confirmation for deliberate sensitive dashboard operations. */
function security_confirm_password(): void {
	if ( ! review_password_transport_available() || '' === account_guard_session() ) {
		review_error( __( 'Open this dashboard over HTTPS in a signed-in browser before confirming.', 'freefuture-ai-secure-monitoring' ), 403 );
	}
	try {
		$attempt = open_store()->reserveWindow( 'wordpress.security.reauthentication:' . get_current_blog_id() . ':' . get_current_user_id(), 1, 5 );
	} catch ( \Throwable $error ) {
		review_error( __( 'The private archive is unavailable. No security setting was changed.', 'freefuture-ai-secure-monitoring' ), 503 );
		return;
	}
	if ( empty( $attempt['allowed'] ) ) { review_error( __( 'Too many confirmation attempts. Wait five minutes and try again.', 'freefuture-ai-secure-monitoring' ), 429 ); }
	// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Controller checks nonce before calling; preserve exact password for WordPress verification only.
	$password = isset( $_POST['iguardian_security_password'] ) && is_string( $_POST['iguardian_security_password'] ) && strlen( $_POST['iguardian_security_password'] ) <= 8192 ? wp_unslash( $_POST['iguardian_security_password'] ) : '';
	unset( $_POST['iguardian_security_password'], $_REQUEST['iguardian_security_password'] );
	$user = wp_get_current_user();
	$ok = '' !== $password && strlen( $password ) <= 4096 && $user->exists() && wp_check_password( $password, $user->user_pass, $user->ID );
	unset( $password );
	if ( ! $ok ) { review_error( __( 'Your WordPress password could not be verified. No security setting was changed.', 'freefuture-ai-secure-monitoring' ), 403 ); }
}

/** Prepare only the private observation schema, not a monitoring or email opt-in. */
function security_initialize_archive(): void {
	try { \IGuardian\ActivityStore::initialize( private_database_path(), (int) get_current_blog_id() ); }
	catch ( \Throwable $error ) { review_error( __( 'The private archive is unavailable. No security setting was changed.', 'freefuture-ai-secure-monitoring' ), 503 ); }
}

function handle_account_guard(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-account-guard', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified above; accept exact control tokens only.
	$action = $_POST['iguardian_guard_action'] ?? '';
	if ( ! in_array( $action, array( 'enable', 'disable', 'grant', 'review' ), true ) ) { review_error( __( 'Invalid security action.', 'freefuture-ai-secure-monitoring' ), 400 ); }
	security_confirm_password();
	if ( 'grant' === $action ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Exact digits validated; no repair of a malformed identifier.
		$raw = $_POST['iguardian_guard_target'] ?? '';
		if ( ! is_string( $raw ) || ! preg_match( '/\A[1-9][0-9]{0,17}\z/', $raw ) || ! account_guard_grant( (int) $raw, time() ) ) { review_error( __( 'No new connection was authorized. Check the user and that protection is enabled.', 'freefuture-ai-secure-monitoring' ), 403 ); }
	} elseif ( 'review' === $action ) {
		// Record only an explicit review of the currently displayed event; a later creation remains visible.
		$status = get_option( ACCOUNT_GUARD_STATUS, array() );
		if ( ! is_array( $status ) || ! account_guard_unreviewed( $status ) || $status['marker'] !== ( $_POST['iguardian_reviewed_marker'] ?? '' ) || ( $_POST['iguardian_review_confirm'] ?? '' ) !== '1' ) { review_error( __( 'Review the latest connection observation before confirming.', 'freefuture-ai-secure-monitoring' ), 409 ); }
		if ( ! update_option( ACCOUNT_GUARD_REVIEW, $status['marker'], false ) && $status['marker'] !== get_option( ACCOUNT_GUARD_REVIEW, '' ) ) { review_error( __( 'The security setting could not be saved.', 'freefuture-ai-secure-monitoring' ), 503 ); }
	} else {
		$desired = 'enable' === $action;
		if ( $desired ) { security_initialize_archive(); }
		delete_option( ACCOUNT_GRANT_OPTION );
		if ( ! update_option( ACCOUNT_GUARD_OPTION, array( 'enabled' => $desired ), false ) && array( 'enabled' => $desired ) !== get_option( ACCOUNT_GUARD_OPTION, array() ) ) { review_error( __( 'The security setting could not be saved.', 'freefuture-ai-secure-monitoring' ), 503 ); }
	}
	wp_safe_redirect( review_page_url() . '#ig-account-guard', 303 );
	exit;
}

function security_password_field(): void {
	echo '<p><label>' . esc_html__( 'Confirm with your WordPress password', 'freefuture-ai-secure-monitoring' ) . ' <input type="password" name="iguardian_security_password" autocomplete="current-password" maxlength="4096" required /></label></p>';
}

function render_account_guard_panel(): void {
	require_reviewer();
	$enabled = account_guard_enabled();
	$status = get_option( ACCOUNT_GUARD_STATUS, array() );
	$status = is_array( $status ) ? $status : array();
	$grant = get_option( ACCOUNT_GRANT_OPTION, false );
	?>
	<section id="ig-account-guard" class="ig-card"><h2><?php esc_html_e( 'Administrator connection lock', 'freefuture-ai-secure-monitoring' ); ?></h2>
	<p><strong><?php echo esc_html( $enabled ? __( 'New administrator application passwords are locked.', 'freefuture-ai-secure-monitoring' ) : __( 'Administrator connection lock is off.', 'freefuture-ai-secure-monitoring' ) ); ?></strong></p>
	<p><?php esc_html_e( 'Existing connections, login, password reset and revocation keep working. To create a new application password in WordPress, confirm one connection for the selected administrator, then complete the normal authorization within five minutes.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<p><?php esc_html_e( 'This protects supported WordPress creation forms and REST requests only. Direct server code and WP-CLI are outside its coverage. If you use only SSO or a passkey, arrange a local password or hosting recovery before enabling this lock.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php if ( ! empty( $status['blocked_at'] ) ) : ?><p><?php esc_html_e( 'Last blocked creation:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( wp_date( 'Y-m-d H:i T', (int) $status['blocked_at'] ) ); ?></p><?php endif; ?>
	<?php if ( account_guard_unreviewed( $status ) ) : ?><p class="ig-callout"><?php esc_html_e( 'A new administrator connection was created without this confirmation. Review existing application passwords; this alone does not establish an intrusion.', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( wp_date( 'Y-m-d H:i T', (int) $status['unreviewed_at'] ) ); ?></p><?php endif; ?>
	<?php if ( $enabled && is_array( $grant ) && (int) ( $grant['expires'] ?? 0 ) > time() && ( $grant['session'] ?? '' ) === account_guard_session() ) : ?><p class="ig-success"><?php esc_html_e( 'One confirmation is available in this browser session until', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( wp_date( 'H:i:s', $grant['expires'] ) ); ?></p><?php endif; ?>
	<?php if ( review_password_transport_available() ) : ?>
	<?php if ( account_guard_unreviewed( $status ) ) : ?><?php setup_form_start( 'iguardian_account_guard', 'iguardian-account-guard' ); ?><input type="hidden" name="iguardian_guard_action" value="review" /><input type="hidden" name="iguardian_reviewed_marker" value="<?php echo esc_attr( $status['marker'] ); ?>" /><p><label><input type="checkbox" required name="iguardian_review_confirm" value="1" /> <?php esc_html_e( 'I reviewed the existing application passwords and this connection observation.', 'freefuture-ai-secure-monitoring' ); ?></label></p><?php security_password_field(); ?><button type="submit" class="button"><?php esc_html_e( 'Record connection review', 'freefuture-ai-secure-monitoring' ); ?></button></form><?php endif; ?>
	<?php setup_form_start( 'iguardian_account_guard', 'iguardian-account-guard' ); ?><input type="hidden" name="iguardian_guard_action" value="<?php echo esc_attr( $enabled ? 'disable' : 'enable' ); ?>" /><?php security_password_field(); ?><button type="submit" class="button"><?php echo esc_html( $enabled ? __( 'Turn off lock', 'freefuture-ai-secure-monitoring' ) : __( 'Enable connection lock', 'freefuture-ai-secure-monitoring' ) ); ?></button></form>
	<?php if ( $enabled ) : ?><?php setup_form_start( 'iguardian_account_guard', 'iguardian-account-guard' ); ?><input type="hidden" name="iguardian_guard_action" value="grant" /><p><label><?php esc_html_e( 'Administrator user ID', 'freefuture-ai-secure-monitoring' ); ?> <input name="iguardian_guard_target" type="number" min="1" required value="<?php echo esc_attr( (string) get_current_user_id() ); ?>" /></label></p><?php security_password_field(); ?><button type="submit" class="button button-primary"><?php esc_html_e( 'Authorize one new connection', 'freefuture-ai-secure-monitoring' ); ?></button></form><?php endif; ?>
	<?php else : ?><p><?php esc_html_e( 'Use HTTPS before confirming a security action.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?></section>
	<?php
}

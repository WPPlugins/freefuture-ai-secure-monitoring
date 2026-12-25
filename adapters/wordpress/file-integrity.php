<?php
/** Bounded local comparison of selected entry points, not a malware or whole-site scan. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

const FILE_INTEGRITY_OPTION = 'iguardian_file_integrity';
const FILE_INTEGRITY_HOOK = 'iguardian_integrity_worker';
const FILE_INTEGRITY_MAX = 120;
const FILE_INTEGRITY_MAX_BYTES = 1048576;
const FILE_INTEGRITY_BATCH = 8;

add_action( 'admin_init', __NAMESPACE__ . '\\file_integrity_schedule' );
add_action( FILE_INTEGRITY_HOOK, __NAMESPACE__ . '\\file_integrity_worker' );
add_action( 'admin_post_iguardian_file_integrity', __NAMESPACE__ . '\\handle_file_integrity' );

function file_integrity_enabled(): bool {
	$settings = get_option( FILE_INTEGRITY_OPTION, array() );
	return ! is_multisite() && is_array( $settings ) && true === ( $settings['enabled'] ?? false );
}

function file_integrity_schedule(): bool {
	if ( ! file_integrity_enabled() ) { return false; }
	return (bool) wp_next_scheduled( FILE_INTEGRITY_HOOK ) || true === wp_schedule_event( time() + 300, 'iguardian_five_minutes', FILE_INTEGRITY_HOOK, array(), true );
}

/** A bounded list; no traversal of uploads, caches, DB files or config secrets. */
function file_integrity_inventory(): array {
	$files = array();
	$complete = true;
	foreach ( array( 'index.php', 'wp-login.php', 'wp-settings.php', 'xmlrpc.php', 'wp-admin/admin.php', 'wp-includes/pluggable.php', 'wp-includes/user.php', 'wp-includes/rest-api.php' ) as $entry ) {
		$files[ 'core:' . $entry ] = array( ABSPATH, $entry, true );
	}
	$plugins = get_option( 'active_plugins', array() );
	if ( ! is_array( $plugins ) || count( $plugins ) > 100 ) { $complete = false; }
	foreach ( array_slice( is_array( $plugins ) ? $plugins : array(), 0, 100 ) as $entry ) {
		if ( ! is_string( $entry ) || strlen( $entry ) > 128 || ! preg_match( '~\A[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.php\z~D', $entry ) || array_intersect( explode( '/', $entry ), array( '.', '..' ) ) ) { $complete = false; continue; }
		$files[ 'plugin:' . $entry ] = array( WP_PLUGIN_DIR, $entry, true );
	}
	foreach ( array( array( get_stylesheet(), get_stylesheet_directory() ), array( get_template(), get_template_directory() ) ) as $theme ) {
		if ( ! is_string( $theme[0] ) || ! preg_match( '/\A[A-Za-z0-9_.-]{1,100}\z/D', $theme[0] ) || in_array( $theme[0], array( '.', '..' ), true ) || ! is_string( $theme[1] ) ) { $complete = false; continue; }
		foreach ( array( 'functions.php', 'index.php', 'style.css' ) as $entry ) {
			$files[ 'theme:' . $theme[0] . '/' . $entry ] = array( $theme[1], $entry, 'style.css' === $entry );
		}
	}
	ksort( $files, SORT_STRING );
	if ( count( $files ) > FILE_INTEGRITY_MAX ) { $complete = false; $files = array_slice( $files, 0, FILE_INTEGRITY_MAX, true ); }
	return array( 'files' => $files, 'complete' => $complete, 'key' => hash( 'sha256', json_encode( array( array_keys( $files ), $complete ), JSON_THROW_ON_ERROR ) ) );
}

/** Read at most 1 MiB; never follow a file outside its canonical root. */
function file_integrity_hash( array $entry, float $deadline ): string {
	list( $root, $relative, $required ) = $entry;
	$root = realpath( $root );
	if ( false === $root ) { return 'unavailable'; }
	$path = $root . DIRECTORY_SEPARATOR . $relative;
	if ( is_link( $path ) ) { return 'unsafe'; }
	$canonical = realpath( $path );
	if ( false === $canonical ) { return ( ! $required && ! file_exists( $path ) ) ? 'missing' : 'unavailable'; }
	if ( 0 !== strpos( $canonical, rtrim( $root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR ) || ! is_file( $canonical ) || ! is_readable( $canonical ) ) { return 'unsafe'; }
	$stream = @fopen( $canonical, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only local bounded hashing, no credentials or host transport.
	if ( false === $stream ) { return 'unavailable'; }
	try {
		$before = fstat( $stream );
		if ( ! is_array( $before ) || $before['size'] < 0 || $before['size'] > FILE_INTEGRITY_MAX_BYTES ) { return 'too_large'; }
		$hash = hash_init( 'sha256' );
		$read = 0;
		while ( ! feof( $stream ) ) {
			if ( microtime( true ) > $deadline ) { return 'budget'; }
			$chunk = fread( $stream, 65536 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bounded and content discarded immediately after hashing.
			if ( false === $chunk ) { return 'unavailable'; }
			$read += strlen( $chunk );
			if ( $read > FILE_INTEGRITY_MAX_BYTES ) { return 'too_large'; }
			hash_update( $hash, $chunk );
			if ( '' === $chunk && ! feof( $stream ) ) { return 'unavailable'; }
		}
		$after = fstat( $stream );
		if ( ! is_array( $after ) || $read !== $before['size'] || $before['size'] !== $after['size'] || $before['mtime'] !== $after['mtime'] || $before['ino'] !== $after['ino'] ) { return 'changed_during_read'; }
		return hash_final( $hash );
	} finally { fclose( $stream ); } // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close local read-only stream.
}

function file_integrity_comparable( string $value ): bool {
	return 'missing' === $value || 1 === preg_match( '/\A[a-f0-9]{64}\z/D', $value );
}

/** Scheduled only; incremental state and independently approved baseline remain private. */
function file_integrity_worker(): void {
	if ( ! file_integrity_enabled() ) { return; }
	$store = null;
	$lease = null;
	try {
		$now = time();
		$store = activity_store();
		$lease = $store->acquireLease( $now, 30 );
		if ( ! $lease ) { return; }
		$inventory = file_integrity_inventory();
		$state = $store->meta( 'file_scan' );
		$state = is_array( $state ) ? $state : array();
		if ( ( $state['key'] ?? '' ) === $inventory['key'] && ! empty( $state['finished'] ) && $state['finished'] > $now - 3600 ) { return; }
		if ( ( $state['key'] ?? '' ) !== $inventory['key'] || ! empty( $state['finished'] ) || ! is_array( $state['items'] ?? null ) || (int) ( $state['started'] ?? 0 ) < $now - 7200 ) {
			$state = array( 'key' => $inventory['key'], 'items' => array(), 'started' => $now, 'finished' => 0, 'complete' => $inventory['complete'] );
		}
		$deadline = microtime( true ) + 0.25;
		$count = 0;
		foreach ( $inventory['files'] as $label => $entry ) {
			if ( isset( $state['items'][$label] ) ) { continue; }
			if ( $count++ >= FILE_INTEGRITY_BATCH || microtime( true ) > $deadline ) { break; }
			$value = file_integrity_hash( $entry, $deadline );
			// A too-slow entry is explicitly excluded for this pass; later passes retry.
			$state['items'][$label] = $value;
			if ( ! file_integrity_comparable( $value ) ) { $state['complete'] = false; }
		}
		if ( count( $state['items'] ) === count( $inventory['files'] ) ) { $state['finished'] = $now; $store->setMeta( 'file_last_scan', $state ); }
		$store->setMeta( 'file_scan', $state );
	} catch ( \Throwable $ignored ) {
		// The dashboard reports missing/stale evidence; do not make a failed read trusted.
	} finally { if ( $store && $lease ) { try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) {} } }
}

function file_integrity_digest( array $state ): string {
	return hash( 'sha256', json_encode( array( $state['key'], $state['finished'], $state['items'] ), JSON_THROW_ON_ERROR ) );
}

/** Accept only the reviewed completed scan; never rebaseline on an upgrade hook. */
function file_integrity_approve( string $digest, int $now ): bool {
	$store = null; $lease = null;
	try {
		if ( ! file_integrity_enabled() || ! preg_match( '/\A[a-f0-9]{64}\z/D', $digest ) ) { return false; }
		$store = activity_store(); $lease = $store->acquireLease( $now, 30 );
		if ( ! $lease ) { return false; }
		$s = $store->meta( 'file_scan' ); $inventory = file_integrity_inventory();
		if ( ! is_array( $s ) || empty( $s['complete'] ) || empty( $s['finished'] ) || $s['finished'] < $now - 7200 || $s['finished'] > $now
			|| (int) ( $s['started'] ?? 0 ) < $now - 7200 || $s['key'] !== $inventory['key'] || array_keys( $s['items'] ) !== array_keys( $inventory['files'] ) || ! hash_equals( file_integrity_digest( $s ), $digest ) ) { return false; }
		foreach ( $s['items'] as $value ) { if ( ! file_integrity_comparable( $value ) ) { return false; } }
		$store->setMeta( 'file_reference', array( 'approved' => $now, 'items' => $s['items'] ) );
		return true;
	} catch ( \Throwable $ignored ) { return false; }
	finally { if ( $store && $lease ) { try { $store->releaseLease( $lease ); } catch ( \Throwable $ignored ) {} } }
}

/** Include only relative labels of changed, added, missing or uncheckable entries. */
function file_integrity_changes( array $reference, array $scan ): array {
	$result = array();
	foreach ( $scan as $label => $value ) {
		if ( ! file_integrity_comparable( $value ) ) { $result[$label] = 'unavailable'; }
		elseif ( ! isset( $reference[$label] ) ) { $result[$label] = 'new'; }
		elseif ( $reference[$label] !== $value ) { $result[$label] = 'changed'; }
	}
	foreach ( $reference as $label => $value ) { if ( ! isset( $scan[$label] ) ) { $result[$label] = 'removed'; } }
	return $result;
}

function handle_file_integrity(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-file-integrity', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified above; exact submitted action only.
	$action = $_POST['iguardian_integrity_action'] ?? '';
	if ( ! in_array( $action, array( 'enable', 'disable', 'approve' ), true ) ) { review_error( __( 'Invalid security action.', 'freefuture-ai-secure-monitoring' ), 400 ); }
	security_confirm_password();
	if ( 'approve' === $action ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The digest is strictly validated against the reviewed scan.
		$digest = $_POST['iguardian_scan_digest'] ?? '';
		if ( ( $_POST['iguardian_reference_confirmed'] ?? '' ) !== '1' || ! is_string( $digest ) || ! file_integrity_approve( $digest, time() ) ) { review_error( __( 'The complete reviewed scan is no longer available. Review the latest evidence before approving.', 'freefuture-ai-secure-monitoring' ), 409 ); }
	} else {
		$enabled = 'enable' === $action;
		if ( $enabled ) { security_initialize_archive(); }
		if ( ! update_option( FILE_INTEGRITY_OPTION, array( 'enabled' => $enabled ), false ) && array( 'enabled' => $enabled ) !== get_option( FILE_INTEGRITY_OPTION, array() ) ) { review_error( __( 'The security setting could not be saved.', 'freefuture-ai-secure-monitoring' ), 503 ); }
		if ( $enabled ) { file_integrity_schedule(); }
		else { wp_unschedule_hook( FILE_INTEGRITY_HOOK ); }
	}
	wp_safe_redirect( review_page_url() . '#ig-file-integrity', 303 );
	exit;
}

function render_file_integrity_panel(): void {
	require_reviewer();
	$enabled = file_integrity_enabled(); $scan = $ref = $last = null;
	try { $store = activity_store(); $scan = $store->meta( 'file_scan' ); $ref = $store->meta( 'file_reference' ); $last = $store->meta( 'file_last_scan' ); } catch ( \Throwable $ignored ) {}
	$finished = is_array( $scan ) && ! empty( $scan['finished'] );
	$complete = $finished && ! empty( $scan['complete'] ) && $scan['finished'] >= time() - 7200;
	$evidence = $finished ? $scan : $last;
	$changes = is_array( $evidence ) && ! empty( $evidence['finished'] ) ? file_integrity_changes( $ref['items'] ?? array(), $evidence['items'] ) : array();
	$labels = array( 'unavailable' => __( 'Could not compare', 'freefuture-ai-secure-monitoring' ), 'new' => __( 'Newly observed entry', 'freefuture-ai-secure-monitoring' ), 'changed' => __( 'Changed since approved reference', 'freefuture-ai-secure-monitoring' ), 'removed' => __( 'No longer in active inventory', 'freefuture-ai-secure-monitoring' ) );
	?>
	<section id="ig-file-integrity" class="ig-card"><h2><?php esc_html_e( 'Selected file changes', 'freefuture-ai-secure-monitoring' ); ?></h2>
	<p><?php esc_html_e( 'Checks selected WordPress core entry points, active plugin entry files and three files of the active theme in small scheduled batches. It does not inspect all files, uploads, databases or inactive plugins and is not an antivirus.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<p><strong><?php echo esc_html( ! $enabled ? __( 'File comparison is off.', 'freefuture-ai-secure-monitoring' ) : ( ! $complete ? __( 'Coverage incomplete or scan in progress.', 'freefuture-ai-secure-monitoring' ) : ( ! $ref ? __( 'Initial comparison ready for review.', 'freefuture-ai-secure-monitoring' ) : ( $changes ? __( 'Changes need review.', 'freefuture-ai-secure-monitoring' ) : __( 'Compared with the approved reference; no differences observed in the selected files.', 'freefuture-ai-secure-monitoring' ) ) ) ) ); ?></strong></p>
	<?php if ( $enabled && ! wp_next_scheduled( FILE_INTEGRITY_HOOK ) ) : ?><p class="ig-callout"><?php esc_html_e( 'Automatic file checks are not scheduled. Check WP-Cron.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
	<?php if ( is_array( $evidence ) && ! empty( $evidence['finished'] ) ) : ?><p><?php echo esc_html( wp_date( 'Y-m-d H:i T', (int) $evidence['finished'] ) ); ?> · <?php echo esc_html( (string) count( $evidence['items'] ) ); ?> <?php esc_html_e( 'selected entries observed', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
	<?php if ( $changes ) : ?><details open><summary><?php esc_html_e( 'Review file observations', 'freefuture-ai-secure-monitoring' ); ?></summary><ul><?php foreach ( $changes as $label => $change ) : ?><li><?php echo esc_html( $label . ' — ' . $labels[$change] ); ?></li><?php endforeach; ?></ul></details><?php endif; ?>
	<p><?php esc_html_e( 'An initial or changed reference is not proof of clean files. Confirm changes only after checking expected updates or reviewing with your technician. No file is deleted or repaired automatically.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php if ( review_password_transport_available() ) : ?><?php setup_form_start( 'iguardian_file_integrity', 'iguardian-file-integrity' ); ?><input type="hidden" name="iguardian_integrity_action" value="<?php echo esc_attr( $enabled ? 'disable' : 'enable' ); ?>" /><?php security_password_field(); ?><button type="submit" class="button"><?php echo esc_html( $enabled ? __( 'Pause file comparison', 'freefuture-ai-secure-monitoring' ) : __( 'Enable file comparison', 'freefuture-ai-secure-monitoring' ) ); ?></button></form>
	<?php if ( $enabled && $complete && ( ! $ref || $changes ) ) : ?><?php setup_form_start( 'iguardian_file_integrity', 'iguardian-file-integrity' ); ?><input type="hidden" name="iguardian_integrity_action" value="approve" /><input type="hidden" name="iguardian_scan_digest" value="<?php echo esc_attr( file_integrity_digest( $scan ) ); ?>" /><p><label><input type="checkbox" required name="iguardian_reference_confirmed" value="1" /> <?php esc_html_e( 'I reviewed the selected entries and independently verified expected updates. Save this comparison reference.', 'freefuture-ai-secure-monitoring' ); ?></label></p><?php security_password_field(); ?><button type="submit" class="button button-primary"><?php esc_html_e( 'Approve this reference', 'freefuture-ai-secure-monitoring' ); ?></button></form><?php endif; ?><?php endif; ?></section>
	<?php
}

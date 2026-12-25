<?php
/** Explicitly opted-in external coverage signal; no AI workload or request-path sends. */
namespace IGuardian\WordPress;

use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

const COVERAGE_HOOK = 'iguardian_coverage_worker';
const COVERAGE_INTERVAL = 'iguardian_coverage_15_minutes';
const COVERAGE_PREFERENCE = 'iguardian_coverage_preference';
const COVERAGE_RESULT = 'iguardian_coverage_result';
const COVERAGE_ENDPOINT = AI_ENDPOINT . 'coverage';

add_filter( 'cron_schedules', __NAMESPACE__ . '\\coverage_cron_schedules' );
add_filter( 'pre_http_request', __NAMESPACE__ . '\\coverage_block_unconsented_request', PHP_INT_MAX - 1, 3 );
add_action( COVERAGE_HOOK, __NAMESPACE__ . '\\coverage_run_worker' );
add_action( 'admin_init', __NAMESPACE__ . '\\coverage_ensure_schedule' );
add_action( 'admin_post_iguardian_coverage_enable', __NAMESPACE__ . '\\handle_coverage_enable' );
add_action( 'admin_post_iguardian_coverage_disable', __NAMESPACE__ . '\\handle_coverage_disable' );

function coverage_cron_schedules( array $schedules ): array {
    $schedules[ COVERAGE_INTERVAL ] = array( 'interval' => 900, 'display' => __( 'Every fifteen minutes (coverage)', 'freefuture-ai-secure-monitoring' ) );
    return $schedules;
}

/** No credential in these options. A one-way binding prevents reuse after re-pairing. */
function coverage_preference( bool $fresh = false ): array {
    // Worker re-reads this non-autoloaded option after a concurrent admin can change it.
    if ( $fresh && function_exists( 'wp_cache_delete' ) ) { wp_cache_delete( COVERAGE_PREFERENCE, 'options' ); }
    $value = get_option( COVERAGE_PREFERENCE, array() );
    if ( is_multisite() || ! is_array( $value ) || 1 !== ( $value['consent_version'] ?? null )
        || ! is_bool( $value['enabled'] ?? null ) || ! is_string( $value['revision'] ?? null )
        || ! preg_match( '/\A[a-f0-9]{32}\z/', $value['revision'] )
        || ! is_string( $value['binding'] ?? null ) || ! preg_match( '/\A[a-f0-9]{64}\z/', $value['binding'] ) ) {
        return array( 'enabled' => false, 'revision' => '', 'binding' => '' );
    }
    return $value;
}

function coverage_initial_result( array $preference ): array {
    return array( 'revision' => $preference['revision'], 'confirmed' => false, 'terminal' => false, 'enable_attempted' => false,
        'last_seen_at' => 0, 'last_checked_at' => 0, 'next_attempt_at' => 0, 'failures' => 0, 'error' => '' );
}

function coverage_result( array $preference, bool $fresh = false ): array {
    if ( $fresh && function_exists( 'wp_cache_delete' ) ) {
        // Result is also non-autoloaded. If a previous lookup missed it, clear
        // negative caching before inspecting another worker's completed result.
        wp_cache_delete( COVERAGE_RESULT, 'options' );
        wp_cache_delete( 'notoptions', 'options' );
    }
    $value = get_option( COVERAGE_RESULT, array() );
    $empty = coverage_initial_result( $preference );
    if ( $preference['enabled'] && '' !== $preference['revision'] ) {
        // Only a new explicit activation initializes an enable request. A lost
        // result must never turn a previous heartbeat into another enable.
        $empty['terminal'] = true;
        $empty['error'] = 'storage';
    }
    if ( ! is_array( $value ) || ( $value['revision'] ?? null ) !== $preference['revision'] ) { return $empty; }
    foreach ( array( 'confirmed', 'terminal', 'enable_attempted' ) as $key ) {
        if ( ! is_bool( $value[ $key ] ?? null ) ) { return $empty; }
    }
    foreach ( array( 'last_seen_at', 'last_checked_at', 'next_attempt_at', 'failures' ) as $key ) {
        if ( ! is_int( $value[ $key ] ?? null ) || $value[ $key ] < 0 ) { return $empty; }
    }
    if ( ! is_string( $value['error'] ?? null ) || ( '' !== $value['error'] && $value['error'] !== coverage_error_code( $value['error'] ) ) ) { return $empty; }
    return $value;
}

function coverage_connection( $store ): string {
    $state = ai_client_state( $store );
    if ( ( $state['base_url'] ?? '' ) !== untrailingslashit( home_url( '/' ) ) ) { throw new RuntimeException( 'domain' ); }
    if ( ! is_string( $state['credential'] ?? null ) || ! preg_match( '/\Agai_[a-f0-9]{32}\.[a-f0-9]{64}\z/', $state['credential'] ) ) {
        throw new RuntimeException( 'unpaired' );
    }
    return $state['credential'];
}

function coverage_needs_work( array $preference, array $result ): bool {
    return '' !== $preference['revision'] && ! $result['terminal'] && ( $preference['enabled'] || ! $result['confirmed'] );
}

function coverage_ensure_schedule(): bool {
    $preference = coverage_preference(); $result = coverage_result( $preference );
    if ( ! coverage_needs_work( $preference, $result ) ) { return false; }
    if ( wp_next_scheduled( COVERAGE_HOOK ) ) { return true; }
    return true === wp_schedule_event( time(), COVERAGE_INTERVAL, COVERAGE_HOOK, array(), true );
}

function coverage_save_preference( bool $enabled, string $binding ): void {
    // Admin writes only preference. Worker writes only result and rechecks revision
    // before transmission; a stale worker cannot overwrite or undo an opt-out.
    $preference = array( 'consent_version' => 1, 'enabled' => $enabled,
        'revision' => bin2hex( random_bytes( 16 ) ), 'binding' => $binding );
    update_option( COVERAGE_PREFERENCE, $preference, false );
    if ( get_option( COVERAGE_PREFERENCE ) !== $preference ) { throw new RuntimeException( 'storage' ); }
    if ( $enabled ) {
        $result = coverage_initial_result( $preference );
        update_option( COVERAGE_RESULT, $result, false );
        if ( get_option( COVERAGE_RESULT ) !== $result ) { throw new RuntimeException( 'storage' ); }
    }
    wp_clear_scheduled_hook( COVERAGE_HOOK );
    if ( ! coverage_ensure_schedule() ) { throw new RuntimeException( 'schedule' ); }
}

function coverage_redirect( string $notice ): void {
    wp_safe_redirect( add_query_arg( 'iguardian_coverage', $notice, review_page_url() ) . '#ig-coverage', 303 );
    exit;
}

function handle_coverage_enable(): void {
    setup_require_admin_post();
    check_admin_referer( 'iguardian-coverage-enable', 'iguardian_setup_nonce' );
    // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Exact opt-in value; must never normalize malformed input into consent.
    if ( '1' !== ( $_POST['iguardian_coverage_consent'] ?? null ) ) {
        review_error( __( 'Confirm optional external coverage monitoring first.', 'freefuture-ai-secure-monitoring' ), 400 );
    }
    if ( ! activity_enabled() ) { review_error( __( 'Start local observation before enabling external coverage.', 'freefuture-ai-secure-monitoring' ), 409 ); }
    try {
        $credential = coverage_connection( activity_store() );
        coverage_save_preference( true, hash( 'sha256', $credential ) );
    } catch ( Throwable $error ) { coverage_redirect( 'unavailable' ); }
    coverage_redirect( 'queued' );
}

function handle_coverage_disable(): void {
    setup_require_admin_post();
    check_admin_referer( 'iguardian-coverage-disable', 'iguardian_setup_nonce' );
    try {
        $preference = coverage_preference();
        if ( '' !== $preference['revision'] ) {
            // Disable locally first, even if the network or scheduled task fails.
            coverage_save_preference( false, $preference['binding'] );
        }
    } catch ( Throwable $error ) { coverage_redirect( 'unavailable' ); }
    coverage_redirect( 'paused' );
}

function coverage_http_marker(): object {
    static $marker = null;
    if ( null === $marker ) { $marker = new \stdClass(); }
    return $marker;
}

function coverage_http_authorized( array $args, string $url ): bool {
    if ( ( $args['_iguardian_coverage_request'] ?? null ) !== coverage_http_marker()
        || COVERAGE_ENDPOINT !== $url || 'POST' !== ( $args['method'] ?? '' ) || true !== ( $args['sslverify'] ?? null )
        || 0 !== ( $args['redirection'] ?? null ) ) { return false; }
    $preference = coverage_preference( true );
    $body = is_string( $args['body'] ?? null ) ? json_decode( $args['body'], true, 4 ) : null;
    if ( ! is_array( $body ) || 2 !== count( $body ) || 1 !== ( $body['schema'] ?? null ) ) { return false; }
    $action = $body['action'] ?? null;
    $headers = $args['headers'] ?? null;
    if ( ! is_array( $headers ) ) { return false; }
    $auth = $headers['Authorization'] ?? $headers['authorization'] ?? null;
    if ( ! is_string( $auth ) || ! preg_match( '/\ABearer (gai_[a-f0-9]{32}\.[a-f0-9]{64})\z/', $auth, $matched )
        || ! hash_equals( $preference['binding'], hash( 'sha256', $matched[1] ) ) ) { return false; }
    return '' !== $preference['revision'] && ( $preference['enabled'] ? in_array( $action, array( 'enable', 'heartbeat' ), true ) : 'disable' === $action );
}

/**
 * Apply privacy to our own marked traffic even if the administrator independently
 * allowed the service origin. Other HTTP calls keep their existing rules.
 */
function coverage_block_unconsented_request( $pre, array $args, string $url ) {
    if ( false !== $pre || ( $args['_iguardian_coverage_request'] ?? null ) !== coverage_http_marker() ) { return $pre; }
    return coverage_http_authorized( $args, $url ) ? false : new \WP_Error( 'iguardian_coverage_not_authorized', __( 'External coverage consent or connection changed.', 'freefuture-ai-secure-monitoring' ) );
}

/** Only an explicitly marked request to the exact endpoint bypasses local connection rules. */
function coverage_service_request( string $action, string $credential ): array {
    if ( ! in_array( $action, array( 'enable', 'heartbeat', 'disable' ), true )
        || ! preg_match( '/\Agai_[a-f0-9]{32}\.[a-f0-9]{64}\z/', $credential ) ) { throw new RuntimeException( 'invalid_credential' ); }
    $response = wp_safe_remote_post( COVERAGE_ENDPOINT, array( 'timeout' => 15, 'redirection' => 0,
        'sslverify' => true, 'limit_response_size' => 2048,
        'headers' => array( 'Content-Type' => 'application/json', 'Accept' => 'application/json', 'Authorization' => 'Bearer ' . $credential ),
        'body' => wp_json_encode( array( 'schema' => 1, 'action' => $action ) ), 'data_format' => 'body',
        '_iguardian_coverage_request' => coverage_http_marker() ) );
    if ( is_wp_error( $response ) ) { throw new RuntimeException( 'connection' ); }
    $status = wp_remote_retrieve_response_code( $response );
    $raw = wp_remote_retrieve_body( $response );
    $reply = is_string( $raw ) && strlen( $raw ) <= 2048 ? json_decode( $raw, true, 8 ) : null;
    if ( 200 !== $status ) {
        $code = is_array( $reply ) ? ( $reply['error_code'] ?? $reply['code'] ?? '' ) : '';
        throw new RuntimeException( is_string( $code ) ? coverage_error_code( $code ) : 'service' );
    }
    if ( ! is_array( $reply ) || ! is_bool( $reply['enabled'] ?? null ) || ! is_int( $reply['last_seen_at'] ?? null )
        || ! is_int( $reply['server_time'] ?? null ) || $reply['server_time'] <= 0
        || $reply['last_seen_at'] < 0 || $reply['last_seen_at'] > $reply['server_time'] ) {
        throw new RuntimeException( 'invalid_response' );
    }
    if ( 'disable' === $action ? $reply['enabled'] : ! $reply['enabled'] ) {
        throw new RuntimeException( $reply['enabled'] ? 'invalid_response' : 'coverage_disabled' );
    }
    if ( 'disable' !== $action && 0 === $reply['last_seen_at'] ) { throw new RuntimeException( 'invalid_response' ); }
    return $reply;
}

/** Closed vocabulary: never expose arbitrary upstream content. */
function coverage_error_code( string $code ): string {
    $code = preg_replace( '/\A(?:guardian_ai_|iguardian_ai_|ai_)/', '', $code );
    return in_array( $code, array( 'unauthorized', 'invalid_credential', 'entitlement', 'coverage_disabled', 'domain', 'unpaired',
        'storage', 'connection', 'invalid_response', 'service', 'local_paused', 'schedule', 'rate_limit', 'enable_uncertain' ), true ) ? $code : 'service';
}

function coverage_save_result( array $preference, array $result ): bool {
    if ( coverage_preference( true ) !== $preference ) { return false; }
    update_option( COVERAGE_RESULT, $result, false );
    if ( get_option( COVERAGE_RESULT ) !== $result ) { return false; }
    // Never unschedule a concurrently changed opt-in or opt-out. Admin init
    // restores a lost schedule if an exceptionally close race occurs.
    if ( coverage_preference( true ) === $preference && ! coverage_needs_work( $preference, $result ) ) {
        wp_clear_scheduled_hook( COVERAGE_HOOK );
        $latest = coverage_preference( true );
        // If a concurrently queued admin choice was just cleared, restore it.
        if ( coverage_needs_work( $latest, coverage_result( $latest, true ) ) ) { coverage_ensure_schedule(); }
    }
    return true;
}

/** Cron only. The existing private archive lease prevents overlapping AI and coverage calls. */
function coverage_run_worker(): void {
    $preference = coverage_preference(); $result = coverage_result( $preference );
    if ( ! coverage_needs_work( $preference, $result ) || $result['next_attempt_at'] > time() ) { return; }
    $store = null; $lease = null;
    try {
        $store = activity_store(); $lease = $store->acquireLease( time(), 60 );
        if ( null === $lease ) { return; }
        // Reload after obtaining the lease to see both a competing worker and a new admin choice.
        if ( coverage_preference( true ) !== $preference ) { return; }
        $result = coverage_result( $preference, true );
        if ( ! coverage_needs_work( $preference, $result ) || $result['next_attempt_at'] > time() ) { return; }
        if ( $preference['enabled'] && ! $result['confirmed'] && $result['enable_attempted'] ) {
            // The one-shot enable may already have reached the server. Another
            // enable could undo a later remote pause; demand fresh local consent.
            throw new RuntimeException( 'enable_uncertain' );
        }
        $credential = coverage_connection( $store );
        if ( ! hash_equals( $preference['binding'], hash( 'sha256', $credential ) ) ) { throw new RuntimeException( 'invalid_credential' ); }
        if ( $preference['enabled'] && ! activity_enabled() ) { throw new RuntimeException( 'local_paused' ); }
        $action = $preference['enabled'] ? ( $result['confirmed'] ? 'heartbeat' : 'enable' ) : 'disable';
        // Write the next eligible time before sending to rate-limit interrupted workers.
        $result['next_attempt_at'] = time() + 900;
        if ( 'enable' === $action ) { $result['enable_attempted'] = true; }
        if ( ! coverage_save_result( $preference, $result ) ) { return; }
        if ( coverage_preference( true ) !== $preference ) { return; }
        $reply = coverage_service_request( $action, $credential );
        $result['confirmed'] = true;
        $result['last_seen_at'] = $reply['last_seen_at'];
        $result['last_checked_at'] = time();
        $result['failures'] = 0; $result['error'] = '';
        coverage_save_result( $preference, $result );
    } catch ( Throwable $error ) {
        $result['error'] = coverage_error_code( $error->getMessage() );
        // A server-side pause, expired entitlement or lost/reassigned credential is
        // never repaired by sending another enable. New consent is required.
        $result['terminal'] = in_array( $result['error'], array( 'unauthorized', 'invalid_credential', 'entitlement', 'coverage_disabled', 'domain', 'unpaired', 'enable_uncertain' ), true );
        if ( $preference['enabled'] && ! $result['confirmed'] && $result['enable_attempted'] ) { $result['terminal'] = true; }
        $result['failures'] = min( 3, $result['failures'] + 1 );
        if ( ! $result['confirmed'] && 3 === $result['failures'] && 'local_paused' !== $result['error'] ) { $result['terminal'] = true; }
        // Active clients check transient failures more slowly after the third
        // failure; they recover automatically but never flood the service.
        $result['next_attempt_at'] = time() + ( $result['failures'] >= 3 ? 3600 : 900 );
        coverage_save_result( $preference, $result );
    } finally {
        if ( $store && null !== $lease ) { try { $store->releaseLease( $lease ); } catch ( Throwable $ignored ) {} }
    }
}

function coverage_status(): array {
    $preference = coverage_preference(); $result = coverage_result( $preference );
    $paired = false; $binding_matches = false;
    try {
        $credential = coverage_connection( activity_store() ); $paired = true;
        $binding_matches = hash_equals( $preference['binding'], hash( 'sha256', $credential ) );
    } catch ( Throwable $ignored ) {}
    $status = 'off';
    if ( '' !== $preference['revision'] ) {
        if ( ! $preference['enabled'] ) { $status = $result['confirmed'] ? 'off' : 'disable_pending'; }
        elseif ( ! activity_enabled() ) { $status = 'local_paused'; }
        elseif ( $result['terminal'] || ! $binding_matches ) { $status = 'suspended'; }
        elseif ( ! $result['confirmed'] ) { $status = 'pending'; }
        elseif ( '' !== $result['error'] || $result['last_checked_at'] + 3600 < time() ) { $status = 'unverified'; }
        else { $status = 'reported'; }
    }
    // Return only bounded status metadata, never the connection binding or credential.
    return array( 'status' => $status, 'enabled' => $preference['enabled'], 'paired' => $paired,
        'terminal' => $result['terminal'] || ( $preference['enabled'] && ! $binding_matches ), 'last_seen_at' => $result['last_seen_at'], 'last_checked_at' => $result['last_checked_at'] );
}

function render_coverage_panel(): void {
    require_reviewer();
    $status = coverage_status();
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only fixed notices.
    $notice = isset( $_GET['iguardian_coverage'] ) && is_string( $_GET['iguardian_coverage'] ) ? sanitize_key( wp_unslash( $_GET['iguardian_coverage'] ) ) : '';
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Exact comparison; no action.
    if ( isset( $_GET['iguardian_coverage'] ) && $notice !== $_GET['iguardian_coverage'] ) { $notice = ''; }
    $notices = array(
        'queued' => __( 'Coverage preference saved. The service will be contacted in the background.', 'freefuture-ai-secure-monitoring' ),
        'paused' => __( 'New coverage signals are paused. A background task will confirm the remote pause.', 'freefuture-ai-secure-monitoring' ),
        'unavailable' => __( 'The change could not be completed. Check the connection and scheduled tasks.', 'freefuture-ai-secure-monitoring' ),
    );
    $labels = array(
        'off' => __( 'Optional · off', 'freefuture-ai-secure-monitoring' ),
        'pending' => __( 'Waiting for first background check', 'freefuture-ai-secure-monitoring' ),
        'reported' => __( 'Signal acknowledged recently', 'freefuture-ai-secure-monitoring' ),
        'unverified' => __( 'Signal not verified', 'freefuture-ai-secure-monitoring' ),
        'local_paused' => __( 'Local observation paused', 'freefuture-ai-secure-monitoring' ),
        'disable_pending' => __( 'Signals paused · remote pause unconfirmed', 'freefuture-ai-secure-monitoring' ),
        'suspended' => __( 'External coverage suspended', 'freefuture-ai-secure-monitoring' ),
    );
    ?>
    <section id="ig-coverage" class="ig-activity" aria-labelledby="ig-coverage-title">
      <div class="ig-activity-heading"><div><p class="ig-eyebrow"><?php esc_html_e( 'OPTIONAL EXTERNAL COVERAGE', 'freefuture-ai-secure-monitoring' ); ?></p><h2 id="ig-coverage-title"><?php esc_html_e( 'Is this protection still reporting?', 'freefuture-ai-secure-monitoring' ); ?></h2></div><span class="ig-state ig-neutral"><?php echo esc_html( $labels[$status['status']] ); ?></span></div>
      <?php if ( isset( $notices[$notice] ) ) : ?><p class="ig-callout" role="status"><?php echo esc_html( $notices[$notice] ); ?></p><?php endif; ?>
      <p><?php esc_html_e( 'An external SicurezzaAI account can see when this installation stops sending its regular signal. A missing signal is not proof of an attack, and an acknowledged signal is not proof that your site is safe. Background checks depend on WordPress scheduled tasks. No routine email is sent by this feature.', 'freefuture-ai-secure-monitoring' ); ?></p>
      <?php if ( $status['last_seen_at'] > 0 ) : ?><p><?php esc_html_e( 'Last signal recorded by the service:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( activity_time( $status['last_seen_at'] ) ); ?></p><?php endif; ?>
      <?php if ( $status['last_checked_at'] > 0 ) : ?><p><?php esc_html_e( 'Last acknowledged local check:', 'freefuture-ai-secure-monitoring' ); ?> <?php echo esc_html( activity_time( $status['last_checked_at'] ) ); ?></p><?php endif; ?>
      <?php if ( 'disable_pending' === $status['status'] ) : ?><p class="ig-callout"><?php esc_html_e( 'No new coverage signals are sent. The remote pause has not been confirmed. Check your SicurezzaAI account to pause or revoke this connection if necessary.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
      <?php if ( 'suspended' === $status['status'] || 'unverified' === $status['status'] ) : ?><p class="ig-callout"><?php esc_html_e( 'The service could not verify coverage. Check your SicurezzaAI account, subscription and scheduled tasks. A remotely paused or revoked connection is not automatically re-enabled.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
      <p><a href="https://sicurezzaai.it/account/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open your external security dashboard', 'freefuture-ai-secure-monitoring' ); ?></a></p>
      <?php if ( ! $status['enabled'] || $status['terminal'] ) : ?>
          <?php if ( ! $status['paired'] ) : ?><p><?php esc_html_e( 'This release supports external monitoring for already connected SicurezzaAI customers. It does not activate AI analysis or connect a new account automatically. Once connected, AI analysis can remain paused.', 'freefuture-ai-secure-monitoring' ); ?></p>
          <?php else : ?>
              <p><?php esc_html_e( 'This separate opt-in sends only the connection credential and a short enable, heartbeat or pause signal to FreeFuture, about every fifteen minutes while enabled. No activity records, user information, passwords or email contents are sent to the AI provider by this feature. HTTPS exposes normal connection metadata to FreeFuture. Your local safeguards remain available without this subscription.', 'freefuture-ai-secure-monitoring' ); ?> <a href="https://sicurezzaai.it/privacy/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy information', 'freefuture-ai-secure-monitoring' ); ?></a></p>
              <?php setup_form_start( 'iguardian_coverage_enable', 'iguardian-coverage-enable' ); ?>
              <p><label><input name="iguardian_coverage_consent" value="1" type="checkbox" required> <?php esc_html_e( 'Enable optional external coverage signals separately from AI analysis.', 'freefuture-ai-secure-monitoring' ); ?></label></p>
              <button class="button button-primary" type="submit" <?php disabled( ! activity_enabled() ); ?>><?php esc_html_e( 'Enable external coverage', 'freefuture-ai-secure-monitoring' ); ?></button></form>
          <?php endif; ?>
      <?php endif; ?>
      <?php if ( $status['enabled'] || 'disable_pending' === $status['status'] ) : ?>
          <?php setup_form_start( 'iguardian_coverage_disable', 'iguardian-coverage-disable' ); ?>
          <button class="button" type="submit"><?php echo esc_html( 'disable_pending' === $status['status'] ? __( 'Retry remote pause', 'freefuture-ai-secure-monitoring' ) : __( 'Pause external coverage', 'freefuture-ai-secure-monitoring' ) ); ?></button></form>
      <?php endif; ?>
    </section>
    <?php
}

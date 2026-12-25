<?php
/** Optional remote advice. No provider key, synchronous login work or automatic remediation. */
namespace IGuardian\WordPress;

use IGuardian\AiReportPayload;
use IGuardian\AiReportResult;
use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

const AI_HOOK = 'iguardian_ai_worker';
const AI_SETTINGS_OPTION = 'iguardian_ai_settings';
const AI_ENDPOINT = 'https://sicurezzaai.it/wp-json/guardian-store/v1/ai/';

require_once dirname( __DIR__, 2 ) . '/src/AiReportPayload.php';
require_once dirname( __DIR__, 2 ) . '/src/AiReportResult.php';
require_once __DIR__ . '/ai-view.php';
require_once __DIR__ . '/coverage.php';

add_action( AI_HOOK, __NAMESPACE__ . '\\ai_run_worker' );
add_action( 'admin_init', __NAMESPACE__ . '\\ai_ensure_schedule' );
add_action( 'rest_api_init', __NAMESPACE__ . '\\ai_register_proof' );
add_action( 'admin_post_iguardian_ai_enable', __NAMESPACE__ . '\\handle_ai_enable' );
add_action( 'admin_post_iguardian_ai_disable', __NAMESPACE__ . '\\handle_ai_disable' );
add_action( 'admin_post_iguardian_ai_retry', __NAMESPACE__ . '\\handle_ai_retry' );

function ai_enabled(): bool {
    $settings = get_option( AI_SETTINGS_OPTION, array() );
    return ! is_multisite() && is_array( $settings ) && true === ( $settings['enabled'] ?? false );
}

/** The private pilot is available only on the actual provider site and explicit server flag. */
function ai_is_pilot(): bool {
    return defined( 'GUARDIAN_AI_PILOT_ENABLED' ) && true === GUARDIAN_AI_PILOT_ENABLED
        && 'https://sicurezzaai.it' === untrailingslashit( home_url( '/' ) )
        && function_exists( '\\GuardianStore\\ai_analyze_pilot' );
}

function ai_client_state( $store ): array {
    $state = $store->meta( 'ai_client' );
    if ( null === $state ) {
        return array( 'secret' => '', 'credential' => '', 'installation_id' => '', 'base_url' => '', 'pair' => null,
            'initial_completed' => false, 'initial_consumed' => false, 'last_consumed_at' => 0,
            'last_completed_at' => 0, 'next_attempt_at' => 0, 'error' => '' );
    }
    if ( ! is_array( $state ) || ! is_string( $state['secret'] ?? null ) || ! preg_match( '/\A[0-9a-f]{64}\z/', $state['secret'] )
        || ! is_string( $state['credential'] ?? null ) || ( '' !== $state['credential'] && ! preg_match( '/\Agai_[0-9a-f]{32}\.[0-9a-f]{64}\z/', $state['credential'] ) )
        || ! is_bool( $state['initial_completed'] ?? null ) || ! is_int( $state['last_completed_at'] ?? null )
        || ! is_int( $state['next_attempt_at'] ?? null ) || ! is_string( $state['error'] ?? null ) || ! is_string( $state['base_url'] ?? null ) ) {
        throw new RuntimeException( 'Invalid private AI state.' );
    }
    $state += array( 'initial_consumed' => false, 'last_consumed_at' => 0 );
    if ( ! is_bool( $state['initial_consumed'] ) || ! is_int( $state['last_consumed_at'] ) || $state['last_consumed_at'] < 0 ) { throw new RuntimeException( 'Invalid private AI state.' ); }
    return $state;
}

/** No secret, pending request content or arbitrary provider error is placed in options. */
function ai_set_enabled( bool $enabled ): void {
    $value = array( 'enabled' => $enabled, 'consent_version' => 1 );
    update_option( AI_SETTINGS_OPTION, $value, false );
    if ( get_option( AI_SETTINGS_OPTION ) !== $value ) { throw new RuntimeException( 'AI preference was not saved.' ); }
}

function ai_ensure_schedule(): bool {
    if ( ! ai_enabled() ) { return false; }
    if ( wp_next_scheduled( AI_HOOK ) ) { return true; }
    return true === wp_schedule_event( time(), 'hourly', AI_HOOK, array(), true );
}

function ai_admin_redirect( string $notice ): void {
    wp_safe_redirect( add_query_arg( 'iguardian_ai', $notice, review_page_url() ) . '#ig-ai', 303 );
    exit;
}

function handle_ai_enable(): void {
    setup_require_admin_post();
    check_admin_referer( 'iguardian-ai-enable', 'iguardian_setup_nonce' );
    // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The nonce is checked above; only the exact string "1" grants consent. Normalizing malformed input must not grant consent.
    if ( '1' !== ( $_POST['iguardian_ai_consent'] ?? null ) ) {
        review_error( __( 'Confirm the optional AI analysis and data transfer first.', 'freefuture-ai-secure-monitoring' ), 400 );
    }
    if ( ! activity_enabled() ) { review_error( __( 'Start local observation before enabling AI reports.', 'freefuture-ai-secure-monitoring' ), 409 ); }
    try {
        $store = activity_store();
        $lease = $store->acquireLease( time(), 60 );
        if ( null === $lease ) { throw new RuntimeException( 'busy' ); }
        try {
        $state = ai_client_state( $store );
        if ( '' !== $state['base_url'] && $state['base_url'] !== untrailingslashit( home_url( '/' ) ) ) {
            $state['credential'] = ''; $state['installation_id'] = ''; $state['pair'] = null;
            $store->setMeta( 'ai_pending', null );
        }
        if ( in_array( $state['error'], array( 'invalid_credential', 'unauthorized', 'domain' ), true ) ) {
            $state['credential'] = ''; $state['installation_id'] = ''; $state['pair'] = null;
        }
        if ( '' === $state['secret'] ) { $state['secret'] = bin2hex( random_bytes( 32 ) ); }
        if ( ! ai_is_pilot() && '' === $state['credential'] ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The nonce is checked above; the raw token must pass the exact ASCII type/length/format check below, without repair or normalization.
            $code = $_POST['iguardian_ai_code'] ?? '';
            if ( ! is_string( $code ) || ! preg_match( '/\Agpair_[a-f0-9]{48}\z/', $code ) ) {
                throw new RuntimeException( 'invalid_pairing' );
            }
            $state['pair'] = array( 'code' => $code, 'challenge' => bin2hex( random_bytes( 32 ) ), 'expires' => time() + 600 );
        }
        $state['error'] = '';
        $state['base_url'] = untrailingslashit( home_url( '/' ) );
        $state['next_attempt_at'] = 0;
        $store->setMeta( 'ai_client', $state );
        ai_set_enabled( true );
        if ( ! ai_ensure_schedule() ) { throw new RuntimeException( 'AI schedule unavailable.' ); }
        } finally { $store->releaseLease( $lease ); }
    } catch ( Throwable $error ) {
        ai_admin_redirect( 'unavailable' );
    }
    ai_admin_redirect( 'enabled' );
}

function handle_ai_disable(): void {
    setup_require_admin_post();
    check_admin_referer( 'iguardian-ai-disable', 'iguardian_setup_nonce' );
    try {
        // Persist opt-out first; even a scheduler/storage failure must stop future sends.
        ai_set_enabled( false );
        wp_clear_scheduled_hook( AI_HOOK );
    } catch ( Throwable $error ) { ai_admin_redirect( 'unavailable' ); }
    ai_admin_redirect( 'disabled' );
}

function handle_ai_retry(): void {
    setup_require_admin_post();
    check_admin_referer( 'iguardian-ai-retry', 'iguardian_setup_nonce' );
    if ( ! ai_enabled() ) { review_error( __( 'Enable AI reports before requesting a retry.', 'freefuture-ai-secure-monitoring' ), 409 ); }
    try {
        $store = activity_store();
        $lease = $store->acquireLease( time(), 60 );
        if ( null === $lease ) { throw new RuntimeException( 'busy' ); }
        try {
        $state = ai_client_state( $store );
        // A retry keeps the existing ID and snapshot. Entitlement is enforced by the service.
        $state['next_attempt_at'] = 0;
        $state['error'] = '';
        $pending = $store->meta( 'ai_pending' );
        if ( is_array( $pending ) ) { $pending['attempts'] = 0; $store->setMeta( 'ai_pending', $pending ); }
        $store->setMeta( 'ai_client', $state );
        wp_clear_scheduled_hook( AI_HOOK );
        if ( ! ai_ensure_schedule() ) { throw new RuntimeException( 'AI schedule unavailable.' ); }
        } finally { $store->releaseLease( $lease ); }
    } catch ( Throwable $error ) { ai_admin_redirect( 'unavailable' ); }
    ai_admin_redirect( 'queued' );
}

function ai_register_proof(): void {
    register_rest_route( 'i-guardian/v1', '/ai-proof', array( 'methods' => 'GET',
        'permission_callback' => '__return_true', 'callback' => __NAMESPACE__ . '\\ai_proof' ) );
}

/** Public possession proof reveals only a caller-supplied one-time challenge, never the code. */
function ai_proof( $request ) {
    $challenge = $request->get_param( 'challenge' );
    try {
        if ( ! ai_enabled() || ! is_string( $challenge ) || ! preg_match( '/\A[0-9a-f]{64}\z/', $challenge ) ) { throw new RuntimeException(); }
        $store = activity_store(); $state = ai_client_state( $store );
        if ( $state['base_url'] !== untrailingslashit( home_url( '/' ) ) ) { throw new RuntimeException(); }
        $pair = $state['pair'] ?? null;
        $body = array( 'challenge' => $challenge );
        if ( ! is_array( $pair ) || ! is_int( $pair['expires'] ?? null ) || $pair['expires'] <= time()
            || ! is_string( $pair['challenge'] ?? null ) || ! hash_equals( $pair['challenge'], $challenge ) ) {
            $pending = $store->meta( 'ai_pending' );
            if ( ! is_array( $pending ) || ! is_string( $pending['request_id'] ?? null ) || ! hash_equals( $pending['request_id'], $challenge )
                || ! is_array( $pending['payload'] ?? null ) || ( $pending['payload']['generated_at'] ?? 0 ) + 900 < time() ) { throw new RuntimeException(); }
            $body['payload_hash'] = hash( 'sha256', AiReportPayload::encode( $pending['payload'] ) );
        }
        $response = new \WP_REST_Response( $body, 200 );
        $response->header( 'Cache-Control', 'no-store, private' );
        return $response;
    } catch ( Throwable $error ) {
        return new \WP_Error( 'iguardian_ai_proof_unavailable', __( 'No matching pending connection.', 'freefuture-ai-secure-monitoring' ), array( 'status' => 404 ) );
    }
}

/** Internal request marker; other requests to this host still follow the selected policy. */
function ai_http_marker(): object {
    static $marker = null;
    if ( null === $marker ) { $marker = new \stdClass(); }
    return $marker;
}
function ai_http_authorized( array $args, string $url ): bool {
    if ( coverage_http_authorized( $args, $url ) ) { return true; }
    return ai_enabled() && ( $args['_iguardian_ai_request'] ?? null ) === ai_http_marker()
        && in_array( $url, array( AI_ENDPOINT . 'pair', AI_ENDPOINT . 'analyze', AI_ENDPOINT . 'status' ), true )
        && 'POST' === ( $args['method'] ?? '' ) && true === ( $args['sslverify'] ?? null )
        && 0 === ( $args['redirection'] ?? null );
}

/** A fixed origin with no redirects prevents credential forwarding to other hosts. */
function ai_service_request( string $operation, array $body, string $credential = '' ): array {
    if ( ! in_array( $operation, array( 'pair', 'analyze', 'status' ), true ) ) { throw new RuntimeException( 'transport' ); }
    $headers = array( 'Content-Type' => 'application/json', 'Accept' => 'application/json' );
    if ( '' !== $credential ) { $headers['Authorization'] = 'Bearer ' . $credential; }
    $response = wp_safe_remote_post( AI_ENDPOINT . $operation, array( 'timeout' => 45, 'redirection' => 0,
        'sslverify' => true, 'limit_response_size' => 65536, 'headers' => $headers,
        'body' => wp_json_encode( $body ), 'data_format' => 'body', '_iguardian_ai_request' => ai_http_marker() ) );
    if ( is_wp_error( $response ) ) { throw new RuntimeException( 'connection' ); }
    $status = wp_remote_retrieve_response_code( $response );
    $raw = wp_remote_retrieve_body( $response );
    if ( ! is_string( $raw ) || strlen( $raw ) > 65536 ) { throw new RuntimeException( 'invalid_response' ); }
    $data = json_decode( $raw, true, 32 );
    if ( ! is_array( $data ) ) { throw new RuntimeException( 'invalid_response' ); }
    if ( $status < 200 || $status >= 300 ) {
        $code = is_string( $data['error_code'] ?? null ) ? $data['error_code'] : ( is_string( $data['code'] ?? null ) ? $data['code'] : 'service' );
        throw new RuntimeException( esc_html( ai_error_code( $code ) ) );
    }
    return $data;
}

/** Closed error vocabulary: provider text can never be exposed in the administrator page. */
function ai_error_code( string $code ): string {
    $code = preg_replace( '/\A(?:guardian_ai_|iguardian_ai_|ai_)/', '', $code );
    $code = array( 'initial_used' => 'trial_used', 'weekly_paid' => 'subscription_required', 'pairing' => 'invalid_pairing',
        'identity' => 'invalid_credential', 'pairing_rate' => 'rate_limit', 'busy' => 'pending', 'result' => 'invalid_response' )[ $code ] ?? $code;
    return in_array( $code, array( 'connection', 'invalid_response', 'pair_expired', 'invalid_pairing', 'invalid_credential',
        'not_found', 'not_due', 'trial_used', 'subscription_required', 'entitlement', 'budget', 'rate_limit',
        'provider', 'uncertain', 'pending', 'disabled', 'payload', 'payload_stale', 'domain', 'proof', 'unauthorized', 'storage', 'service' ), true ) ? $code : 'service';
}

function ai_payload_context(): array {
    return array( 'health' => activity_status(), 'controls' => array(
        'login_protection' => login_protection_enabled(), 'export_review' => true,
        'email_alerts_verified' => notification_test_confirmed(), 'outbound_mode' => outbound_settings()['mode'],
    ) );
}

/** Cron only. The atomic archive lease prevents overlapping worker snapshots and paid calls. */
function ai_run_worker(): void {
    if ( ! ai_enabled() || ! activity_enabled() ) { return; }
    $store = null; $lease = null; $state = null;
    try {
        $store = activity_store();
        $lease = $store->acquireLease( time(), 180 );
        if ( null === $lease ) { return; }
        $state = ai_client_state( $store );
        if ( $state['base_url'] !== untrailingslashit( home_url( '/' ) ) ) { throw new RuntimeException( 'domain' ); }
        if ( $state['next_attempt_at'] > time() ) { return; }
        if ( ! ai_is_pilot() && '' === $state['credential'] ) {
            $pair = $state['pair'] ?? null;
            if ( ! is_array( $pair ) || ( $pair['expires'] ?? 0 ) <= time() ) {
                $state['pair'] = null;
                throw new RuntimeException( 'pair_expired' );
            }
            if ( ! ai_enabled() ) { return; }
            $reply = ai_service_request( 'pair', array( 'code' => $pair['code'], 'base_url' => untrailingslashit( home_url( '/' ) ), 'challenge' => $pair['challenge'] ) );
            if ( ! is_string( $reply['credential'] ?? null ) || ! preg_match( '/\Agai_[0-9a-f]{32}\.[0-9a-f]{64}\z/', $reply['credential'] )
                || ! is_string( $reply['installation_id'] ?? null ) || ! preg_match( '/\A[0-9a-f]{32}\z/', $reply['installation_id'] )
                || ( $reply['domain'] ?? null ) !== strtolower( (string) wp_parse_url( home_url( '/' ), PHP_URL_HOST ) ) ) { throw new RuntimeException( 'invalid_response' ); }
            $state['credential'] = $reply['credential']; $state['installation_id'] = $reply['installation_id'];
            $state['pair'] = null; $state['error'] = '';
            $store->setMeta( 'ai_client', $state );
        }
        $pending = $store->meta( 'ai_pending' );
        if ( null === $pending ) {
            if ( max( $state['last_consumed_at'], $state['last_completed_at'] ) + 604800 > time() ) { return; }
            $id = bin2hex( random_bytes( 32 ) );
            $payload = AiReportPayload::fromStore( $store, ai_payload_context(), time(), ( $state['initial_completed'] || $state['initial_consumed'] ) ? 'weekly' : 'initial',
                0 === strpos( determine_locale(), 'it' ) ? 'it' : 'en', hash_hmac( 'sha256', $id, $state['secret'] ) );
            $pending = array( 'request_id' => $id, 'payload' => $payload, 'attempts' => 0, 'submitted' => false );
            $store->setMeta( 'ai_pending', $pending );
        }
        if ( ! is_array( $pending ) || ! is_string( $pending['request_id'] ?? null ) || ! preg_match( '/\A[0-9a-f]{64}\z/', $pending['request_id'] )
            || ! is_array( $pending['payload'] ?? null ) || ! is_int( $pending['attempts'] ?? null ) || ! is_bool( $pending['submitted'] ?? null ) ) { throw new RuntimeException( 'storage' ); }
        $payload = AiReportPayload::validate( $pending['payload'] );
        if ( $pending['attempts'] >= 3 ) { return; }
        $submitted = $pending['submitted'];
        ++$pending['attempts']; $pending['submitted'] = true;
        $store->setMeta( 'ai_pending', $pending );
        // A concurrent opt-out stops unsent work. A call already accepted cannot be recalled.
        if ( ! ai_enabled() ) { return; }
        $reply = ai_fetch_analysis( $state, $pending, $submitted );
        if ( ( $reply['request_id'] ?? null ) !== $pending['request_id'] || ( $reply['kind'] ?? null ) !== $payload['kind']
            || ! in_array( $reply['status'] ?? null, array( 'pending', 'completed', 'uncertain' ), true ) ) { throw new RuntimeException( 'invalid_response' ); }
        if ( 'completed' !== $reply['status'] ) {
            $state['error'] = 'uncertain' === $reply['status'] ? 'uncertain' : 'pending';
            $state['next_attempt_at'] = time() + 3600;
            if ( 'uncertain' === $reply['status'] ) {
                $state['initial_consumed'] = true; $state['last_consumed_at'] = time();
                $state['uncertain_request_id'] = $pending['request_id'];
                $state['next_attempt_at'] = time() + 604800;
                $store->setMeta( 'ai_client', $state );
                $store->setMeta( 'ai_pending', null );
            } else { $store->setMeta( 'ai_client', $state ); }
            return;
        }
        if ( ! is_array( $reply['report'] ?? null ) || ! is_int( $reply['completed_at'] ?? null ) || $reply['completed_at'] <= 0 || $reply['completed_at'] > time() + 300 ) { throw new RuntimeException( 'invalid_response' ); }
        $report = AiReportResult::validate( $reply['report'], $payload );
        $store->setMeta( 'ai_report_payload', array( 'request_id' => $pending['request_id'], 'payload' => $payload ) );
        $store->setMeta( 'ai_report', array( 'request_id' => $pending['request_id'], 'report' => $report, 'completed_at' => $reply['completed_at'], 'kind' => $payload['kind'] ) );
        $state['initial_completed'] = true; $state['initial_consumed'] = true;
        $state['last_completed_at'] = $reply['completed_at']; $state['last_consumed_at'] = $reply['completed_at'];
        $state['next_attempt_at'] = max( time() + 604800, min( time() + 2592000, (int) ( $reply['next_eligible_at'] ?? 0 ) ) );
        $state['error'] = '';
        $store->setMeta( 'ai_client', $state );
        $store->setMeta( 'ai_pending', null );
    } catch ( Throwable $error ) {
        if ( $store && is_array( $state ) && '' !== ( $state['secret'] ?? '' ) ) {
            $state['error'] = ai_error_code( $error->getMessage() );
            if ( 'trial_used' === $state['error'] ) {
                $state['initial_consumed'] = true;
                try { $store->setMeta( 'ai_pending', null ); } catch ( Throwable $ignored ) {}
            }
            // Only an explicit service not_found after the freshness window proves this
            // old snapshot has no registered run. Ambiguous/time-out runs are retained.
            if ( 'not_found' === $state['error'] && isset( $pending['payload']['generated_at'] )
                && $pending['payload']['generated_at'] + 900 < time() ) {
                try { $store->setMeta( 'ai_pending', null ); } catch ( Throwable $ignored ) {}
            }
            $state['next_attempt_at'] = time() + ( in_array( $state['error'], array( 'trial_used', 'subscription_required', 'entitlement', 'not_due' ), true ) ? 86400 : 3600 );
            try { $store->setMeta( 'ai_client', $state ); } catch ( Throwable $ignored ) { /* A readable previous report is preserved. */ }
        }
    } finally {
        if ( $store && null !== $lease ) { try { $store->releaseLease( $lease ); } catch ( Throwable $ignored ) {} }
    }
}

function ai_fetch_analysis( array $state, array $pending, bool $submitted ): array {
    $id = $pending['request_id'];
    if ( ai_is_pilot() ) {
        if ( $submitted && function_exists( '\\GuardianStore\\ai_pilot_status' ) ) {
            try { return \GuardianStore\ai_pilot_status( $id ); }
            catch ( Throwable $error ) {
                if ( 'not_found' !== ai_error_code( $error->getMessage() ) || $pending['payload']['generated_at'] + 900 < time() ) { throw $error; }
            }
        }
        return \GuardianStore\ai_analyze_pilot( $id, $pending['payload'] );
    }
    if ( $submitted ) {
        try { return ai_service_request( 'status', array( 'request_id' => $id ), $state['credential'] ); }
        catch ( Throwable $error ) {
            if ( 'not_found' !== $error->getMessage() || $pending['payload']['generated_at'] + 900 < time() ) { throw $error; }
        }
    }
    if ( ! ai_enabled() ) { throw new RuntimeException( 'disabled' ); }
    return ai_service_request( 'analyze', array( 'request_id' => $id, 'payload' => $pending['payload'] ), $state['credential'] );
}

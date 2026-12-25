<?php
/** Optional advisory report, rendered as escaped text with explicit limitations. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

function ai_error_message( string $code ): string {
    $messages = array(
        'pending' => __( 'Your analysis is being prepared. The result will appear here after the next background check.', 'freefuture-ai-secure-monitoring' ),
        'uncertain' => __( 'The service could not confirm the result. This request will not be repeated automatically. Local checks continue; a new weekly analysis requires a paid plan and waits at least seven days.', 'freefuture-ai-secure-monitoring' ),
        'pair_expired' => __( 'The connection code has expired. Copy a new code from your SicurezzaAI account and connect again.', 'freefuture-ai-secure-monitoring' ),
        'invalid_pairing' => __( 'The connection code was not accepted. Copy a new code from your SicurezzaAI account.', 'freefuture-ai-secure-monitoring' ),
        'domain' => __( 'This installation does not match its licensed site address. Reconnect it with a code for this site.', 'freefuture-ai-secure-monitoring' ),
        'proof' => __( 'The service could not verify this site. Check that its public WordPress address is reachable, then check the connection again.', 'freefuture-ai-secure-monitoring' ),
        'trial_used' => __( 'The initial analysis included in your trial has already been used. Weekly reports require an active paid subscription.', 'freefuture-ai-secure-monitoring' ),
        'subscription_required' => __( 'Weekly reports require an active paid subscription. Local protections keep their settings.', 'freefuture-ai-secure-monitoring' ),
        'entitlement' => __( 'Your account does not currently include another AI analysis. Check your subscription in SicurezzaAI.', 'freefuture-ai-secure-monitoring' ),
        'not_due' => __( 'The next included analysis is not due yet. Paid plans include one report every seven days.', 'freefuture-ai-secure-monitoring' ),
        'budget' => __( 'AI analysis is temporarily paused by the service limit. Local checks continue.', 'freefuture-ai-secure-monitoring' ),
        'invalid_credential' => __( 'This connection is no longer valid. Reconnect using a new code from your SicurezzaAI account.', 'freefuture-ai-secure-monitoring' ),
        'unauthorized' => __( 'This connection is no longer valid. Reconnect using a new code from your SicurezzaAI account.', 'freefuture-ai-secure-monitoring' ),
    );
    return $messages[ $code ] ?? __( 'The AI report is unavailable. Check the connection below; local protections keep their settings and any previous report remains available.', 'freefuture-ai-secure-monitoring' );
}

function ai_priority_label( string $priority ): string {
    return array( 'info' => __( 'Information', 'freefuture-ai-secure-monitoring' ), 'review' => __( 'Review recommended', 'freefuture-ai-secure-monitoring' ), 'urgent' => __( 'Review promptly', 'freefuture-ai-secure-monitoring' ) )[ $priority ] ?? __( 'To review', 'freefuture-ai-secure-monitoring' );
}

/** Small coverage summary; private credentials and payloads never leave this helper. */
function ai_dashboard_status(): array {
    $status = array( 'enabled' => ai_enabled(), 'report' => false, 'attention' => false );
    try {
        $store = activity_store(); $state = ai_client_state( $store );
        $stored = $store->meta( 'ai_report' ); $snapshot = $store->meta( 'ai_report_payload' );
        if ( is_array( $stored ) && is_array( $snapshot ) && is_string( $stored['request_id'] ?? null ) && ( $stored['request_id'] ?? null ) === ( $snapshot['request_id'] ?? null )
            && is_array( $stored['report'] ?? null ) && is_array( $snapshot['payload'] ?? null ) ) {
            $payload = \IGuardian\AiReportPayload::validate( $snapshot['payload'] );
            \IGuardian\AiReportResult::validate( $stored['report'], $payload );
            $status['report'] = true;
        }
        $status['attention'] = $status['enabled'] && ( ! activity_enabled() || '' !== $state['error'] || ( '' !== $state['base_url'] && $state['base_url'] !== untrailingslashit( home_url( '/' ) ) ) );
    } catch ( \Throwable $error ) { $status['attention'] = $status['enabled']; }
    return $status;
}

function render_ai_panel(): void {
    require_reviewer();
    $enabled = ai_enabled(); $state = null; $report = null; $stored = null; $payload = null;
    try {
        $store = activity_store(); $state = ai_client_state( $store );
        $stored = $store->meta( 'ai_report' ); $snapshot = $store->meta( 'ai_report_payload' );
        if ( is_array( $stored ) && is_array( $snapshot ) && is_string( $stored['request_id'] ?? null )
            && $stored['request_id'] === ( $snapshot['request_id'] ?? null ) && is_array( $stored['report'] ?? null ) && is_array( $snapshot['payload'] ?? null ) ) {
            $payload = \IGuardian\AiReportPayload::validate( $snapshot['payload'] );
            $report = \IGuardian\AiReportResult::validate( $stored['report'], $payload );
        }
    } catch ( \Throwable $error ) { $report = null; }
    $notices = array(
        'enabled' => __( 'AI analysis enabled. The connection and first eligible report will run in the background.', 'freefuture-ai-secure-monitoring' ),
        'disabled' => __( 'Future AI requests are paused. A request already accepted by the service may still finish. Local protections keep their settings.', 'freefuture-ai-secure-monitoring' ),
        'queued' => __( 'A background connection check is queued. Any unfinished report keeps the same request identifier.', 'freefuture-ai-secure-monitoring' ),
        'unavailable' => __( 'The change could not be completed. Review the status below and try again.', 'freefuture-ai-secure-monitoring' ),
    );
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only notice; it does not confirm or perform an action.
    $notice = isset( $_GET['iguardian_ai'] ) && is_string( $_GET['iguardian_ai'] ) ? sanitize_key( wp_unslash( $_GET['iguardian_ai'] ) ) : '';
    // Do not turn malformed input into a valid success notice. Only fixed, escaped messages below can be displayed.
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Exact comparison only, with no state change.
    if ( isset( $_GET['iguardian_ai'] ) && $notice !== $_GET['iguardian_ai'] ) { $notice = ''; }
    $error = is_array( $state ) ? $state['error'] : 'storage';
    $domain_changed = is_array( $state ) && '' !== $state['base_url'] && $state['base_url'] !== untrailingslashit( home_url( '/' ) );
    $reconnect = $domain_changed || in_array( $error, array( 'invalid_credential', 'unauthorized', 'domain' ), true );
    ?>
    <section id="ig-ai" class="ig-activity" aria-labelledby="ig-ai-title">
    <div class="ig-activity-heading"><div><p class="ig-eyebrow"><?php esc_html_e( 'YOUR NEXT USEFUL CHECKS', 'freefuture-ai-secure-monitoring' ); ?></p><h2 id="ig-ai-title"><?php esc_html_e( 'Your AI review', 'freefuture-ai-secure-monitoring' ); ?></h2></div><span class="ig-state ig-neutral"><?php echo esc_html( $enabled ? __( 'Enabled for background checks', 'freefuture-ai-secure-monitoring' ) : __( 'Optional · paused', 'freefuture-ai-secure-monitoring' ) ); ?></span></div>
    <?php if ( isset( $notices[ $notice ] ) ) : ?><p class="ig-callout" role="status"><?php echo esc_html( $notices[ $notice ] ); ?></p><?php endif; ?>
    <p><?php esc_html_e( 'AI explains the activity it can see and suggests useful checks. It does not make changes or guarantee that your site is safe.', 'freefuture-ai-secure-monitoring' ); ?></p>
    <?php if ( '' !== $error ) : ?><p class="ig-callout"><?php echo esc_html( ai_error_message( $error ) ); ?></p><?php endif; ?>
    <?php if ( ! activity_enabled() ) : ?><p class="ig-callout"><?php esc_html_e( 'Start local observation first. While observation is paused, no new AI data is sent.', 'freefuture-ai-secure-monitoring' ); ?></p><?php endif; ?>
    <?php if ( null === $report ) : ?><p><?php esc_html_e( 'No completed AI review yet. Once enabled, it runs in the background; local checks continue below.', 'freefuture-ai-secure-monitoring' ); ?></p>
    <?php else : ?>
        <h3><?php esc_html_e( 'Latest review', 'freefuture-ai-secure-monitoring' ); ?></h3><p><?php echo esc_html( activity_time( $stored['completed_at'] ?? 0 ) ); ?> · <?php echo esc_html( ai_priority_label( $report['overall_priority'] ) ); ?></p>
        <p><?php echo esc_html( $report['summary'] ); ?></p>
        <?php foreach ( $report['findings'] as $finding ) : ?>
            <article class="ig-card"><h4><?php echo esc_html( $finding['title'] ); ?></h4><p><strong><?php echo esc_html( ai_priority_label( $finding['priority'] ) ); ?></strong> · <?php echo esc_html( array( 'observation' => __( 'Observed fact', 'freefuture-ai-secure-monitoring' ), 'correlation' => __( 'Related signals, not proof of cause', 'freefuture-ai-secure-monitoring' ), 'hypothesis' => __( 'Hypothesis to verify', 'freefuture-ai-secure-monitoring' ) )[ $finding['basis'] ] ); ?></p>
            <h5><?php esc_html_e( 'What to do next', 'freefuture-ai-secure-monitoring' ); ?></h5><ul><?php foreach ( $finding['actions'] as $action ) : ?><li><?php echo esc_html( $action ); ?></li><?php endforeach; ?></ul>
            <details><summary><?php esc_html_e( 'Why this was flagged', 'freefuture-ai-secure-monitoring' ); ?></summary><p><?php echo esc_html( $finding['explanation'] ); ?></p></details>
            </article>
        <?php endforeach; ?>
        <?php foreach ( array( 'missing_information' => __( 'What still needs checking', 'freefuture-ai-secure-monitoring' ), 'limitations' => __( 'Limits of this report', 'freefuture-ai-secure-monitoring' ) ) as $key => $label ) : ?>
            <?php if ( $report[ $key ] ) : ?><details><summary><?php echo esc_html( $label ); ?></summary><ul><?php foreach ( $report[ $key ] as $line ) : ?><li><?php echo esc_html( $line ); ?></li><?php endforeach; ?></ul></details><?php endif; ?>
        <?php endforeach; ?>
        <p class="ig-muted"><?php esc_html_e( 'This review covers the information available at the time shown. You choose whether to act yourself or ask someone you trust.', 'freefuture-ai-secure-monitoring' ); ?></p>
    <?php endif; ?>
    <details class="ig-ai-manage" <?php echo null === $report || '' !== $error ? 'open' : ''; ?>><summary><?php esc_html_e( 'Manage AI analysis', 'freefuture-ai-secure-monitoring' ); ?></summary>
    <p><?php esc_html_e( 'One initial review is included during your trial, then one every seven days with an active paid plan. Local checks keep working between reviews.', 'freefuture-ai-secure-monitoring' ); ?></p>
    <p><?php esc_html_e( 'Activating this option lets FreeFuture AI Secure Monitoring send a small activity summary to its AI service. It does not change your other connection settings.', 'freefuture-ai-secure-monitoring' ); ?></p>
    <?php if ( ! $enabled || $reconnect || ( ! ai_is_pilot() && empty( $state['credential'] ) ) ) : ?>
        <details><summary><?php esc_html_e( 'What leaves this site?', 'freefuture-ai-secure-monitoring' ); ?></summary><p><?php esc_html_e( 'Your consent allows FreeFuture AI Secure Monitoring to contact only its AI service even when external connections are blocked. Other connections keep your existing rules.', 'freefuture-ai-secure-monitoring' ); ?></p><p><?php esc_html_e( 'Only bounded activity counts, time windows, configuration signals and account aliases are sent to FreeFuture and OpenAI. Email contents, passwords, IP addresses, account names and raw logs are excluded. The site address is used by FreeFuture to verify the connection. API abuse-monitoring data may be retained by OpenAI for up to 30 days; disabling response storage is not zero retention.', 'freefuture-ai-secure-monitoring' ); ?></p><p><a href="https://sicurezzaai.it/privacy/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy information', 'freefuture-ai-secure-monitoring' ); ?></a></p></details>
        <?php setup_form_start( 'iguardian_ai_enable', 'iguardian-ai-enable' ); ?>
        <?php if ( ! ai_is_pilot() && ( empty( $state['credential'] ) || $reconnect ) ) : ?>
            <p><a href="https://sicurezzaai.it/account/" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open your SicurezzaAI account to copy the connection code', 'freefuture-ai-secure-monitoring' ); ?></a></p>
            <p><label for="iguardian-ai-code"><?php esc_html_e( 'Connection code', 'freefuture-ai-secure-monitoring' ); ?></label><br><input id="iguardian-ai-code" name="iguardian_ai_code" type="password" autocomplete="off" maxlength="54" required class="regular-text"></p>
        <?php endif; ?>
        <p><label><input name="iguardian_ai_consent" value="1" type="checkbox" required> <?php esc_html_e( 'Enable optional AI analysis and send the minimized activity data described above to FreeFuture and OpenAI.', 'freefuture-ai-secure-monitoring' ); ?></label></p>
        <button class="button button-primary" type="submit" <?php disabled( ! activity_enabled() || null === $state ); ?>><?php esc_html_e( 'Connect and enable AI reports', 'freefuture-ai-secure-monitoring' ); ?></button></form>
    <?php endif; ?>
    <?php if ( $enabled ) : ?><div class="ig-activity-meta"><?php setup_form_start( 'iguardian_ai_retry', 'iguardian-ai-retry' ); ?><button class="button" type="submit"><?php esc_html_e( 'Check connection and unfinished report', 'freefuture-ai-secure-monitoring' ); ?></button></form><?php setup_form_start( 'iguardian_ai_disable', 'iguardian-ai-disable' ); ?><button class="button" type="submit"><?php esc_html_e( 'Pause AI analysis', 'freefuture-ai-secure-monitoring' ); ?></button></form></div><?php endif; ?>
    </details>
    </section>
    <?php
    render_coverage_panel();
}

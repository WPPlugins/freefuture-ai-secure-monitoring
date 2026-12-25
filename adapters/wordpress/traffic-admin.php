<?php
/** Local sign-in observations and collection status for site administrators. */
namespace IGuardian\WordPress;
use IGuardian\LoginTraffic;
defined( 'ABSPATH' ) || exit;

function render_traffic_monitor( \IGuardian\ActivityStore $store, array $health ): void {
	if ( ! current_user_can( 'manage_options' ) ) { return; }
	$mode = traffic_origin_mode();
	$options = array(
		'local' => __( 'Local server data only', 'freefuture-ai-secure-monitoring' ),
		'cloudflare' => __( 'Cloudflare country', 'freefuture-ai-secure-monitoring' ),
		'cloudflare_asn' => __( 'Cloudflare country and configured network header', 'freefuture-ai-secure-monitoring' ),
	);
	?>
	<details class="ig-tr-diagnostics" <?php if ( ! empty( $health['degraded'] ) ) { echo 'open'; } ?>>
	<summary><?php esc_html_e( 'Monitoring health and schedule', 'freefuture-ai-secure-monitoring' ); ?></summary>
	<dl>
	<?php
	$rows = array(
		__( 'Last event collected', 'freefuture-ai-secure-monitoring' ) => activity_time( $health['last_collection'] ?? 0 ),
		__( 'History analysed through', 'freefuture-ai-secure-monitoring' ) => activity_time( $health['analysis_window'] ?? 0 ),
		__( 'Next scheduled check', 'freefuture-ai-secure-monitoring' ) => activity_time( $health['next_check'] ?? 0 ),
		__( 'History waiting for analysis (minutes)', 'freefuture-ai-secure-monitoring' ) => number_format_i18n( intdiv( (int) ( $health['backlog_seconds'] ?? 0 ), 60 ) ),
		__( 'Intervals processed in the last run', 'freefuture-ai-secure-monitoring' ) => number_format_i18n( (int) ( $health['last_processed'] ?? 0 ) ),
		__( 'Lost events reported (minimum)', 'freefuture-ai-secure-monitoring' ) => number_format_i18n( (int) ( $health['lost_events'] ?? 0 ) ),
	);
	if ( ! empty( $health['last_error_at'] ) ) {
		$rows[ __( 'Last recorded error', 'freefuture-ai-secure-monitoring' ) ] = activity_time( $health['last_error_at'] ) . ' · ' . ( $health['last_error_code'] ?? '' );
	}
	if ( ! empty( $health['stalled_since'] ) ) {
		$rows[ __( 'History stopped advancing', 'freefuture-ai-secure-monitoring' ) ] = activity_time( $health['stalled_since'] );
	}
	foreach ( $rows as $name => $value ) {
		echo '<div><dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
	}
	?>
	</dl>
	<p><?php esc_html_e( 'Schedule WordPress tasks at least every five minutes. A stopped scheduler may also delay email alerts.', 'freefuture-ai-secure-monitoring' ); ?></p>
	</details>
	<?php
	try {
		$data = LoginTraffic::dashboard( $store->meta( 'login_traffic' ) ?? array(), time() );
		$data['enabled'] = ! empty( $health['enabled'] );
		$data['interrupted'] = max( (int) ( $health['last_gap_at'] ?? 0 ), (int) ( $health['last_error_at'] ?? 0 ) ) > time() - DAY_IN_SECONDS ||
			( ( $health['resumed_at'] ?? 0 ) > ( $health['started_at'] ?? 0 ) && $health['resumed_at'] > time() - DAY_IN_SECONDS );
		$data['cloudflare'] = 'local' !== $mode;
		render_traffic_dashboard( $data );
	} catch ( \Throwable $error ) {
		echo '<p class="ig-callout">' . esc_html__( 'Sign-in statistics are unavailable. Check the private archive.', 'freefuture-ai-secure-monitoring' ) . '</p>';
	}
	?>
	<details class="ig-tr-diagnostics">
	<summary><?php esc_html_e( 'Location settings and Cloudflare', 'freefuture-ai-secure-monitoring' ); ?></summary>
	<p><?php esc_html_e( 'Only enable Cloudflare headers if the origin verifies incoming Cloudflare traffic. Enable IP Geolocation for countries. The network option also requires Cloudflare to overwrite X-FF-Client-ASN on every request with the client ASN.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<p><?php esc_html_e( 'No Cloudflare keys or external lookups. Missing data stays unknown. Location is never used to block a visitor.', 'freefuture-ai-secure-monitoring' ); ?></p>
	<?php setup_form_start( 'iguardian_traffic_origin', 'iguardian-traffic-origin' ); ?>
	<label for="ig-origin-mode"><?php esc_html_e( 'Location source', 'freefuture-ai-secure-monitoring' ); ?></label>
	<select id="ig-origin-mode" name="iguardian_origin_mode">
	<?php foreach ( $options as $key => $label ) : ?>
		<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $mode, $key ); ?>><?php echo esc_html( $label ); ?></option>
	<?php endforeach; ?>
	</select>
	<button type="submit" class="button"><?php esc_html_e( 'Save location settings', 'freefuture-ai-secure-monitoring' ); ?></button>
	</form></details>
	<?php
}

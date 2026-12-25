<?php
/** Aggregate local authentication statistics. Receives no credentials or user objects. */
namespace IGuardian\WordPress;
use IGuardian\LoginTraffic;
defined( 'ABSPATH' ) || exit;

// Registered after the limiter at the same final priority. Core XML-RPC
// authenticates without firing wp_login, so only observe the filtered result.
add_filter( 'authenticate', __NAMESPACE__ . '\\traffic_xmlrpc_result', PHP_INT_MAX, 1 );
add_action( 'wp_login_failed', __NAMESPACE__ . '\\traffic_failure', 20, 0 );
add_action( 'wp_login', __NAMESPACE__ . '\\traffic_success', 20, 0 );
add_action( ACTIVITY_HOOK, __NAMESPACE__ . '\\traffic_cleanup', 30, 0 );
add_action( 'admin_post_iguardian_traffic_origin', __NAMESPACE__ . '\\handle_traffic_origin' );

function traffic_origin_mode(): string {
	$mode = get_option( 'iguardian_traffic_origin', 'local' );
	return in_array( $mode, array( 'cloudflare', 'cloudflare_asn' ), true ) ? $mode : 'local';
}

/** Only server variables by default. Edge headers require both opt-in and a verified proxy peer. */
function traffic_location( array $source, string $mode, array $server ): array {
	$empty = array( 'XX', '' );
	if ( empty( $source['ok'] ) ) { return $empty; }
	if ( 'cloudflare' === $source['source_kind'] ) {
		if ( ! in_array( $mode, array( 'cloudflare', 'cloudflare_asn' ), true ) ) { return $empty; }
		$country = $server['HTTP_CF_IPCOUNTRY'] ?? '';
		$asn = 'cloudflare_asn' === $mode ? ( $server['HTTP_X_FF_CLIENT_ASN'] ?? '' ) : '';
	} elseif ( 'direct' === $source['source_kind'] ) {
		$country = $server['GEOIP_COUNTRY_CODE'] ?? '';
		$asn = $server['GEOIP_ASN'] ?? '';
	} else {
		return $empty;
	}
	// Strict, bounded formats. Never use the supplied location to permit or block a request.
	$country = is_string( $country ) && preg_match( '/\A[A-Z]{2}\z/', $country ) ? $country : 'XX';
	$network = '';
	if ( is_string( $asn ) && preg_match( '/\A(?:AS)?([1-9][0-9]{0,9})\z/', $asn, $match ) && (float) $match[1] < 4294967295 ) {
		$network = 'AS' . $match[1];
	}
	return array( $country, $network );
}

function traffic_xmlrpc_result( $result ) {
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && $result instanceof \WP_User && (int) $result->ID > 0 ) {
		try {
			activity_login_success( '', $result );
			traffic_success();
		} catch ( \Throwable $error ) {
			activity_mark_failure( 'write' );
		}
	}
	return $result;
}

function traffic_failure(): void { traffic_observe( false ); }
function traffic_success(): void { traffic_observe( true ); }

function traffic_observe( bool $success ): void {
	if ( ! activity_enabled() ) { return; }
	try {
		$now = time();
		$token = '';
		$previous = '';
		$network = '';
		$country = 'XX';
		$channel = 'success';
		if ( ! $success ) {
			$channel = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ? 'xmlrpc' : ( login_protection_is_login_request() ? 'login' : 'other' );
			$source = login_protection_request_source();
			if ( ! empty( $source['ok'] ) ) {
				$salt = wp_salt( 'auth' );
				if ( is_string( $salt ) && '' !== $salt ) {
					$prefix = 'ff-traffic|' . (int) get_current_blog_id() . '|';
					$day = intdiv( $now, 86400 );
					$token = substr( hash_hmac( 'sha256', $prefix . $day . '|' . $source['address'], $salt ), 0, 24 );
					if ( $now % 86400 < 300 ) {
						$previous = substr( hash_hmac( 'sha256', $prefix . ( $day - 1 ) . '|' . $source['address'], $salt ), 0, 24 );
					}
					unset( $salt );
				}
				list( $country, $network ) = traffic_location( $source, traffic_origin_mode(), $_SERVER );
			}
			unset( $source );
		}
		$store = activity_store();
		$evidence = $store->recordTraffic( $now, $channel, $token, $country, $network, $previous );
		if ( $evidence ) { traffic_incident( $store, $evidence ); }
	} catch ( \Throwable $error ) {
		// The separate activity counter can still succeed. Never affect an authentication decision.
		activity_mark_failure( 'write' );
	}
}

function traffic_incident( \IGuardian\ActivityStore $store, array $evidence ): void {
	$at = (int) $evidence['window_end'];
	$store->upsertIncident( array(
		'dedupe_key' => 'login_distributed:day:' . intdiv( $at, 86400 ),
		'kind' => 'login_distributed', 'severity' => 'medium', 'evidence' => $evidence,
		'first_seen' => $at, 'last_seen' => $at,
	), max( time(), $at ) );
	do_action( 'iguardian_activity_urgent' );
	$store->acknowledgeTraffic( $at );
}

function traffic_cleanup(): void {
	try {
		$settings = get_option( ACTIVITY_SETTINGS_OPTION, array() );
		if ( activity_enabled() || ! empty( $settings['started_at'] ) ) {
			$store = activity_store();
			$store->trimTraffic( time() );
			$pending = $store->meta( 'login_traffic' )['pending'] ?? null;
			if ( activity_enabled() && is_array( $pending ) ) { traffic_incident( $store, $pending ); }
		}
	} catch ( \Throwable $error ) {
		if ( activity_enabled() ) { activity_mark_failure( 'storage' ); }
	}
}

/** Summaries describe their own time interval, independently of mail delivery time. */
function traffic_peak_context( int $now ): array {
	$counts = LoginTraffic::recent( activity_store()->meta( 'login_traffic' ) ?? array(), $now );
	unset( $counts['countries']['XX'] );
	$counts['countries'] = array_slice( $counts['countries'], 0, 1, true );
	$counts['networks'] = array_slice( $counts['networks'], 0, 1, true );
	return $counts;
}

function traffic_mail_summary( int $now, ?array $context = null ): string {
	$counts = $context ?? traffic_peak_context( $now );
	if ( ! $counts['failed'] ) { return ''; }
	/* translators: 1: login failures, 2: XML-RPC failures, 3: other failures, 4: estimated distinct sources. */
	$message = sprintf( __( 'Last five minute buckets. Login page %1$d, XML-RPC %2$d, other failures %3$d. Estimated sources %4$s.', 'freefuture-ai-secure-monitoring' ), $counts['login'], $counts['xmlrpc'], $counts['other'], $counts['sources'] >= 128 ? '128+' : ( $counts['sources'] ? (string) $counts['sources'] : '—' ) );
	unset( $counts['countries']['XX'] );
	$country = array_key_first( $counts['countries'] );
	$asn = array_key_first( $counts['networks'] );
	if ( is_string( $country ) && preg_match( '/\A[A-Z]{2}\z/', $country ) ) {
		/* translators: %s: ISO country code. */
		$message .= ' ' . sprintf( __( 'Most frequent known country code %s.', 'freefuture-ai-secure-monitoring' ), $country );
	}
	if ( is_string( $asn ) && preg_match( '/\AAS[0-9]{1,10}\z/', $asn ) ) {
		/* translators: %s: autonomous system number. */
		$message .= ' ' . sprintf( __( 'Most frequent known network %s.', 'freefuture-ai-secure-monitoring' ), $asn );
	}
	if ( $counts['xmlrpc'] ) {
		$message .= ' ' . __( 'Check XML-RPC clients and the XML-RPC protection setting.', 'freefuture-ai-secure-monitoring' );
	}
	return $message;
}

function handle_traffic_origin(): void {
	setup_require_admin_post();
	check_admin_referer( 'iguardian-traffic-origin', 'iguardian_setup_nonce' );
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Strict literal enum, reject altered values.
	$choice = $_POST['iguardian_origin_mode'] ?? null;
	if ( ! in_array( $choice, array( 'local', 'cloudflare', 'cloudflare_asn' ), true ) ) {
		review_error( __( 'Choose a location source.', 'freefuture-ai-secure-monitoring' ), 400 );
		return;
	}
	setup_save_option( 'iguardian_traffic_origin', $choice );
	activity_admin_redirect( 'traffic_saved' );
}

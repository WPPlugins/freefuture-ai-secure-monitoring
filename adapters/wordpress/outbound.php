<?php
/**
 * Optional destination policy for requests made through the WordPress HTTP API.
 *
 * This is an origin policy, not a content scanner or a network firewall. Direct
 * cURL, streams, sockets, browser requests and trusted code replacing these hooks
 * are outside its coverage. Observations are a bounded, approximate inventory.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

const OUTBOUND_SETTINGS_OPTION     = 'iguardian_outbound_settings';
const OUTBOUND_OBSERVATIONS_OPTION = 'iguardian_outbound_observations';
const OUTBOUND_MAX_ORIGINS         = 100;
const OUTBOUND_RETENTION_SECONDS   = 7 * 24 * 60 * 60;

add_filter( 'http_request_args', __NAMESPACE__ . '\\outbound_guard_args', PHP_INT_MAX, 2 );
add_filter( 'pre_http_request', __NAMESPACE__ . '\\outbound_guard_request', PHP_INT_MAX, 3 );
add_action( 'shutdown', __NAMESPACE__ . '\\outbound_flush_observations' );
add_action( 'admin_init', __NAMESPACE__ . '\\outbound_prune_observations' );
add_action( 'iguardian_recover_wp_notifications', __NAMESPACE__ . '\\outbound_prune_observations' );

/**
 * Extract an unambiguous HTTP(S) origin. Never include credentials or URL data.
 *
 * Host names must use ASCII/punycode. Explicit default ports are canonicalized.
 * This does not resolve DNS or certify the origin's owner or the request body.
 *
 * @param string $url Absolute request URL.
 */
function outbound_normalize_origin( string $url ): ?string {
	if ( '' === $url || strlen( $url ) > 16384 || preg_match( '/[\x00-\x20\x7f\\\\]/', $url ) ) {
		return null;
	}
	$parts = wp_parse_url( $url );
	if ( ! is_array( $parts ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
		return null;
	}
	$scheme = strtolower( $parts['scheme'] );
	$host   = strtolower( $parts['host'] );
	if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || strlen( $host ) > 253 ) {
		return null;
	}
	if ( 0 === strpos( $host, '[' ) && ']' === substr( $host, -1 ) ) {
		$address = substr( $host, 1, -1 );
		if ( false === filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return null;
		}
		$host = '[' . inet_ntop( inet_pton( $address ) ) . ']';
	} elseif ( ! preg_match( '/\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.?\z/D', $host ) ) {
		return null;
	} else {
		foreach ( explode( '.', rtrim( $host, '.' ) ) as $label ) {
			if ( strlen( $label ) > 63 || ! preg_match( '/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/D', $label ) ) {
				return null;
			}
		}
		// cURL accepts shorthand, octal and hexadecimal IPv4 spellings. Reject
		// these ambiguous hosts rather than storing an address as a DNS name.
		if ( preg_match( '/\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*\.?\z/Di', $host )
			&& false === filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return null;
		}
	}
	$default_port = 'https' === $scheme ? 443 : 80;
	$port         = $parts['port'] ?? $default_port;
	if ( ! is_int( $port ) || $port < 1 || $port > 65535 ) {
		return null;
	}
	return $scheme . '://' . $host . ( $port === $default_port ? '' : ':' . $port );
}

/**
 * Validate administrator-supplied settings without writing them.
 *
 * Callers must check capabilities, CSRF and explicit enforcement confirmation.
 *
 * @param array $settings Mode and exact origins.
 * @return array|\WP_Error Normalized settings, or a safe error without input data.
 */
function outbound_validate_settings( array $settings ) {
	if ( ! isset( $settings['mode'], $settings['allowed_origins'] )
		|| ! in_array( $settings['mode'], array( 'off', 'observe', 'enforce' ), true )
		|| ! is_array( $settings['allowed_origins'] )
		|| count( $settings['allowed_origins'] ) > OUTBOUND_MAX_ORIGINS ) {
		return new \WP_Error( 'iguardian_outbound_settings', __( 'Choose a valid connection mode and no more than 100 approved origins.', 'freefuture-ai-secure-monitoring' ) );
	}
	$origins = array();
	foreach ( $settings['allowed_origins'] as $raw ) {
		if ( ! is_string( $raw ) ) {
			return new \WP_Error( 'iguardian_outbound_origin', __( 'Enter one HTTP or HTTPS origin per line, without credentials, paths, queries or fragments.', 'freefuture-ai-secure-monitoring' ) );
		}
		$raw    = trim( $raw );
		$origin = outbound_normalize_origin( $raw );
		$parts  = wp_parse_url( $raw );
		if ( null === $origin || ! is_array( $parts ) || isset( $parts['query'] ) || isset( $parts['fragment'] )
			|| ( isset( $parts['path'] ) && ! in_array( $parts['path'], array( '', '/' ), true ) ) ) {
			return new \WP_Error( 'iguardian_outbound_origin', __( 'Enter one HTTP or HTTPS origin per line, without credentials, paths, queries or fragments.', 'freefuture-ai-secure-monitoring' ) );
		}
		$origins[] = $origin;
	}
	$origins = array_values( array_unique( $origins ) );
	sort( $origins, SORT_STRING );
	return array(
		'mode'            => $settings['mode'],
		'allowed_origins' => $origins,
	);
}

/**
 * Read the optional policy; absent configuration is off, corrupt data fails closed.
 */
function outbound_settings(): array {
	static $previous  = null;
	static $validated = null;
	$raw              = get_option( OUTBOUND_SETTINGS_OPTION, false );
	// Read the option each time so changes (including filters) take effect during
	// this execution. Only repeat URL validation when the option value changes.
	if ( null !== $validated && $raw === $previous ) {
		return $validated;
	}
	$previous = $raw;
	if ( false === $raw ) {
		$validated = array(
			'mode'            => 'off',
			'allowed_origins' => array(),
		);
		return $validated;
	}
	$settings  = is_array( $raw ) ? outbound_validate_settings( $raw ) : null;
	$validated = is_array( $settings ) ? $settings : array(
		'mode'            => 'enforce',
		'allowed_origins' => array(),
	);
	return $validated;
}

/**
 * In enforcement mode, redirects must not create an unchecked second connection.
 *
 * WordPress converts redirection=0 to Requests follow_redirects=false. The calling
 * integration receives the initial 3xx response and must handle it explicitly.
 *
 * @param array  $args WordPress HTTP request arguments.
 * @param string $url  Request URL (not logged here).
 */
function outbound_guard_args( array $args, string $url ): array { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Preserve the WordPress filter signature; no URL data is needed for the redirect setting.
	if ( 'enforce' === outbound_settings()['mode'] ) {
		$args['redirection']  = 0;
		$args['_redirection'] = 0;
	}
	return $args;
}

/**
 * Check the initial destination before WordPress starts its HTTP transport.
 *
 * @param $pre  Existing short-circuit response.
 * @param array  $args Parsed WordPress arguments.
 * @param string $url  Request URL.
 * @return mixed Existing response, false, or WP_Error before transmission.
 */
function outbound_guard_request( $pre, array $args, string $url ) {
	if ( false !== $pre ) {
		return $pre;
	}
	// Explicit AI consent authorizes only the plugin's fixed, marked service calls.
	if ( function_exists( __NAMESPACE__ . '\\ai_http_authorized' ) && ai_http_authorized( $args, $url ) ) { return false; }
	$settings = outbound_settings();
	if ( 'off' === $settings['mode'] ) {
		return false;
	}
	$origin  = outbound_normalize_origin( $url );
	$allowed = null !== $origin && in_array( $origin, $settings['allowed_origins'], true );
	if ( 'observe' === $settings['mode'] ) {
		outbound_record_observation( $origin, $allowed ? 'observed_allowed' : 'observed_unknown' );
		return false;
	}
	if ( ! $allowed ) {
		$decision = null === $origin ? 'invalid' : 'blocked';
		outbound_record_observation( $origin, $decision );
		return new \WP_Error( 'iguardian_outbound_blocked', outbound_reason( $decision ) );
	}
	// A later argument filter cannot silently re-enable redirects before this gate.
	if ( ! isset( $args['redirection'] ) || 0 !== $args['redirection'] ) {
		outbound_record_observation( $origin, 'redirect_policy' );
		return new \WP_Error( 'iguardian_outbound_redirect_policy', outbound_reason( 'redirect_policy' ) );
	}
	outbound_record_observation( $origin, 'allowed' );
	return false;
}

/**
 * Explain the actual local decision; never claim an origin proves authorization.
 *
 * @param string $decision Decision code from the inventory.
 */
function outbound_reason( string $decision ): string {
	$reasons = array(
		'observed_allowed' => __( 'Observed only. The destination is on the approved list; the connection was not blocked by FreeFuture AI Secure Monitoring.', 'freefuture-ai-secure-monitoring' ),
		'observed_unknown' => __( 'Observed only. The destination is not on the approved list; FreeFuture AI Secure Monitoring did not block the connection or add it automatically.', 'freefuture-ai-secure-monitoring' ),
		'allowed'          => __( 'The destination is on the approved list. FreeFuture AI Secure Monitoring allowed this connection without certifying its contents. Automatic redirects are disabled.', 'freefuture-ai-secure-monitoring' ),
		'blocked'          => __( 'FreeFuture AI Secure Monitoring blocked the connection before transmission because the destination is not on the approved list. The administrator can review the destination and the calling integration can retry.', 'freefuture-ai-secure-monitoring' ),
		'invalid'          => __( 'FreeFuture AI Secure Monitoring blocked the connection before transmission because its HTTP or HTTPS destination could not be verified.', 'freefuture-ai-secure-monitoring' ),
		'redirect_policy'  => __( 'FreeFuture AI Secure Monitoring blocked the connection because another component re-enabled automatic redirects. Check the integration before retrying.', 'freefuture-ai-secure-monitoring' ),
	);
	return $reasons[ $decision ] ?? __( 'No connection decision is available.', 'freefuture-ai-secure-monitoring' );
}

/**
 * Keep at most 100 aggregate rows in memory for this WordPress execution.
 *
 * @return array Reference to the private in-process buffer.
 */
function &outbound_observation_buffer(): array {
	static $buffer = array();
	return $buffer;
}

/**
 * Redact destination IP literals in the inventory; do not persist request data.
 *
 * @param string|null $origin Normalized origin, or null for an invalid URL.
 */
function outbound_inventory_origin( ?string $origin ): string {
	if ( null === $origin ) {
		return '[invalid destination]';
	}
	$parts = wp_parse_url( $origin );
	$host  = trim( $parts['host'], '[]' );
	if ( false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
		return $parts['scheme'] . '://[address redacted]' . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' );
	}
	return $origin;
}

/**
 * Add a metadata sample. Flush once at shutdown, without email or network calls.
 *
 * @param string|null $origin   Normalized origin.
 * @param string      $decision Local decision code.
 */
function outbound_record_observation( ?string $origin, string $decision ): void {
	$origin = outbound_inventory_origin( $origin );
	$key    = hash( 'sha256', $origin . '|' . $decision );
	$buffer =& outbound_observation_buffer();
	$now    = gmdate( 'Y-m-d\TH:i:s\Z' );
	if ( isset( $buffer[ $key ] ) ) {
		$buffer[ $key ]['count']     = min( 1000000000, $buffer[ $key ]['count'] + 1 );
		$buffer[ $key ]['last_seen'] = $now;
		return;
	}
	if ( count( $buffer ) >= OUTBOUND_MAX_ORIGINS ) {
		array_shift( $buffer );
	}
	$buffer[ $key ] = array(
		'origin'     => $origin,
		'decision'   => $decision,
		'count'      => 1,
		'first_seen' => $now,
		'last_seen'  => $now,
	);
}

/**
 * Read bounded, recent samples. Reasons are generated in the current locale.
 *
 * This is not an append-only audit: concurrent requests can lose counts, samples
 * can be evicted and a process that never reaches shutdown may leave no sample.
 */
function outbound_observations(): array {
	$stored = get_option( OUTBOUND_OBSERVATIONS_OPTION, array() );
	if ( ! is_array( $stored ) ) {
		return array();
	}
	$rows   = array();
	$cutoff = time() - OUTBOUND_RETENTION_SECONDS;
	foreach ( array_slice( $stored, 0, OUTBOUND_MAX_ORIGINS ) as $row ) {
		if ( ! is_array( $row ) || ! isset( $row['origin'], $row['decision'], $row['count'], $row['first_seen'], $row['last_seen'] )
			|| ! is_string( $row['origin'] ) || ! is_string( $row['first_seen'] ) || ! is_string( $row['last_seen'] )
			|| ! is_int( $row['count'] ) || $row['count'] < 1
			|| ! in_array( $row['decision'], array( 'observed_allowed', 'observed_unknown', 'allowed', 'blocked', 'invalid', 'redirect_policy' ), true ) ) {
			continue;
		}
		$is_redacted = '[invalid destination]' === $row['origin'] || preg_match( '/\Ahttps?:\/\/\[address redacted\](?::[0-9]{1,5})?\z/D', $row['origin'] );
		if ( ! $is_redacted && outbound_normalize_origin( $row['origin'] ) !== $row['origin'] ) {
			continue;
		}
		$last  = strtotime( $row['last_seen'] );
		$first = strtotime( $row['first_seen'] );
		if ( false === $last || false === $first || $last < $cutoff || $last > time() + 60 ) {
			continue;
		}
		$rows[] = array(
			'origin'     => $row['origin'],
			'decision'   => $row['decision'],
			'count'      => min( 1000000000, $row['count'] ),
			'first_seen' => gmdate( 'Y-m-d\TH:i:s\Z', $first ),
			'last_seen'  => gmdate( 'Y-m-d\TH:i:s\Z', $last ),
			'reason'     => outbound_reason( $row['decision'] ),
		);
	}
	return outbound_sort_observations( $rows );
}

/** Preserve tie order on PHP 7.4 as well as runtimes with a stable native sort. */
function outbound_sort_observations( array $rows ): array {
	$ordered = array();
	foreach ( array_values( $rows ) as $index => $row ) {
		$ordered[] = array( 'row' => $row, 'index' => $index );
	}
	usort( $ordered, static function ( array $a, array $b ): int {
		$time = strcmp( $b['row']['last_seen'], $a['row']['last_seen'] );
		return 0 !== $time ? $time : $a['index'] <=> $b['index'];
	} );
	return array_column( $ordered, 'row' );
}

/**
 * Persist one bounded inventory update per PHP execution, with autoload disabled.
 */
function outbound_flush_observations(): void {
	$buffer =& outbound_observation_buffer();
	if ( array() === $buffer ) {
		return;
	}
	$rows = array();
	foreach ( outbound_observations() as $row ) {
		unset( $row['reason'] );
		$rows[ hash( 'sha256', $row['origin'] . '|' . $row['decision'] ) ] = $row;
	}
	foreach ( $buffer as $key => $row ) {
		if ( isset( $rows[ $key ] ) ) {
			$row['count']      = min( 1000000000, $row['count'] + $rows[ $key ]['count'] );
			$row['first_seen'] = min( $row['first_seen'], $rows[ $key ]['first_seen'] );
		}
		$rows[ $key ] = $row;
	}
	$buffer = array();
	// New samples win ties so sustained traffic cannot permanently hide new origins.
	$rows = array_reverse( array_values( $rows ) );
	$rows = outbound_sort_observations( $rows );
	update_option( OUTBOUND_OBSERVATIONS_OPTION, array_slice( $rows, 0, OUTBOUND_MAX_ORIGINS ), false );
}

/**
 * Remove expired samples even after observation is disabled.
 *
 * Reuses the plugin's hourly recovery schedule and admin visits. WP-Cron still
 * depends on traffic unless the operator schedules it externally.
 */
function outbound_prune_observations(): void {
	$stored = get_option( OUTBOUND_OBSERVATIONS_OPTION, false );
	if ( false === $stored ) {
		return;
	}
	$rows = outbound_observations();
	foreach ( $rows as &$row ) {
		unset( $row['reason'] );
	}
	unset( $row );
	if ( $stored !== $rows ) {
		update_option( OUTBOUND_OBSERVATIONS_OPTION, $rows, false );
	}
}

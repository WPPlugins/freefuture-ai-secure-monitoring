<?php
/**
 * Optional, bounded pauses on the standard WordPress login and XML-RPC.
 * No usernames, passwords or clear IP addresses are persisted by this adapter.
 *
 * @package IGuardian
 */
namespace IGuardian\WordPress;

use Throwable;

defined( 'ABSPATH' ) || exit;

const LOGIN_PROTECTION_OPTION        = 'iguardian_login_protection';
const LOGIN_PROTECTION_HEALTH_OPTION = 'iguardian_login_protection_health';
const LOGIN_PROTECTION_ERRORS        = array( '', 'settings', 'unsupported', 'source_missing', 'source_invalid', 'private_source', 'proxy_missing', 'proxy_invalid', 'proxy_shared', 'storage', 'audit' );
const LOGIN_PROTECTION_SOURCES       = array( 'none', 'direct', 'cloudflare', 'development' );

// Cloudflare's official published edge ranges, checked 12 November 2026.
// https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/
// No remote request or untrusted forwarded-IP list is used during authentication.
const LOGIN_PROTECTION_CLOUDFLARE = array(
	'173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
	'141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
	'197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
	'104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
	'2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
	'2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
);

// Only the final authentication result reaches this callback. Credential arguments
// two and three are deliberately never received, inspected or logged here.
add_filter( 'authenticate', __NAMESPACE__ . '\\login_protection_authenticate', PHP_INT_MAX, 1 );

/**
 * Existing installations keep the original login-only, fixed 60-second policy.
 * No malformed setting can opt a site into a new channel or a longer pause.
 */
function login_protection_policy( array $settings ): array {
	return array(
		'xmlrpc'    => true === ( $settings['xmlrpc'] ?? false ),
		'max_pause' => in_array( $settings['max_pause'] ?? null, array( 60, 300, 900 ), true ) ? $settings['max_pause'] : 60,
	);
}

/** The gate is independent of the optional activity-observation switch. */
function login_protection_enabled(): bool {
	try {
		$value = get_option( LOGIN_PROTECTION_OPTION, array() );
		return ! is_multisite() && is_array( $value ) && true === ( $value['enabled'] ?? false );
	} catch ( Throwable $error ) {
		return false;
	}
}

/** An XML-RPC gate is opt-in. Never infer its route from a visitor-supplied path. */
function login_protection_is_login_request( bool $allow_xmlrpc = false ): bool {
	if ( in_array( php_sapi_name(), array( 'cli', 'phpdbg' ), true )
		|| ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST )
		|| ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'DOING_AJAX' ) && DOING_AJAX ) ) {
		return false;
	}
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Server method is compared with the exact ASCII literal POST, never rendered or used as a path/query.
	if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
		return false;
	}
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return $allow_xmlrpc;
	}
	if ( 'wp-login.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) {
		return false;
	}
	// Core normalizes unknown (and malformed) actions to login. Its effective
	// action must win, otherwise adding ?action=anything would bypass this gate.
	if ( isset( $GLOBALS['action'] ) ) {
		return 'login' === $GLOBALS['action'];
	}
	// A conservative fallback for hosts that omit the normal core global.
	$requested = $_REQUEST['action'] ?? 'login'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only route scoping; only the exact scalar login is accepted below. Core owns authentication and its effective action takes precedence.
	return is_string( $requested ) && 'login' === $requested
		&& ! isset( $_GET['key'] ) && ! isset( $_GET['checkemail'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Exclusion only.
}

/** Canonical text is used only in request memory, including normalization of IPv4-mapped IPv6. */
function login_protection_canonical_ip( $input ): ?string {
	if ( ! is_string( $input ) || '' === $input || strlen( $input ) > 45 || false !== strpos( $input, "\0" ) || false !== strpos( $input, '%' ) ) {
		return null;
	}
	$packed = @inet_pton( $input ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Invalid peer/header data becomes a controlled missing-source state.
	if ( false === $packed ) {
		return null;
	}
	if ( 16 === strlen( $packed ) && substr( $packed, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
		$packed = substr( $packed, 12 );
	}
	$text = inet_ntop( $packed );
	return false === $text ? null : strtolower( $text );
}

/** Binary prefix comparison; neither DNS nor textual-prefix matching is involved. */
function login_protection_ip_in_cidr( string $address, string $cidr ): bool {
	$parts = explode( '/', $cidr, 2 );
	if ( 2 !== count( $parts ) || ! ctype_digit( $parts[1] ) ) {
		return false;
	}
	$ip = @inet_pton( $address ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Controlled parse failure.
	$network = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Only constant range definitions are used in production.
	$bits = (int) $parts[1];
	if ( false === $ip || false === $network || strlen( $ip ) !== strlen( $network ) || $bits > 8 * strlen( $ip ) ) {
		return false;
	}
	$bytes = intdiv( $bits, 8 );
	if ( substr( $ip, 0, $bytes ) !== substr( $network, 0, $bytes ) ) {
		return false;
	}
	$remainder = $bits % 8;
	return 0 === $remainder || ( ord( $ip[ $bytes ] ) & ( 255 << ( 8 - $remainder ) ) ) === ( ord( $network[ $bytes ] ) & ( 255 << ( 8 - $remainder ) ) );
}

function login_protection_public_ip( string $address ): bool {
	if ( false === filter_var( $address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
		return false;
	}
	// PHP's reserved-range filter does not reject every shared or multicast range.
	foreach ( array( '100.64.0.0/10', '224.0.0.0/4', '240.0.0.0/4', 'ff00::/8' ) as $range ) {
		if ( login_protection_ip_in_cidr( $address, $range ) ) {
			return false;
		}
	}
	return true;
}

/**
 * Resolve a source in memory only. Never persist or display this function's address.
 * CF-Connecting-IPv6 is used only with Cloudflare's documented pseudo-IPv4 overwrite.
 *
 * @return array{ok:bool,address:?string,source_kind:string,reason:string}
 */
function login_protection_source( array $server, bool $local = false ): array {
	$fail = static fn ( string $reason, string $kind = 'none' ): array => array( 'ok' => false, 'address' => null, 'source_kind' => $kind, 'reason' => $reason );
	$peer = login_protection_canonical_ip( $server['REMOTE_ADDR'] ?? null );
	if ( null === $peer ) {
		return $fail( isset( $server['REMOTE_ADDR'] ) ? 'source_invalid' : 'source_missing' );
	}
	$cloudflare = false;
	foreach ( LOGIN_PROTECTION_CLOUDFLARE as $range ) {
		if ( login_protection_ip_in_cidr( $peer, $range ) ) {
			$cloudflare = true;
			break;
		}
	}
	if ( $cloudflare ) {
		$visitor = login_protection_canonical_ip( $server['HTTP_CF_CONNECTING_IP'] ?? null );
		if ( null === $visitor ) {
			return $fail( isset( $server['HTTP_CF_CONNECTING_IP'] ) ? 'proxy_invalid' : 'proxy_missing', 'cloudflare' );
		}
		if ( login_protection_ip_in_cidr( $visitor, '240.0.0.0/4' ) ) {
			$ipv6 = login_protection_canonical_ip( $server['HTTP_CF_CONNECTING_IPV6'] ?? null );
			if ( null === $ipv6 || false === strpos( $ipv6, ':' ) || ! login_protection_public_ip( $ipv6 ) ) {
				return $fail( 'proxy_invalid', 'cloudflare' );
			}
			$visitor = $ipv6;
		}
		// Cloudflare identifies cross-zone Worker subrequests with one shared IP;
		// throttling that marker would group unrelated visitors together.
		if ( '2a06:98c0:3600::103' === $visitor ) {
			return $fail( 'proxy_shared', 'cloudflare' );
		}
		if ( ! login_protection_public_ip( $visitor ) ) {
			return $fail( 'proxy_invalid', 'cloudflare' );
		}
		return array( 'ok' => true, 'address' => $visitor, 'source_kind' => 'cloudflare', 'reason' => '' );
	}
	if ( login_protection_public_ip( $peer ) ) {
		return array( 'ok' => true, 'address' => $peer, 'source_kind' => 'direct', 'reason' => '' );
	}
	if ( $local && ( login_protection_ip_in_cidr( $peer, '127.0.0.0/8' ) || '::1' === $peer ) ) {
		return array( 'ok' => true, 'address' => $peer, 'source_kind' => 'development', 'reason' => '' );
	}
	return $fail( 'private_source' );
}

/** Validate only supported source fields before passing request data to the resolver. */
function login_protection_request_source( bool $local = false ): array {
	$server = array();
	if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The raw slash check rejects altered input; wp_unslash plus FILTER_VALIDATE_IP validate the stored value.
		$server['REMOTE_ADDR'] = is_string( $_SERVER['REMOTE_ADDR'] ) && false === strpos( $_SERVER['REMOTE_ADDR'], '\\' ) ? filter_var( wp_unslash( $_SERVER['REMOTE_ADDR'] ), FILTER_VALIDATE_IP ) : false;
	}
	if ( isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The raw slash check rejects altered input; wp_unslash plus FILTER_VALIDATE_IP validate the stored value.
		$server['HTTP_CF_CONNECTING_IP'] = is_string( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && false === strpos( $_SERVER['HTTP_CF_CONNECTING_IP'], '\\' ) ? filter_var( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ), FILTER_VALIDATE_IP ) : false;
	}
	if ( isset( $_SERVER['HTTP_CF_CONNECTING_IPV6'] ) ) {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The raw slash check rejects altered input; wp_unslash plus FILTER_VALIDATE_IP validate the stored value.
		$server['HTTP_CF_CONNECTING_IPV6'] = is_string( $_SERVER['HTTP_CF_CONNECTING_IPV6'] ) && false === strpos( $_SERVER['HTTP_CF_CONNECTING_IPV6'], '\\' ) ? filter_var( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IPV6'] ), FILTER_VALIDATE_IP ) : false;
	}
	return login_protection_source( $server, $local );
}

/** Best-effort health contains only fixed codes/timestamps, never an exception, IP or hash. */
function login_protection_record_health( string $code, string $source_kind, bool $new_block = false ): void {
	try {
		$before = get_option( LOGIN_PROTECTION_HEALTH_OPTION, array() );
		$before = is_array( $before ) ? $before : array();
		$code = in_array( $code, LOGIN_PROTECTION_ERRORS, true ) ? $code : 'storage';
		$source_kind = in_array( $source_kind, LOGIN_PROTECTION_SOURCES, true ) ? $source_kind : 'none';
		// A failed block-audit write stays visible until a later block is recorded.
		if ( '' === $code && ! $new_block && 'audit' === ( $before['error_code'] ?? '' ) ) {
			$code = 'audit';
		}
		$value = array(
			'degraded' => '' !== $code,
			'error_code' => $code,
			'last_error' => '' !== $code && $code !== ( $before['error_code'] ?? '' ) ? time() : max( 0, (int) ( $before['last_error'] ?? 0 ) ),
			'last_block' => $new_block ? time() : max( 0, (int) ( $before['last_block'] ?? 0 ) ),
			'source_kind' => $source_kind,
		);
		if ( $value !== $before ) {
			update_option( LOGIN_PROTECTION_HEALTH_OPTION, $value, false );
		}
	} catch ( Throwable $ignored ) {
		// Diagnostics must never become an authentication failure.
	}
}

/** UI health never returns clear addresses, hashes or exception messages. */
function login_protection_status(): array {
	$status = array( 'enabled' => false, 'degraded' => false, 'last_error' => 0, 'last_block' => 0, 'source_kind' => 'none', 'error_code' => '', 'xmlrpc' => false, 'max_pause' => 60 );
	try {
		$setting = get_option( LOGIN_PROTECTION_OPTION, array() );
		if ( array() !== $setting && ( ! is_array( $setting ) || ! is_bool( $setting['enabled'] ?? null ) ) ) {
			$status['degraded'] = true;
			$status['error_code'] = 'settings';
			return $status;
		}
		$policy = login_protection_policy( $setting );
		$status['enabled'] = true === ( $setting['enabled'] ?? false );
		$status['xmlrpc'] = $policy['xmlrpc'];
		$status['max_pause'] = $policy['max_pause'];
		if ( is_multisite() && $status['enabled'] ) {
			$status['enabled'] = false;
			$status['degraded'] = true;
			$status['error_code'] = 'unsupported';
			return $status;
		}
		$health = get_option( LOGIN_PROTECTION_HEALTH_OPTION, array() );
		if ( is_array( $health ) ) {
			$status['degraded'] = true === ( $health['degraded'] ?? false );
			$status['last_error'] = max( 0, (int) ( $health['last_error'] ?? 0 ) );
			$status['last_block'] = max( 0, (int) ( $health['last_block'] ?? 0 ) );
			$status['source_kind'] = in_array( $health['source_kind'] ?? '', LOGIN_PROTECTION_SOURCES, true ) ? $health['source_kind'] : 'none';
			$status['error_code'] = in_array( $health['error_code'] ?? '', LOGIN_PROTECTION_ERRORS, true ) ? ( $health['error_code'] ?? '' ) : 'storage';
		}
		if ( $status['enabled'] ) {
			$store = activity_store();
			if ( ( array_key_exists( 'max_pause', $setting ) && $setting['max_pause'] !== $policy['max_pause'] )
				|| ( array_key_exists( 'xmlrpc', $setting ) && $setting['xmlrpc'] !== $policy['xmlrpc'] )
				|| ( $policy['max_pause'] > 60 && ! $store->supportsProgressiveLogin() ) ) {
				$status['degraded'] = true;
				$status['error_code'] = 'settings';
			}
			$local = in_array( wp_get_environment_type(), array( 'local', 'development' ), true );
			$source = login_protection_request_source( $local );
			$status['source_kind'] = $source['source_kind'];
			if ( ! $source['ok'] ) {
				$status['degraded'] = true;
				$status['error_code'] = $source['reason'];
			}
			unset( $source );
		}
	} catch ( Throwable $ignored ) {
		$status['degraded'] = true;
		$status['error_code'] = 'storage';
	}
	return $status;
}

/** Examine only the final result; let core authentication survive unsupported paths or storage failures. */
function login_protection_authenticate( $user ) {
	if ( ! $user instanceof \WP_Error && ! ( $user instanceof \WP_User && (int) $user->ID > 0 ) ) {
		return $user;
	}
	$kind = 'none';
	try {
		$settings = get_option( LOGIN_PROTECTION_OPTION, array() );
		if ( is_multisite() || ! is_array( $settings ) || true !== ( $settings['enabled'] ?? false ) ) {
			return $user;
		}
		$policy = login_protection_policy( $settings );
		if ( ! login_protection_is_login_request( $policy['xmlrpc'] ) ) {
			return $user;
		}
		$xmlrpc = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
		$local = in_array( wp_get_environment_type(), array( 'local', 'development' ), true );
		$source = login_protection_request_source( $local );
		$kind = $source['source_kind'];
		if ( ! $source['ok'] ) {
			login_protection_record_health( $source['reason'], $kind );
			return $user;
		}
		$salt = wp_salt( 'auth' );
		if ( ! is_string( $salt ) || '' === $salt ) {
			login_protection_record_health( 'settings', $kind );
			return $user;
		}
		// Retain the standard-login identity across upgrades. A misconfigured
		// XML-RPC client must never lock a browser out of its own settings.
		$prefix = $xmlrpc ? 'iguardian-xmlrpc-v1|' : 'iguardian-login-v1|';
		$source_hash = hash_hmac( 'sha256', $prefix . $source['address'], $salt . '|' . (int) get_current_blog_id() );
		unset( $source );
		$store = activity_store();
		$now = time();
		$result = $store->protectLogin( $source_hash, $user instanceof \WP_User, $now, $policy['max_pause'] );
		if ( ! is_array( $result ) || ! is_bool( $result['blocked'] ?? null ) || ! is_bool( $result['new_block'] ?? null )
			|| ! is_int( $result['retry_after'] ?? null ) || ! is_int( $result['failures'] ?? null )
			|| $result['retry_after'] < 0 || $result['retry_after'] > 900 || $result['failures'] < 0 || $result['failures'] > 20
			|| ( $result['blocked'] !== ( $result['retry_after'] > 0 ) ) || ( $result['new_block'] && ! $result['blocked'] ) ) {
			throw new \RuntimeException( 'Invalid local login protection result.' );
		}
		if ( $result['new_block'] ) {
			try {
				$store->upsertIncident( array(
					'dedupe_key' => ( $xmlrpc ? 'login_throttled:xmlrpc:day:' : 'login_throttled:day:' ) . intdiv( $now, 86400 ),
					'kind' => 'login_throttled', 'severity' => 'medium',
					'evidence' => array(
						'source'        => 'local_rule',
						'channel'       => $xmlrpc ? 'xmlrpc' : 'wp_login',
						'login_failed'  => $result['failures'],
						'threshold'     => 20,
						'window_start'  => $now - 300,
						'window_end'    => $now,
						'pause_seconds' => $result['retry_after'],
					),
					'first_seen' => $now, 'last_seen' => $now,
				), $now );
				login_protection_record_health( '', $kind, true );
				do_action( 'iguardian_activity_urgent' );
			} catch ( Throwable $ignored ) {
				login_protection_record_health( 'audit', $kind, true );
			}
		} else {
			login_protection_record_health( '', $kind );
		}
		if ( $result['blocked'] ) {
			$retry = $result['retry_after'];
			/* translators: %d: seconds remaining in a short login pause. */
			return new \WP_Error( 'iguardian_login_throttled', sprintf( __( 'Too many unsuccessful sign-in attempts from this connection. Please wait %d seconds and try again. Existing sessions are unchanged.', 'freefuture-ai-secure-monitoring' ), $retry ), array( 'retry_after' => $retry ) );
		}
		return $user;
	} catch ( Throwable $ignored ) {
		login_protection_record_health( 'storage', $kind );
		return $user;
	}
}

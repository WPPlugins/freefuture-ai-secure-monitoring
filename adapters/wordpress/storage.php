<?php
/**
 * Provision and verify local audit storage outside the public site.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

use RuntimeException;
use Throwable;

defined( 'ABSPATH' ) || exit;

const STORAGE_OPTION = 'iguardian_private_storage';
const STORAGE_DIAGNOSTIC_OPTION = 'iguardian_storage_provision_failure';
const STORAGE_FAILURE_CODES = array( 'missing', 'moved', 'unsafe', 'unsupported', 'extension', 'sqlite_version', 'unavailable', 'write_failed' );
// 3.7.17 is the first release with PRAGMA application_id. Queries and schema
// constraints deliberately avoid UPSERT and partial indexes on every runtime.
const MIN_SQLITE_VERSION = '3.7.17';

/** The PDO module may link an older library even when PHP itself is current. */
function storage_sqlite_version_supported( $version ): bool {
	return is_string( $version ) && 1 === preg_match( '/^\d+\.\d+\.\d+$/D', $version ) && version_compare( $version, MIN_SQLITE_VERSION, '>=' );
}

/** Inspect the web/CLI process's actual SQLite library using memory only. */
function storage_sqlite_runtime(): array {
	if ( ! class_exists( '\PDO' ) || ! extension_loaded( 'pdo_sqlite' ) ) {
		return array( 'ready' => false, 'code' => 'extension', 'version' => '' );
	}
	static $version = null;
	try {
		if ( null === $version ) {
			$connection = new \PDO( 'sqlite::memory:', null, null, array( \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION ) ); // phpcs:ignore WordPress.DB.RestrictedClasses.mysql__PDO -- Inspect the separate SQLite driver in memory; wpdb cannot report its linked library version.
			$detected = $connection->query( 'SELECT sqlite_version()' )->fetchColumn();
			$version = is_string( $detected ) && 1 === preg_match( '/^\d+\.\d+\.\d+$/D', $detected ) ? $detected : '';
		}
		return array( 'ready' => storage_sqlite_version_supported( $version ), 'code' => storage_sqlite_version_supported( $version ) ? 'ready' : 'sqlite_version', 'version' => $version );
	} catch ( Throwable $error ) {
		return array( 'ready' => false, 'code' => 'unavailable', 'version' => '' );
	}
}

/** Refuse incompatible engines before reserving a path or creating any file. */
function storage_assert_sqlite_runtime(): void {
	$runtime = storage_sqlite_runtime();
	if ( ! $runtime['ready'] ) {
		throw new PrivateStorageError( $runtime['code'] ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Bounded internal reason; the exception message is fixed and the admin UI escapes its diagnostic.
	}
}

/** A safe diagnostic code; filesystem paths are never returned to the setup UI. */
final class PrivateStorageError extends RuntimeException {

	private string $reason;

	public function __construct( string $reason ) {
		$this->reason = $reason;
		parent::__construct( 'The private audit archive is not ready.' );
	}

	public function reason(): string {
		return $this->reason;
	}
}

/** Last explicit provisioning failure, separate from the current read-only status. */
function storage_provision_diagnostic(): array {
	try {
		$value = get_option( STORAGE_DIAGNOSTIC_OPTION, array() );
		if ( ! is_array( $value ) || ! is_string( $value['code'] ?? null ) || ! in_array( $value['code'], STORAGE_FAILURE_CODES, true ) || ! is_int( $value['at'] ?? null ) || $value['at'] < 1 ) {
			return array();
		}
		// Reconstruct the result: unexpected stored keys must never reach the UI.
		return array( 'code' => $value['code'], 'at' => $value['at'] );
	} catch ( Throwable $error ) {
		return array();
	}
}

/** Save only a bounded code/time after an explicit setup attempt; never an exception or path. */
function storage_finish_provision( array $status ): array {
	if ( empty( $status['ready'] ) ) {
		$code = $status['code'] ?? '';
		$status['code'] = is_string( $code ) && in_array( $code, STORAGE_FAILURE_CODES, true ) ? $code : 'unavailable';
	}
	try {
		if ( ! empty( $status['ready'] ) ) {
			delete_option( STORAGE_DIAGNOSTIC_OPTION );
		} else {
			update_option( STORAGE_DIAGNOSTIC_OPTION, array( 'code' => $status['code'], 'at' => time() ), false );
		}
	} catch ( Throwable $ignored ) {
		// Best-effort diagnostics cannot change provisioning or export decisions.
	}
	return $status;
}

/** Whether a canonical path is at or below a public root. */
function storage_path_is_inside( string $path, string $root ): bool {
	$root = rtrim( str_replace( '\\', '/', $root ), '/' );
	$path = str_replace( '\\', '/', $path );
	return 0 === strcasecmp( $path, $root ) || 0 === strncasecmp( $path, $root . '/', strlen( $root ) + 1 );
}

/** Preserve native server paths both before and after WordPress magic quotes. */
function storage_document_roots( $document_root ): array {
	$paths = array( $document_root );
	if ( is_string( $document_root ) && function_exists( 'wp_unslash' ) ) {
		$paths[] = wp_unslash( $document_root );
	}
	$roots = array();
	foreach ( $paths as $path ) {
		$root = is_string( $path ) && '' !== $path && false === strpos( $path, "\0" ) ? realpath( $path ) : false;
		if ( false !== $root ) {
			$roots[] = $root;
		}
	}
	return array_values( array_unique( $roots ) );
}

/** Known web roots. Their canonical targets also cover a symlinked content directory. */
function storage_public_roots(): array {
	$document_root = $_SERVER['DOCUMENT_ROOT'] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Native and unslashed server paths are canonicalized by storage_document_roots().
	$roots         = storage_document_roots( $document_root );
	$paths         = array( ABSPATH );
	if ( defined( 'WP_CONTENT_DIR' ) ) {
		$paths[] = WP_CONTENT_DIR;
	}
	foreach ( $paths as $path ) {
		$root = is_string( $path ) && '' !== $path && false === strpos( $path, "\0" ) ? realpath( $path ) : false;
		if ( false !== $root ) {
			$roots[] = $root;
		}
	}
	return array_values( array_unique( $roots ) );
}

/** Refuse public locations before opening or creating anything. */
function storage_assert_outside_public_roots( string $path ): void {
	foreach ( storage_public_roots() as $root ) {
		if ( storage_path_is_inside( $path, $root ) ) {
			throw new PrivateStorageError( 'unsafe' );
		}
	}
}

/** Verify the effective PHP user, never the owner of this plugin's source file. */
function storage_owner(): int {
	if ( '/' !== DIRECTORY_SEPARATOR || ! function_exists( 'posix_geteuid' ) ) {
		throw new PrivateStorageError( 'unsupported' );
	}
	return posix_geteuid();
}

/**
 * Prevent a different OS user from replacing an ancestor of the private archive.
 * Root-owned sticky temporary directories are safe for a private, owned child.
 */
function storage_assert_ancestors( string $directory ): void {
	$owner = storage_owner();
	while ( true ) {
		$stat = @lstat( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Failure is handled without exposing server paths.
		if ( false === $stat || ! is_dir( $directory ) || is_link( $directory ) || ! in_array( $stat['uid'], array( 0, $owner ), true ) ) {
			throw new PrivateStorageError( 'unsafe' );
		}
		$shared_sticky = 0 !== ( $stat['mode'] & 01000 ) && 0 === $stat['uid'];
		if ( 0 !== ( $stat['mode'] & 0022 ) && ! $shared_sticky ) {
			throw new PrivateStorageError( 'unsafe' );
		}
		$parent = dirname( $directory );
		if ( $parent === $directory ) {
			return;
		}
		$directory = $parent;
	}
}

/**
 * Check a directory without changing existing permissions.
 * Explicit administrator paths retain the pre-wizard permission requirements.
 */
function storage_private_directory( string $directory, bool $automatic = true ): string {
	clearstatcache( true, $directory );
	$resolved = @realpath( $directory ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Restricted hosting paths are reported as a controlled setup diagnostic.
	$stat     = false === $resolved ? false : @lstat( $resolved ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Return a controlled setup diagnostic.
	if ( false === $resolved || false === $stat || ( $automatic && is_link( $directory ) ) || ! is_dir( $resolved ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	if ( $automatic && ( storage_owner() !== $stat['uid'] || 0700 !== ( $stat['mode'] & 0777 ) ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	if ( ! $automatic && '/' === DIRECTORY_SEPARATOR && 0 !== ( $stat['mode'] & 0022 ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	storage_assert_outside_public_roots( $resolved );
	if ( $automatic ) {
		storage_assert_ancestors( $resolved );
	}
	if ( ! is_writable( $resolved ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- The archive is local and must be writable by this PHP process, not by a remote WP_Filesystem transport.
		throw new PrivateStorageError( 'unavailable' );
	}
	return $resolved;
}

/** Validate a candidate database before RequestStore can create/open it. */
function storage_validate_path( $path, bool $automatic = true ): string {
	if ( ! is_string( $path ) || '' === $path || false !== strpos( $path, "\0" ) || ! path_is_absolute( $path ) || in_array( basename( $path ), array( '.', '..' ), true ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	$directory = storage_private_directory( dirname( $path ), $automatic );
	$resolved  = $directory . '/' . basename( $path );
	storage_assert_outside_public_roots( $resolved );
	clearstatcache( true, $resolved );
	if ( is_link( $resolved ) || ( file_exists( $resolved ) && ! is_file( $resolved ) ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	if ( file_exists( $resolved ) ) {
		$stat = @lstat( $resolved ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Do not reveal filesystem diagnostics.
		if ( false === $stat || ( '/' === DIRECTORY_SEPARATOR && 0 !== ( $stat['mode'] & 0077 ) ) ) {
			throw new PrivateStorageError( 'unsafe' );
		}
		if ( $automatic && ( storage_owner() !== $stat['uid'] || 0600 !== ( $stat['mode'] & 0777 ) || 1 !== $stat['nlink'] ) ) {
			throw new PrivateStorageError( 'unsafe' );
		}
		if ( ! is_writable( $resolved ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Verify local SQLite access under the effective PHP user.
			throw new PrivateStorageError( 'unavailable' );
		}
	}
	return $resolved;
}

/** Read the automatically reserved location and detect a copied/moved installation. */
function storage_automatic_settings(): array {
	$settings = get_option( STORAGE_OPTION, array() );
	if ( array() === $settings ) {
		throw new PrivateStorageError( 'missing' );
	}
	if ( ! is_array( $settings ) || 1 !== ( $settings['version'] ?? null ) || ! is_string( $settings['path'] ?? null ) || ! is_string( $settings['installation_root'] ?? null ) || ! is_string( $settings['document_root'] ?? null ) || ! is_bool( $settings['provisioned'] ?? null ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	$installation = realpath( ABSPATH );
	if ( false === $installation || $installation !== $settings['installation_root'] ) {
		throw new PrivateStorageError( 'moved' );
	}
	$root = @realpath( $settings['document_root'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- A moved or restricted hosting root requires assistance.
	if ( false === $root || $root !== $settings['document_root'] || dirname( $root ) === $root || ! storage_path_is_inside( $installation, $root ) ) {
		throw new PrivateStorageError( 'moved' );
	}
	$pattern = '~^' . preg_quote( dirname( $root ) . '/.iguardian/', '~' ) . '[a-f0-9]{32}/audit\\.sqlite$~D';
	if ( 1 !== preg_match( $pattern, $settings['path'] ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	// Bind automatic storage to the public root used at installation. CLI cron may omit it.
	$document_root = $_SERVER['DOCUMENT_ROOT'] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Native and unslashed server paths are canonicalized before binding validation.
	$roots         = storage_document_roots( $document_root );
	if ( ! is_string( $document_root ) || ( '' !== $document_root && ( 1 !== count( $roots ) || $roots[0] !== $settings['document_root'] ) ) ) {
		throw new PrivateStorageError( 'moved' );
	}
	return $settings;
}

/** Resolve the administrator override first; never replace it with an automatic location. */
function storage_database_path(): string {
	storage_assert_sqlite_runtime();
	if ( defined( 'IGUARDIAN_DB_PATH' ) ) {
		return storage_validate_path( IGUARDIAN_DB_PATH, false );
	}
	$settings = storage_automatic_settings();
	if ( ! $settings['provisioned'] ) {
		throw new PrivateStorageError( 'missing' );
	}
	$path = storage_validate_path( $settings['path'] );
	if ( ! is_file( $path ) ) {
		// Never replace a previously used archive with an empty database after data loss.
		throw new PrivateStorageError( 'missing' );
	}
	return $path;
}

/** Source label suitable for the UI, without a private server path. */
function storage_source(): string {
	return defined( 'IGUARDIAN_DB_PATH' ) ? 'configured' : ( array() !== get_option( STORAGE_OPTION, array() ) ? 'automatic' : 'none' );
}

/**
 * Current health for the wizard. Does not create a missing archive.
 *
 * @return array{ready: bool, source: string, code: string}
 */
function storage_status(): array {
	$status = array( 'ready' => false, 'source' => storage_source(), 'code' => 'unavailable' );
	try {
		if ( is_multisite() ) {
			throw new PrivateStorageError( 'unsupported' );
		}
		storage_assert_sqlite_runtime();
		$path = storage_database_path();
		if ( ! is_file( $path ) ) {
			throw new PrivateStorageError( 'missing' );
		}
		open_store();
		$status['ready'] = true;
		$status['code']  = 'ready';
	} catch ( PrivateStorageError $error ) {
		$status['code'] = $error->reason();
	} catch ( Throwable $error ) {
		// Database/hosting details belong in a technician's diagnosis, never in the UI.
		$status['code'] = 'unavailable';
	}
	return $status;
}

/** Create a new directory with restrictive permissions; never chmod an existing one. */
function storage_create_private_directory( string $directory ): void {
	if ( ! file_exists( $directory ) && ! is_link( $directory ) ) {
		$mask = umask( 0077 );
		try {
			@mkdir( $directory, 0700 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.PHP.NoSilencedErrors.Discouraged -- Atomic, nonrecursive local creation with explicit private permissions; validation follows.
		} finally {
			umask( $mask );
		}
	}
	storage_private_directory( $directory );
}

/**
 * Choose a stable per-installation location before saving its reservation.
 * WordPress add_option() uses an upsert, so two workers must propose the same path.
 * No public directory, wp-config edit or alternative download endpoint is involved.
 */
function storage_reserve_automatic_settings(): array {
	if ( array() !== get_option( STORAGE_OPTION, array() ) ) {
		return storage_automatic_settings();
	}
	storage_owner();
	$installation = realpath( ABSPATH );
	$document_root = $_SERVER['DOCUMENT_ROOT'] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Require one canonical native/unslashed server root, never an inferred WordPress parent.
	$roots         = storage_document_roots( $document_root );
	$root          = 1 === count( $roots ) ? $roots[0] : false;
	if ( false === $root || false === $installation || ! storage_path_is_inside( $installation, $root ) || dirname( $root ) === $root ) {
		throw new PrivateStorageError( 'unavailable' );
	}
	$base = dirname( $root );
	storage_assert_ancestors( $base );
	$parent = $base . '/.iguardian';
	storage_assert_outside_public_roots( $parent );
	if ( ! is_writable( $base ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Automatic provisioning requires direct local PHP access outside the web root.
		throw new PrivateStorageError( 'unavailable' );
	}
	$site_url = get_option( 'siteurl', '' );
	if ( ! is_string( $site_url ) ) {
		throw new PrivateStorageError( 'unsafe' );
	}
	$database = defined( 'DB_NAME' ) && is_string( DB_NAME ) ? DB_NAME : '';
	$prefix   = isset( $GLOBALS['table_prefix'] ) && is_string( $GLOBALS['table_prefix'] ) ? $GLOBALS['table_prefix'] : '';
	$site_key = substr( hash( 'sha256', implode( "\0", array( $installation, $site_url, $database, $prefix ) ) ), 0, 32 );
	$settings = array(
		'version'           => 1,
		'path'              => $parent . '/' . $site_key . '/audit.sqlite',
		'installation_root' => $installation,
		'document_root'     => $root,
		'provisioned'       => false,
	);
	// A competing worker may already have reserved or initialized the same archive.
	if ( ! add_option( STORAGE_OPTION, $settings, '', false ) ) {
		if ( array() === get_option( STORAGE_OPTION, array() ) ) {
			throw new PrivateStorageError( 'write_failed' );
		}
		return storage_automatic_settings();
	}
	return storage_automatic_settings();
}

/**
 * Attempt setup on activation or an authorized wizard POST. Failures keep the wizard usable.
 *
 * @return array{ready: bool, source: string, code: string}
 */
function provision_private_storage(): array {
	try {
		if ( is_multisite() ) {
			throw new PrivateStorageError( 'unsupported' );
		}
		storage_assert_sqlite_runtime();
		if ( defined( 'IGUARDIAN_DB_PATH' ) ) {
			open_store();
			return storage_finish_provision( storage_status() );
		}
		$settings = storage_reserve_automatic_settings();
		if ( $settings['provisioned'] ) {
			return storage_finish_provision( storage_status() );
		}
		$directory = dirname( $settings['path'] );
		storage_assert_outside_public_roots( $directory );
		storage_create_private_directory( dirname( $directory ) );
		storage_create_private_directory( $directory );
		$path = storage_validate_path( $settings['path'] );
		require_once dirname( __DIR__, 2 ) . '/src/RequestStore.php';
		\IGuardian\RequestStore::open( $path );
		storage_validate_path( $path );
		$settings['provisioned'] = true;
		update_option( STORAGE_OPTION, $settings, false );
		if ( get_option( STORAGE_OPTION, array() ) !== $settings ) {
			throw new PrivateStorageError( 'write_failed' );
		}
		return storage_finish_provision( storage_status() );
	} catch ( PrivateStorageError $error ) {
		return storage_finish_provision( array( 'ready' => false, 'source' => storage_source(), 'code' => $error->reason() ) );
	} catch ( Throwable $error ) {
		return storage_finish_provision( array( 'ready' => false, 'source' => storage_source(), 'code' => 'unavailable' ) );
	}
}

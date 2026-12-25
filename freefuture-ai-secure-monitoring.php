<?php
/**
 * Plugin Name:       FreeFuture AI Secure Monitoring
 * Plugin URI:        https://sicurezzaai.it/
 * Description:       Local protection, activity alerts and optional AI guidance for small businesses managing their own WordPress site.
 * Version:           0.9.5
 * Requires at least: 5.9
 * Requires PHP:      7.4
 * Author:            FreeFuture
 * Author URI:        https://www.freefuture.eu/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain:       freefuture-ai-secure-monitoring
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

// A direct installation and a directory installation share their private data.
// Never load both runtimes or let activation silently replace the active edition.
if ( defined( __NAMESPACE__ . '\\PLUGIN_FILE' ) ) {
	register_activation_hook( __FILE__, static function () {
		wp_die(
			esc_html__( 'Another edition of this FreeFuture protection plugin is already active. Deactivate it before activating this edition. Keep its files until you have verified the replacement.', 'freefuture-ai-secure-monitoring' ),
			esc_html__( 'Another edition is active', 'freefuture-ai-secure-monitoring' ),
			array( 'response' => 400, 'back_link' => true )
		);
	} );
	add_action( 'admin_notices', static function () {
		if ( current_user_can( 'activate_plugins' ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'Two editions of the FreeFuture protection plugin are enabled. Only the first loaded edition is running. Deactivate the duplicate edition.', 'freefuture-ai-secure-monitoring' ) . '</p></div>';
		}
	} );
	return;
}

const PLUGIN_FILE = __FILE__;
const PLUGIN_VERSION = '0.9.5';

require_once __DIR__ . '/adapters/wordpress/compatibility.php';

// Older WordPress versions or manual uploads may bypass core's header checks.
// Do not parse runtime files on PHP versions that cannot understand their syntax.
if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
	register_activation_hook( PLUGIN_FILE, __NAMESPACE__ . '\\check_initial_compatibility' );
	add_action( 'admin_notices', __NAMESPACE__ . '\\incompatible_runtime_notice' );
	return;
}

require_once __DIR__ . '/adapters/wordpress/storage.php';
require_once __DIR__ . '/adapters/wordpress/i-guardian.php';
require_once __DIR__ . '/adapters/wordpress/lifecycle.php';
require_once __DIR__ . '/adapters/wordpress/privacy.php';
require_once __DIR__ . '/adapters/wordpress/outbound.php';
require_once __DIR__ . '/src/LoginTraffic.php';
require_once __DIR__ . '/src/ActivityStore.php';
require_once __DIR__ . '/src/ActivityAnalyzer.php';
require_once __DIR__ . '/adapters/wordpress/activity.php';
require_once __DIR__ . '/adapters/wordpress/activity-notifications.php';
require_once __DIR__ . '/adapters/wordpress/account-guard.php';
require_once __DIR__ . '/adapters/wordpress/file-integrity.php';
require_once __DIR__ . '/adapters/wordpress/login-protection.php';
require_once __DIR__ . '/adapters/wordpress/traffic.php';
require_once __DIR__ . '/src/AiReportPayload.php';
require_once __DIR__ . '/src/AiReportResult.php';
require_once __DIR__ . '/adapters/wordpress/ai.php';

if ( is_admin() ) {
	require_once __DIR__ . '/adapters/wordpress/traffic-view.php';
	require_once __DIR__ . '/adapters/wordpress/traffic-admin.php';
	require_once __DIR__ . '/adapters/wordpress/admin.php';
	require_once __DIR__ . '/adapters/wordpress/setup.php';
	require_once __DIR__ . '/adapters/wordpress/activity-admin.php';
	require_once __DIR__ . '/adapters/wordpress/login-protection-admin.php';
}

register_activation_hook( PLUGIN_FILE, __NAMESPACE__ . '\\activate' );
register_deactivation_hook( PLUGIN_FILE, __NAMESPACE__ . '\\deactivate' );
add_action( 'init', __NAMESPACE__ . '\\load_translations' );
add_action( 'admin_init', __NAMESPACE__ . '\\ensure_recovery_schedule' );
add_action( 'admin_init', __NAMESPACE__ . '\\add_privacy_policy_content' );
add_action( RECOVERY_HOOK, __NAMESPACE__ . '\\recover_notifications' );

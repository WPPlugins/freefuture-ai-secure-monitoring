<?php
/**
 * Clean up scheduled work; the private audit file is owned by the site.
 *
 * @package IGuardian
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

// Removing an inactive distribution must not reset the active edition's shared
// settings or scheduled work during a direct-to-directory migration.
if ( defined( 'IGuardian\\WordPress\\PLUGIN_FILE' ) && dirname( constant( 'IGuardian\\WordPress\\PLUGIN_FILE' ) ) !== __DIR__ ) {
	return;
}

// Each notification retry has its own arguments. Remove every event for both hooks.
wp_unschedule_hook( 'iguardian_retry_wp_notification' );
wp_unschedule_hook( 'iguardian_recover_wp_notifications' );
wp_unschedule_hook( 'iguardian_activity_worker' );
wp_unschedule_hook( 'iguardian_ai_worker' );
wp_unschedule_hook( 'iguardian_coverage_worker' );
wp_unschedule_hook( 'iguardian_integrity_worker' );
delete_option( 'iguardian_account_grant' );
delete_option( 'iguardian_account_guard' );
delete_option( 'iguardian_account_guard_status' );
delete_option( 'iguardian_account_guard_review' );
delete_option( 'iguardian_file_integrity' );
delete_option( 'iguardian_coverage_preference' );
delete_option( 'iguardian_coverage_result' );
delete_option( 'iguardian_ai_settings' );
wp_unschedule_hook( 'iguardian_activity_urgent_delivery' );
delete_option( 'iguardian_login_protection' );
delete_option( 'iguardian_login_protection_health' );
delete_option( 'iguardian_urgent_notification_health' );
delete_option( 'iguardian_storage_provision_failure' );
delete_option( 'iguardian_activity_settings' );
delete_option( 'iguardian_activity_health' );
delete_option( 'iguardian_monitor_health_mail' );
delete_option( 'iguardian_monitor_health_lock' );
delete_option( 'iguardian_traffic_origin' );
delete_option( 'iguardian_activity_email_alerts' );
delete_option( 'iguardian_outbound_settings' );
delete_option( 'iguardian_outbound_observations' );
delete_option( 'iguardian_notify_email' );
delete_option( 'iguardian_mail_check' );
// Keep iguardian_private_storage: it reconnects a reinstall to the retained audit.

<?php
/**
 * Initial installation requirements. Keep this file readable by PHP 5.6+ so
 * unsupported hosts receive an explanation before modern runtime files load.
 *
 * @package IGuardian
 */

namespace IGuardian\WordPress;

defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/translations.php';

const MIN_WORDPRESS_VERSION = '5.9';
const MIN_PHP_VERSION       = '7.4';
const UPDATE_CONTACT_URL    = 'https://www.freefuture.eu/assistenza/richiesta/?progetto=sicurezzaai.it';

/**
 * Compare reported versions with this release's installation baseline.
 * This is a local compatibility check, not a vulnerability scan.
 *
 * @param string $wordpress_version Installed WordPress version.
 * @param string $php_version Installed web PHP version.
 * @return array Unmet requirements with detected and required versions.
 */
function version_requirements( $wordpress_version, $php_version ) {
	$issues       = array();
	$requirements = array(
		'WordPress' => array( $wordpress_version, MIN_WORDPRESS_VERSION ),
		'PHP'       => array( $php_version, MIN_PHP_VERSION ),
	);
	foreach ( $requirements as $name => $versions ) {
		if ( ! is_string( $versions[0] ) || ! preg_match( '/^\d+\.\d+(?:\.\d+)?(?:[-+].*)?$/D', $versions[0] ) || version_compare( $versions[0], $versions[1], '<' ) ) {
			$issues[] = array(
				'name'      => $name,
				'installed' => is_string( $versions[0] ) ? $versions[0] : '',
				'required'  => $versions[1],
			);
		}
	}
	return $issues;
}

/**
 * Render a safe, automatically explained refusal with an optional contact link.
 * No site information is sent to Free Future by this check or link.
 *
 * @param array $issues Unmet requirements.
 * @return string Escaped markup.
 */
function compatibility_message( $issues ) {
	$html = '<p>' . esc_html__( 'This site needs an update before FreeFuture AI Secure Monitoring can be activated.', 'freefuture-ai-secure-monitoring' ) . '</p><ul>';
	foreach ( $issues as $issue ) {
		$html .= '<li>' . esc_html(
			sprintf(
				/* translators: 1: software name, 2: detected version, 3: minimum required version. */
				__( '%1$s: detected %2$s; required %3$s or later.', 'freefuture-ai-secure-monitoring' ),
				$issue['name'],
				'' === $issue['installed'] ? __( 'unknown version', 'freefuture-ai-secure-monitoring' ) : $issue['installed'],
				$issue['required']
			)
		) . '</li>';
	}
	$html .= '</ul><p>' . esc_html__( 'You can arrange the update with your own technician or hosting provider, or contact Free Future for an assessment. Back up and test the site before updating, then try activation again. FreeFuture AI Secure Monitoring does not update your site automatically.', 'freefuture-ai-secure-monitoring' ) . '</p>';
	$html .= '<p><a href="' . esc_url( UPDATE_CONTACT_URL ) . '">' . esc_html__( 'Contact Free Future', 'freefuture-ai-secure-monitoring' ) . '</a> · <a href="mailto:max@freefuture.eu">max@freefuture.eu</a></p>';
	return $html;
}

/**
 * Refuse initial activation before storage, settings or scheduled jobs change.
 */
function check_initial_compatibility() {
	$issues = version_requirements( get_bloginfo( 'version' ), PHP_VERSION );
	if ( $issues ) {
		load_translations();
		wp_die(
			// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- compatibility_message escapes every dynamic value and URL.
			compatibility_message( $issues ),
			esc_html__( 'FreeFuture AI Secure Monitoring could not be activated', 'freefuture-ai-secure-monitoring' ),
			array(
				'response'  => 400,
				'back_link' => true,
			)
		);
	}
}

/**
 * Explain an unsupported PHP runtime without loading code it cannot parse.
 */
function incompatible_runtime_notice() {
	if ( ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	load_translations();
	echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'FreeFuture AI Secure Monitoring cannot run its controls on this PHP version. Update the hosting runtime before relying on its protection.', 'freefuture-ai-secure-monitoring' ) . '</strong></p>';
	// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- compatibility_message escapes every dynamic value and URL.
	echo compatibility_message( version_requirements( get_bloginfo( 'version' ), PHP_VERSION ) ) . '</div>';
}

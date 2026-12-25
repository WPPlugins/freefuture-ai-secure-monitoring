<?php
/** Plain-language advice. No recommendation executes a change or grants permission. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

/**
 * Return a bounded, static playbook for a local signal.
 *
 * The administrator decides whether action is needed and who should perform it.
 * Dynamic event text is never used as advice, a URL or an executable command.
 */
function activity_playbook( string $kind ): array {
	switch ( $kind ) {
		case 'login_distributed':
			return array(
				'title' => __( 'Repeated sign-in failures from multiple sources', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'At least 20 failed sign-ins came from five or more estimated sources within five minutes.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Compare recent successful sign-ins with expected activity. Review XML-RPC clients and check your edge protection.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Site administrator', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'Confirm that administrators and authorised clients can still sign in.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'Sources are estimates. This alert does not block a country or an entire network.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'login_throttled':
			return array(
				'title' => __( 'Repeated sign-ins were temporarily paused', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'One source reached 20 failures in five minutes. Only that channel was paused. Check the duration and channel below.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check whether a colleague had repeated password errors. People on a shared network may share the short pause.', 'freefuture-ai-secure-monitoring' ),
					__( 'Wait for the automatic unlock, then try again with the correct credentials or use password recovery. Existing sessions remain available.', 'freefuture-ai-secure-monitoring' ),
					__( 'If pauses keep recurring or account changes are unfamiliar, ask your technician to check access controls and enable two-factor authentication.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator for the initial check; technician or hosting provider if repeated.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'A legitimate sign-in works after the pause and unexpected activity is investigated. Closing this case does not disable the automatic safeguard.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'Pauses apply to the selected channels. Distributed attempts are reported separately.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'new_admin':
			return array(
				'title' => __( 'A new administrator account needs a check', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'A newly created account has administrator access. This may be an expected collaborator, but it can also give an unwanted person control of the site.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check the account in Users and ask the person responsible, using a contact you already know, whether they requested it.', 'freefuture-ai-secure-monitoring' ),
					__( 'If it is expected, confirm that administrator access is necessary and record this case as recognized activity.', 'freefuture-ai-secure-monitoring' ),
					__( 'If it is not recognized, keep a record of the account and ask a trusted technician to review its sessions and access. Preserve a working administrator account before restricting anything.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator first; a trusted technician if the account is not recognized.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'Confirm that each administrator belongs to an authorized person and has only the access they need. Record who checked the result before closing the case.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'The account was observed after creation. This is a request to verify it, not proof of an attack or confirmation that access was blocked.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'privileges_changed':
			return array(
				'title' => __( 'An account’s permissions changed', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'A role or permission change was observed. It may be part of normal site management; it can also give an account more access than intended.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Ask the person responsible whether this change was requested, and check the account’s current role in Users.', 'freefuture-ai-secure-monitoring' ),
					__( 'Confirm that the current permissions match the person’s work. For a custom role or an unfamiliar change, ask the technician who manages the site to inspect it.', 'freefuture-ai-secure-monitoring' ),
					__( 'If the change was not authorized, ask a trusted technician to investigate and restore the necessary access without locking out the site owner.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator; technician for custom roles or unexplained changes.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'The authorized role and permissions have been checked, and the responsible person can still sign in and do their work.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'The change has already happened. An account identifier does not prove which person used it, and some direct database changes may only appear in a later inventory check.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'login_burst':
			return array(
				'title' => __( 'Many unsuccessful login attempts were observed', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'The number of failed login attempts reached the local review threshold in a five-minute window. Repeated password mistakes, a service with old credentials or automated attempts can cause this.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check whether a colleague or a connected service was having trouble signing in during this period.', 'freefuture-ai-secure-monitoring' ),
					__( 'Review nearby successful logins and administrator changes. If anything is unfamiliar, ask a trusted technician to check the relevant accounts.', 'freefuture-ai-secure-monitoring' ),
					__( 'Ask the site technician or hosting provider to verify available login rate limits and two-factor authentication for administrators. Do not block whole networks based on this count alone.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator for the first check; technician or hosting provider for login protections.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'The source of expected failures has been corrected, or the technician has verified the chosen login protection. Keep observing subsequent attempts.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'This count covers the observed WordPress login path. It does not identify an attacker, include every SSO or API login, or show that an attempt succeeded.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'mail_burst':
		case 'mail_anomaly':
			return array(
				'title' => 'mail_anomaly' === $kind
					? __( 'Email activity is above the approved reference', 'freefuture-ai-secure-monitoring' )
					: __( 'Many email send requests need a check', 'freefuture-ai-secure-monitoring' ),
				'why' => 'mail_anomaly' === $kind
					? __( 'Observed email send requests are well above the maximum in the approved reference periods. A newsletter, a backlog or an unexpected process could explain the change.', 'freefuture-ai-secure-monitoring' )
					: __( 'Observed email send requests reached the local review threshold. Without a sufficient approved reference, this alone does not show that the volume is unusual for your site.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check whether a newsletter, order notification batch, import or scheduled campaign was expected during this period.', 'freefuture-ai-secure-monitoring' ),
					__( 'If it was expected, record this specific case as recognized activity. This does not approve every future campaign or raise the reference automatically.', 'freefuture-ai-secure-monitoring' ),
					__( 'If it was not expected, ask a technician to inspect the mail plugin and sending service, identify the responsible job and decide whether that job should be paused. Keep essential account and order messages working.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator or campaign owner for the first check; technician or mail provider if unexplained.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'The sending job has been identified and checked. Use the mail provider’s own delivery records if you need to know whether messages actually arrived.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'These are observed WordPress send requests, not delivered messages or people reached. Direct SMTP and other paths may be outside coverage. Email contents and recipients are not stored here.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'suspicious_sequence':
			return array(
				'title' => __( 'Several nearby events deserve a joint review', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'A recorded login account was also the recorded actor of an administrator-related change, and a high email-request count was observed nearby. The combination deserves attention even when each event might be legitimate.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check the login and administrator change with the people responsible, then check whether a mailing or other batch was planned.', 'freefuture-ai-secure-monitoring' ),
					__( 'Keep the event times and account identifiers for the technician. Do not assume the emails were sent by that account: this module only has a site-wide mail count.', 'freefuture-ai-secure-monitoring' ),
					__( 'If the activity is not recognized, ask a trusted technician to investigate account access and the sending process together, then agree which access or job to restrict.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator and a trusted technician together.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'Each event has an explanation or a documented corrective action. Confirm with the responsible people that access and essential email functions still work.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'This is a local correlation, not proof of a single attacker or a cause-and-effect chain. The mail count cannot be attributed to the login account.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'admin_inventory_changed':
			return array(
				'title' => __( 'Administrator access differs from the previous check', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'The current administrator inventory differs from the previous complete snapshot, without a matching observed account-change event. This can also happen after a restore, import or change outside the monitored path.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Review the listed accounts and ask whether a restore, import or permission change was planned.', 'freefuture-ai-secure-monitoring' ),
					__( 'Ask the technician to compare current access with the intended administrator list and investigate changes that nobody recognizes.', 'freefuture-ai-secure-monitoring' ),
					__( 'Agree any corrections with the site owner. Keep an authorized working administrator account and preserve the relevant records before changing access.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator with the site technician.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'The current administrator list and permissions have been checked against the people and access approved by the site owner.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'A comparison shows a difference between checks; it does not establish exactly when it happened or who made it. Incomplete inventories are not used to claim account additions or removals.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'initial_review':
			return array(
				'title' => __( 'Review the starting picture of your site', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'The first snapshot records the current administrator accounts and a few important settings. Checking this starting point makes later changes easier to interpret.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Check that you recognize each administrator and that their access is still needed. Ask the site owner or technician about unfamiliar accounts.', 'freefuture-ai-secure-monitoring' ),
					__( 'Check the separate recommendations about registrations or HTTPS, if any. Complete the notification test in guided setup.', 'freefuture-ai-secure-monitoring' ),
					__( 'Record this review only after the responsible person has checked the starting picture. Leave it open and assign help if something is unclear or the inventory is incomplete.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Site owner or administrator, with the technician when needed.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'A responsible person has checked the listed accounts and settings and recorded any remaining work. The behavior reference still needs enough observations and a separate approval.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'The first snapshot can already contain unwanted changes. It is not a malware scan, proof that the site is clean or an automatic trust decision.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'unsafe_registration':
			return array(
				'title' => __( 'Public registration may grant powerful access', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'Public registration is enabled and the default new-user role has sensitive permissions. People who register may receive more access than intended.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Ask the site owner whether public registration is needed and which access a new customer or member should receive.', 'freefuture-ai-secure-monitoring' ),
					__( 'Have an administrator or technician review the default role in WordPress settings and any registration plugin before changing it.', 'freefuture-ai-secure-monitoring' ),
					__( 'Use the least access required for new users, or close public registration if it is not needed. Also review accounts created while this setting was active.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Administrator; technician when a shop, membership or custom registration flow is involved.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'Test the real registration flow with an agreed test account and verify its permissions. Existing accounts need a separate review.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'This check reads the WordPress registration settings and role capabilities. A custom registration plugin can use a different flow. No setting or account is changed automatically.', 'freefuture-ai-secure-monitoring' ),
			);
		case 'https_missing':
			return array(
				'title' => __( 'The site’s HTTPS configuration needs a check', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'The local check did not confirm the expected HTTPS configuration. Unencrypted connections can expose information in transit; a proxy or hosting setup can also affect what WordPress sees.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array(
					__( 'Ask the hosting provider or technician to verify the certificate, the public site address and any proxy configuration.', 'freefuture-ai-secure-monitoring' ),
					__( 'Have them test the sign-in and essential customer pages over HTTPS before changing the WordPress addresses or forcing redirects.', 'freefuture-ai-secure-monitoring' ),
				),
				'executor' => __( 'Hosting provider or site technician.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'The public site and sign-in page use a valid HTTPS connection and normal customer flows still work after the configuration has been checked.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'This is a local configuration check, not a certificate scan or a complete test of every connection between the visitor, proxy and server.', 'freefuture-ai-secure-monitoring' ),
			);
		default:
			return array(
				'title' => __( 'Review this activity with the site administrator', 'freefuture-ai-secure-monitoring' ),
				'why' => __( 'This case needs a check by a person who knows the site and its expected activity.', 'freefuture-ai-secure-monitoring' ),
				'steps' => array( __( 'Check the recorded facts and ask the administrator or a trusted technician for help before making changes.', 'freefuture-ai-secure-monitoring' ) ),
				'executor' => __( 'Administrator or trusted technician.', 'freefuture-ai-secure-monitoring' ),
				'verification' => __( 'Record what was checked, who checked it and any remaining work before closing the case.', 'freefuture-ai-secure-monitoring' ),
				'limitations' => __( 'A recommendation does not perform an action or confirm that a problem has been fixed.', 'freefuture-ai-secure-monitoring' ),
			);
	}
}

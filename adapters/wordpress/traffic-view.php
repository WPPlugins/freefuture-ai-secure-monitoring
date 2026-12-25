<?php
/** Aggregate sign-in statistics. Runs only inside the reviewer dashboard. */
namespace IGuardian\WordPress;
defined( 'ABSPATH' ) || exit;

/** Output only bounded, numeric counts from the archive. */
function traffic_view_count( $value ): int {
	return is_int( $value ) && $value > 0 ? min( 1000000000, $value ) : 0;
}

/** Never render a raw IP, URL, markup or a free-form entry from a log. */
function traffic_view_networks( array $raw ): array {
	$result = array();
	foreach ( array_slice( $raw, 0, 256, true ) as $label => $count ) {
		$count = traffic_view_count( $count );
		$label = trim( (string) $label );
		if ( ! $count || ! preg_match( '/\A[\p{L}\d][\p{L}\p{M}\d .,&()_-]{0,79}\z/u', $label ) ||
			preg_match( '/\d+\.\d+\.\d+\.\d+/', $label ) || in_array( $label, array( '0', 'XX', 'AS0' ), true ) ) {
			continue;
		}
		if ( preg_match( '/^\d+$/D', $label ) ) {
			$label = 'AS' . $label;
		}
		$result[ $label ] = ( $result[ $label ] ?? 0 ) + $count;
	}
	arsort( $result, SORT_NUMERIC );
	return $result;
}

/** Exact values are accessible alongside the visual summaries, including small islands. */
function render_traffic_ranking( array $rows ): void {
	if ( ! $rows ) {
		return;
	}
	$render = static function ( array $items ): void {
		?>
		<ul class="ig-tr-ranking">
			<?php foreach ( $items as $name => $count ) : ?>
				<li><bdi><?php echo esc_html( $name ); ?></bdi><strong><?php echo esc_html( number_format_i18n( $count ) ); ?></strong></li>
			<?php endforeach; ?>
		</ul>
		<?php
	};
	$render( array_slice( $rows, 0, 5, true ) );
	if ( count( $rows ) > 5 ) {
		?>
		<details>
			<summary><?php esc_html_e( 'More results', 'freefuture-ai-secure-monitoring' ); ?></summary>
			<?php $render( array_slice( $rows, 5, null, true ) ); ?>
		</details>
		<?php
	}
}

/** Render a projected base map and local, approximate country markers only. */
function render_traffic_origins( array $data, int $failed ): void {
	$map      = require __DIR__ . '/traffic-map.php';
	$locale   = 0 === strpos( determine_locale(), 'it' ) ? 1 : 0;
	$markers  = array();
	$names    = array();
	$networks = traffic_view_networks( is_array( $data['networks'] ?? null ) ? $data['networks'] : array() );
	if ( is_array( $data['countries'] ?? null ) ) {
		foreach ( array_slice( $data['countries'], 0, 256, true ) as $code => $count ) {
			$count = traffic_view_count( $count );
			if ( $count && isset( $map['areas'][ $code ] ) ) {
				$markers[ $code ] = $count;
			}
		}
	}
	arsort( $markers, SORT_NUMERIC );
	$largest = reset( $markers );
	foreach ( $markers as $code => $count ) {
		$names[ $map['areas'][ $code ][ $locale ] ] = $count;
	}
	$unknown = max( 0, $failed - array_sum( $markers ) );
	?>
	<div class="ig-tr-origin">
		<div>
			<h4><?php esc_html_e( 'Where failed attempts came from', 'freefuture-ai-secure-monitoring' ); ?></h4>
			<?php if ( $markers ) : ?>
				<svg class="ig-tr-map" viewBox="0 0 720 360" focusable="false" aria-hidden="true">
					<path class="ig-tr-land" fill-rule="evenodd" d="<?php echo esc_attr( $map['land'] ); ?>" />
					<?php foreach ( $markers as $code => $count ) :
						$area   = $map['areas'][ $code ];
						$radius = (int) round( 4 + 11 * sqrt( $count / $largest ) );
						?>
						<circle cx="<?php echo esc_attr( $area[2] ); ?>" cy="<?php echo esc_attr( $area[3] ); ?>" r="<?php echo esc_attr( $radius ); ?>">
							<title><?php echo esc_html( $area[ $locale ] . ' · ' . number_format_i18n( $count ) ); ?></title>
						</circle>
					<?php endforeach; ?>
				</svg>
				<p><?php esc_html_e( 'Larger circles indicate more failed attempts. Locations are approximate and may reflect a VPN or hosting provider.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php else : ?>
				<p><?php esc_html_e( 'Country data is unavailable for these attempts.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php endif; ?>
			<?php if ( $unknown > 0 ) : ?>
				<p>
					<?php
					/* translators: %s: number of failed sign-ins lacking country information. */
					echo esc_html( sprintf( __( 'Failed attempts without a location · %s', 'freefuture-ai-secure-monitoring' ), number_format_i18n( $unknown ) ) );
					?>
				</p>
			<?php endif; ?>
			<?php if ( ! empty( $data['cloudflare'] ) ) : ?>
				<p><?php esc_html_e( 'Cloudflare integration enabled', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php endif; ?>
		</div>
		<div>
			<?php if ( $names ) : ?>
				<h4><?php esc_html_e( 'Countries and territories', 'freefuture-ai-secure-monitoring' ); ?></h4>
				<?php render_traffic_ranking( $names ); ?>
			<?php endif; ?>
			<h4><?php esc_html_e( 'Source networks', 'freefuture-ai-secure-monitoring' ); ?></h4>
			<?php if ( $networks ) : ?>
				<?php render_traffic_ranking( $networks ); ?>
			<?php else : ?>
				<p><?php esc_html_e( 'Network information unavailable.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php endif; ?>
		</div>
	</div>
	<?php
}

/** Bar heights share a single scale. Missing hours have a shaded background and dashes in the table. */
function render_traffic_chart( array $hours, array $labels, array $totals ): void {
	$peak = max( 1, max( array_column( $hours, 'failed' ) ), max( array_column( $hours, 'success' ) ) );
	$step = 720 / count( $hours );
	?>
	<div class="ig-tr-plot" aria-hidden="true" dir="ltr">
		<span class="ig-tr-limit"><?php echo esc_html( number_format_i18n( $peak ) ); ?></span>
		<svg viewBox="0 0 720 112" preserveAspectRatio="none" focusable="false">
			<?php foreach ( $hours as $i => $hour ) : ?>
				<?php if ( ! $hour['observed'] ) : ?>
					<rect x="<?php echo esc_attr( $step * $i ); ?>" width="<?php echo esc_attr( $step ); ?>" height="112" class="ig-tr-before" />
				<?php endif; ?>
			<?php endforeach; ?>
			<path class="ig-tr-grid" d="M0 1H720 M0 56H720 M0 111H720" />
			<?php foreach ( $hours as $i => $hour ) : ?>
				<?php foreach ( array( 'failed', 'success' ) as $j => $series ) :
					if ( ! $hour[ $series ] ) {
						continue;
					}
					$height = max( 2, (int) round( 110 * $hour[ $series ] / $peak ) );
					$x      = $step * ( $i + 0.1 + 0.42 * $j );
					?>
					<rect class="ig-tr-<?php echo esc_attr( $series ); ?>" x="<?php echo esc_attr( $x ); ?>" y="<?php echo esc_attr( 111 - $height ); ?>" width="<?php echo esc_attr( $step * 0.36 ); ?>" height="<?php echo esc_attr( $height ); ?>" rx="1">
						<title><?php echo esc_html( wp_date( 'j M H:i T', $hour['at'] ) . ' · ' . $labels[ $series ] . ' ' . number_format_i18n( $hour[ $series ] ) ); ?></title>
					</rect>
				<?php endforeach; ?>
			<?php endforeach; ?>
		</svg>
		<div class="ig-tr-axis">
			<?php foreach ( $hours as $i => $hour ) : ?>
				<?php if ( 0 === $i % 6 || count( $hours ) - 1 === $i ) : ?>
					<span><?php echo esc_html( wp_date( 'H:i', $hour['at'] ) ); ?></span>
				<?php endif; ?>
			<?php endforeach; ?>
		</div>
	</div>
	<div class="ig-tr-channels">
		<?php foreach ( array( 'login', 'xmlrpc', 'other' ) as $key ) : ?>
			<span><?php echo esc_html( $labels[ $key ] ); ?> <strong><?php echo esc_html( number_format_i18n( $totals[ $key ] ) ); ?></strong></span>
		<?php endforeach; ?>
	</div>
	<details>
		<summary><?php esc_html_e( 'Hourly sign-in counts', 'freefuture-ai-secure-monitoring' ); ?></summary>
		<div class="ig-tr-scroll" role="region" aria-label="<?php esc_attr_e( 'Hourly sign-in counts', 'freefuture-ai-secure-monitoring' ); ?>" tabindex="0">
			<table>
				<thead><tr>
					<th scope="col"><?php esc_html_e( 'Hour', 'freefuture-ai-secure-monitoring' ); ?></th>
					<?php foreach ( $labels as $label ) : ?>
						<th scope="col"><?php echo esc_html( $label ); ?></th>
					<?php endforeach; ?>
				</tr></thead>
				<tbody>
				<?php foreach ( $hours as $hour ) : ?>
					<tr>
						<th scope="row"><?php echo esc_html( wp_date( 'j M H:i T', $hour['at'] ) ); ?></th>
						<?php foreach ( $labels as $key => $label ) : ?>
							<td><?php echo $hour['observed'] ? esc_html( number_format_i18n( $hour[ $key ] ) ) : '—'; ?></td>
						<?php endforeach; ?>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>
	</details>
	<?php
}

function render_traffic_dashboard( array $data ): void {
	$now    = is_int( $data['now'] ?? null ) ? $data['now'] : 0;
	$since  = is_int( $data['since'] ?? null ) ? $data['since'] : 0;
	$labels = array(
		'failed'  => __( 'Failed sign-ins', 'freefuture-ai-secure-monitoring' ),
		'success' => __( 'Successful sign-ins', 'freefuture-ai-secure-monitoring' ),
		'login'   => __( 'Login page failures', 'freefuture-ai-secure-monitoring' ),
		'xmlrpc'  => __( 'XML-RPC failures', 'freefuture-ai-secure-monitoring' ),
		'other'   => __( 'Other failures', 'freefuture-ai-secure-monitoring' ),
	);
	$hours  = array();
	$totals = array_fill_keys( array_keys( $labels ), 0 );
	if ( is_array( $data['hours'] ?? null ) ) {
		foreach ( array_slice( $data['hours'], -24 ) as $row ) {
			$at = $row['at'] ?? null;
			if ( ! is_int( $at ) || $at <= 0 || $at > $now || $at <= $now - DAY_IN_SECONDS ) {
				continue;
			}
			$hour = array( 'at' => $at, 'observed' => $since < $at + HOUR_IN_SECONDS );
			foreach ( $labels as $key => $label ) {
				$hour[ $key ]   = $hour['observed'] ? traffic_view_count( $row[ $key ] ?? 0 ) : 0;
				$totals[ $key ] += $hour[ $key ];
			}
			$hours[] = $hour;
		}
	}
	?>
	<section class="ig-traffic" aria-labelledby="ig-tr-title">
		<header>
			<h3 id="ig-tr-title"><?php esc_html_e( 'Sign-in activity', 'freefuture-ai-secure-monitoring' ); ?></h3>
			<?php if ( $hours ) : ?>
				<span><?php echo esc_html( wp_date( 'j M H:i', $hours[0]['at'] ) . ' – ' . wp_date( 'j M H:i T', $now ) ); ?></span>
			<?php endif; ?>
		</header>
		<?php if ( empty( $data['enabled'] ) ) : ?>
			<p><?php esc_html_e( 'Observation paused', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php endif; ?>
		<?php if ( ! empty( $data['interrupted'] ) || empty( $data['enabled'] ) ) : ?>
			<p class="ig-tr-warning"><?php esc_html_e( 'Observation was interrupted. Empty periods may indicate missing data.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php endif; ?>
		<?php if ( ! $hours || $since <= 0 || $since > $now ) : ?>
			<p><?php esc_html_e( 'Sign-in statistics are not available yet.', 'freefuture-ai-secure-monitoring' ); ?></p>
		<?php else : ?>
			<?php if ( $since > $hours[0]['at'] ) : ?>
				<p>
					<?php
					/* translators: %s: recording start in the site's timezone. */
					echo esc_html( sprintf( __( 'Data available from %s. Shaded hours were not observed.', 'freefuture-ai-secure-monitoring' ), wp_date( 'j M H:i T', $since ) ) );
					?>
				</p>
			<?php endif; ?>
			<div class="ig-tr-summary">
				<?php foreach ( array( 'failed', 'success' ) as $series ) : ?>
					<div><span class="ig-tr-<?php echo esc_attr( $series ); ?>"><?php echo esc_html( $labels[ $series ] ); ?></span><strong><?php echo esc_html( number_format_i18n( $totals[ $series ] ) ); ?></strong></div>
				<?php endforeach; ?>
				<div><span><?php esc_html_e( 'Estimated sources in the last 5 minutes', 'freefuture-ai-secure-monitoring' ); ?></span><strong><?php $sources = traffic_view_count( $data['sources'] ?? 0 );
					echo esc_html( $sources >= 128 ? '128+' : ( ! $sources && ! empty( $data['recent_failed'] ) ? '—' : number_format_i18n( $sources ) ) ); ?></strong></div>
			</div>
			<?php if ( ! empty( $data['distributed'] ) ) : ?>
				<p class="ig-tr-warning"><?php esc_html_e( 'Repeated failures from several sources. Review recent sign-ins and unexpected account changes.', 'freefuture-ai-secure-monitoring' ); ?></p>
			<?php endif; ?>
			<?php render_traffic_chart( $hours, $labels, $totals ); ?>
			<?php if ( $totals['failed'] ) : ?>
				<?php render_traffic_origins( $data, $totals['failed'] ); ?>
			<?php endif; ?>
		<?php endif; ?>
	</section>
	<?php
}

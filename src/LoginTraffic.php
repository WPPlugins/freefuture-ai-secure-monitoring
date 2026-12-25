<?php
declare(strict_types=1);

namespace IGuardian;

/**
 * Local, bounded counters. Never accept request contents, usernames or raw addresses.
 * The rolling part contains only truncated site-keyed tokens, not stable identifiers.
 */
final class LoginTraffic
{
    private const HOUR = 3600;
    private const LIMIT = 1000000000;
    private const MAX_SOURCES = 128;

    private static function increment(array &$row, string $key): void
    {
        $row[$key] = min(self::LIMIT, (int) ($row[$key] ?? 0) + 1);
    }

    private static function group(array &$row, string $field, string $key, int $limit): void
    {
        $row[$field] = $row[$field] ?? [];
        // Never attribute overflow to an actual country or provider.
        if (!isset($row[$field][$key]) && count($row[$field]) >= $limit) {
            $key = $field === 'countries' ? 'XX' : '';
        }
        if ($key !== '') { self::increment($row[$field], $key); }
    }

    public static function trim(array $state, int $now): array
    {
        if ($now <= 0) { throw new \InvalidArgumentException('Invalid observation time.'); }
        $now = max($now, $state['latest'] ?? 0);
        $hour = intdiv($now, self::HOUR) * self::HOUR;
        $first = $hour - 23 * self::HOUR;
        $minute = intdiv($now, 60) * 60 - 240;
        foreach (['hours' => $first, 'minutes' => $minute] as $set => $cutoff) {
            $state[$set] = array_filter($state[$set] ?? [], static function ($at) use ($cutoff, $now) {
                return is_int($at) && $at >= $cutoff && $at <= $now;
            }, ARRAY_FILTER_USE_KEY);
        }
        $state['sources'] = array_filter($state['sources'] ?? [], static function ($at) use ($minute, $now) {
            return is_int($at) && $at >= $minute && $at <= $now;
        });
        return $state;
    }

    /**
     * Return a new state plus a one-shot distributed warning. Counters use
     * the same five minute buckets as the urgent WordPress activity check.
     */
    public static function record(array $state, int $now, string $channel, string $token, string $country, string $network): array
    {
        if ($now <= 0 || ($network !== '' && (float) substr($network, 2) >= 4294967295) || !in_array($channel, ['login','xmlrpc','other','success'], true) ||
            !preg_match('/\A(?:[a-f0-9]{24})?\z/', $token) || !preg_match('/\A[A-Z]{2}\z/', $country) ||
            !preg_match('/\A(?:AS[1-9][0-9]{0,9})?\z/', $network)) {
            throw new \InvalidArgumentException('Invalid sign-in aggregate.');
        }
        $state = self::trim($state, $now);
        $state['latest'] = max($now, $state['latest'] ?? 0);
        $state['since'] = min($now, $state['since'] ?? $now);
        if ($channel !== 'success' && $token !== '' &&
            (isset($state['sources'][$token]) || count($state['sources']) < self::MAX_SOURCES)) {
            $state['sources'][$token] = max($now, $state['sources'][$token] ?? 0);
        }
        foreach (['hours' => self::HOUR, 'minutes' => 60] as $set => $step) {
            $at = intdiv($now, $step) * $step;
            $row = $state[$set][$at] ?? [];
            self::increment($row, $channel);
            if ($channel !== 'success') {
                self::increment($row, 'failed');
                self::group($row, 'countries', $country, 40);
                self::group($row, 'networks', $network, 20);
            }
            $state[$set][$at] = $row;
        }
        $state = self::trim($state, $now);
        $now = $state['latest'];
        $recent = self::recent($state, $now);
        $signal = null;
        if ($channel !== 'success' && $recent['distributed'] && (int) ($state['last_alert'] ?? 0) <= $now - 300) {
            $state['last_alert'] = $now;
            $signal = [
                'source' => 'local_rule', 'source_count' => $recent['sources'],
                'threshold' => 20, 'login_failed' => $recent['failed'], 'login_success' => $recent['success'],
                'window_start' => intdiv($now, 60) * 60 - 240, 'window_end' => $now,
            ];
        }
        return [$state, $signal];
    }

    private static function groups(array $rows): array
    {
        $totals = ['countries' => [], 'networks' => []];
        foreach ($rows as $row) {
            foreach (['countries','networks'] as $name) {
                foreach ($row[$name] ?? [] as $code => $count) {
                    $totals[$name][$code] = ($totals[$name][$code] ?? 0) + $count;
                }
            }
        }
        foreach ($totals as &$items) { arsort($items, SORT_NUMERIC); }
        return $totals;
    }

    public static function recent(array $state, int $now): array
    {
        $state = self::trim($state, $now);
        $out = self::groups($state['minutes']);
        $out['sources'] = count($state['sources']);
        foreach (['failed','login','xmlrpc','other','success'] as $field) {
            $out[$field] = array_sum(array_column($state['minutes'], $field));
        }
        $out['distributed'] = $out['failed'] >= 20 && $out['sources'] >= 5;
        return $out;
    }

    public static function dashboard(array $state, int $now): array
    {
        $state = self::trim($state, $now);
        $recent = self::recent($state, $now);
        $out = self::groups($state['hours']);
        $out += ['now' => $now, 'since' => $state['since'] ?? 0, 'hours' => [],
            'recent_failed' => $recent['failed'], 'sources' => $recent['sources'], 'distributed' => $recent['distributed']];
        $hour = intdiv($now, self::HOUR) * self::HOUR;
        for ($i = 23; $i >= 0; --$i) {
            $at = $hour - $i * self::HOUR;
            $row = ['at' => $at];
            foreach (['failed','login','xmlrpc','other','success'] as $field) {
                $row[$field] = $state['hours'][$at][$field] ?? 0;
            }
            $out['hours'][] = $row;
        }
        return $out;
    }
}

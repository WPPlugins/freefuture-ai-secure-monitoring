<?php
declare(strict_types=1);

namespace IGuardian;

use InvalidArgumentException;

/**
 * Local signals only: this class never authorizes, blocks or changes an account.
 * Counts describe observed WordPress calls, not delivered email or all server activity.
 */
final class ActivityAnalyzer
{
    public const LOGIN_BURST = 20;
    public const MAIL_BURST = 100;
    public const MAIL_RELATIVE_MIN = 30;
    public const MAIL_MULTIPLIER = 5;
    public const MIN_BASELINE_SAMPLES = 72;
    public const MIN_BASELINE_DAYS = 3;
    public const MIN_BASELINE_SPAN = 172800;
    private const MAX_EVENTS = 1000;
    private const MAX_ACCOUNTS = 100;
    private const EVENT_TYPES = ['login_success', 'login_failed', 'mail_attempt', 'user_registered', 'privileges_changed'];

    /**
     * Analyze five complete minutes and at most fifteen minutes of minimized events.
     *
     * @return array<int,array{dedupe_key:string,kind:string,severity:string,evidence:array,first_seen:int,last_seen:int}>
     */
    public static function analyze(array $input): array
    {
        $now = self::integer($input['now'] ?? null, 'now');
        $end = self::integer($input['window_end'] ?? intdiv($now, 60) * 60, 'window_end');
        $start = self::integer($input['window_start'] ?? max(0, $end - 300), 'window_start');
        if ($end > $now || $end % 60 !== 0 || $end - $start !== 300) {
            throw new InvalidArgumentException('Activity analysis requires five complete minute buckets.');
        }
        $counts = self::counts($input['counts'] ?? []);
        $events = self::events($input['events'] ?? [], $now);
        $before = self::snapshot($input['snapshot_before'] ?? null);
        $after = self::snapshot($input['snapshot_after'] ?? null);
        $baseline = self::approvedBaseline($input['baseline'] ?? null, $now);
        $signals = [];
        $seenAccountChanges = [];
        $creations = [];
        foreach ($events as $event) {
            if ('user_registered' === $event['type'] && $event['is_admin']) {
                $creations[$event['user_id'] . ':' . $event['at'] . ':' . $event['fingerprint']] = true;
            }
        }
        foreach ($events as $event) {
            if (!in_array($event['type'], ['user_registered', 'privileges_changed'], true) || $event['user_id'] < 1) {
                continue;
            }
            if ('user_registered' === $event['type'] && !$event['is_admin']) {
                continue;
            }
            $identity = $event['user_id'] . ':' . $event['at'] . ':' . $event['fingerprint'];
            if ('privileges_changed' === $event['type'] && isset($creations[$identity])) {
                continue;
            }
            $newAdmin = 'user_registered' === $event['type'] && $event['is_admin'];
            $kind = $newAdmin ? 'new_admin' : 'privileges_changed';
            // A creation hook followed by a matching privilege hook must not make two cards.
            $transition = $kind . ':' . $event['user_id'] . ':' . $event['at'] . ':' . $event['fingerprint'];
            if (isset($seenAccountChanges[$transition])) {
                continue;
            }
            $seenAccountChanges[$transition] = true;
            $evidence = [
                'source' => 'wordpress_hook', 'user_id' => $event['user_id'],
                'actor_id' => $event['actor_id'], 'event_id' => $event['id'], 'is_admin' => $event['is_admin'],
            ];
            $key = $kind . ':event:' . ($event['id'] > 0 ? $event['id'] : hash('sha256', $transition));
            $signals[] = self::signal($key, $kind, $event['is_admin'] ? 'high' : 'medium', $evidence, $event['at'], $event['at']);
        }

        $windowEvidence = [
            'source' => 'local_rule', 'window_start' => $start, 'window_end' => $end,
            'login_failed' => $counts['login_failed'], 'login_success' => $counts['login_success'],
            'mail_attempt' => $counts['mail_attempt'],
        ];
        // Group recurring volume/correlation signals by UTC day. The store keeps
        // each new observation's evidence, including late arrivals, and ignores
        // replays. A window ending at midnight belongs to the day that just ended.
        $day = (string) intdiv(max(0, $end - 1), 86400);
        if ($counts['login_failed'] >= self::LOGIN_BURST) {
            $signals[] = self::signal('login_burst:day:' . $day, 'login_burst', 'medium',
                $windowEvidence + ['threshold' => self::LOGIN_BURST], $start, $end);
        }
        $mailAnomaly = $baseline !== null
            && $counts['mail_attempt'] >= self::MAIL_RELATIVE_MIN
            && $counts['mail_attempt'] > self::MAIL_MULTIPLIER * max(1, $baseline['mail_attempt_max']);
        if ($mailAnomaly) {
            $signals[] = self::signal('mail_anomaly:day:' . $day, 'mail_anomaly', 'medium', $windowEvidence + [
                'baseline_mail_max' => $baseline['mail_attempt_max'],
                'baseline_samples' => $baseline['samples'],
                'baseline_approved_at' => $baseline['approved_at'],
                'threshold' => max(self::MAIL_RELATIVE_MIN, self::MAIL_MULTIPLIER * max(1, $baseline['mail_attempt_max']) + 1),
            ], $start, $end);
        } elseif ($baseline === null && $counts['mail_attempt'] >= self::MAIL_BURST) {
            // Do not call this unusual for the site when its usual volume is unknown.
            $signals[] = self::signal('mail_burst:day:' . $day, 'mail_burst', 'medium',
                $windowEvidence + ['threshold' => self::MAIL_BURST], $start, $end);
        }
        if ($mailAnomaly || ($baseline === null && $counts['mail_attempt'] >= self::MAIL_BURST)) {
            $sequence = self::sequence($events, $end);
            if ($sequence !== null) {
                $signals[] = self::signal('suspicious_sequence:day:' . $day,
                    'suspicious_sequence', 'high', $windowEvidence + $sequence,
                    $sequence['related_login_at'], $end);
            }
        }
        self::snapshotSignals($signals, $before, $after, $events, $now);
        return $signals;
    }

    private static function snapshotSignals(array &$signals, ?array $before, ?array $after, array $events, int $now): void
    {
        if ($after === null) {
            return;
        }
        $at = min($now, $after['captured_at']);
        if ($before === null) {
            $signals[] = self::signal('initial_review:' . $after['snapshot_hash'], 'initial_review', 'info', [
                'source' => 'snapshot', 'user_ids' => $after['admin_ids'], 'snapshot_at' => $at,
                'complete' => $after['complete'], 'https' => $after['https'],
                'registration_open' => $after['registration_open'],
                'default_role_privileged' => $after['default_role_privileged'],
            ], $at, $at);
        } elseif ($before['complete'] && $after['complete']) {
            $added = array_values(array_diff($after['admin_ids'], $before['admin_ids']));
            $removed = array_values(array_diff($before['admin_ids'], $after['admin_ids']));
            $changed = [];
            foreach (array_intersect($after['admin_ids'], $before['admin_ids']) as $id) {
                if (isset($before['admins'][$id], $after['admins'][$id]) && $before['admins'][$id] !== $after['admins'][$id]) {
                    $changed[] = $id;
                }
            }
            // A hook is more precise than a later inventory comparison; avoid a duplicate card.
            $knownCurrent = [];
            $knownRemoved = [];
            foreach ($events as $event) {
                if ($event['at'] <= $before['captured_at'] || $event['at'] > $after['captured_at']
                    || !in_array($event['type'], ['user_registered', 'privileges_changed'], true)) {
                    continue;
                }
                $id = $event['user_id'];
                if ($event['is_admin'] && isset($after['admins'][$id]) && $event['fingerprint'] === $after['admins'][$id]) {
                    $knownCurrent[] = $id;
                } elseif ('privileges_changed' === $event['type'] && !$event['is_admin']) {
                    $knownRemoved[] = $id;
                }
            }
            $added = array_values(array_diff($added, $knownCurrent));
            $removed = array_values(array_diff($removed, $knownRemoved));
            $changed = array_values(array_diff($changed, $knownCurrent));
            if ($added !== [] || $removed !== [] || $changed !== []) {
                $signals[] = self::signal('admin_inventory_changed:' . $after['snapshot_hash'], 'admin_inventory_changed', 'high', [
                    'source' => 'snapshot', 'added_ids' => $added, 'removed_ids' => $removed,
                    'changed_ids' => $changed, 'snapshot_at' => $at, 'complete' => true,
                ], $at, $at);
            }
        }
        $unsafe = $after['registration_open'] && $after['default_role_privileged'];
        $wasUnsafe = $before !== null && $before['registration_open'] && $before['default_role_privileged'];
        if ($unsafe && !$wasUnsafe) {
            $signals[] = self::signal('unsafe_registration', 'unsafe_registration', 'high', [
                'source' => 'snapshot', 'snapshot_at' => $at,
                'registration_open' => true, 'default_role_privileged' => true,
            ], $at, $at);
        }
        if (!$after['https'] && ($before === null || $before['https'])) {
            $signals[] = self::signal('https_missing', 'https_missing', 'medium', [
                'source' => 'snapshot', 'snapshot_at' => $at, 'https' => false,
            ], $at, $at);
        }
    }

    /** Only correlate a known login account with the known actor of a later admin change. */
    private static function sequence(array $events, int $end): ?array
    {
        $logins = [];
        $sequence = null;
        // Events are sorted by time. One pass avoids work growing quadratically
        // during a burst and never pairs a change with a later login.
        foreach ($events as $event) {
            if ($event['at'] > $end) {
                continue;
            }
            if ('login_success' === $event['type'] && $event['user_id'] > 0) {
                $logins[$event['user_id']] = $event['at'];
                continue;
            }
            if (!in_array($event['type'], ['user_registered', 'privileges_changed'], true)
                || !$event['is_admin'] || $event['actor_id'] < 1 || !isset($logins[$event['actor_id']])) {
                continue;
            }
            $sequence = [
                'login_user_id' => $event['actor_id'], 'admin_user_id' => $event['user_id'],
                'related_login_at' => $logins[$event['actor_id']], 'related_admin_at' => $event['at'],
            ];
        }
        return $sequence;
    }

    private static function counts($input): array
    {
        if (!is_array($input)) {
            throw new InvalidArgumentException('Invalid activity counts.');
        }
        $counts = [];
        foreach (self::EVENT_TYPES as $type) {
            $counts[$type] = self::integer($input[$type] ?? 0, $type);
        }
        return $counts;
    }

    /** Keep only bounded, server-derived fields; never propagate arbitrary event payloads. */
    private static function events($input, int $now): array
    {
        if (!is_array($input) || count($input) > self::MAX_EVENTS) {
            throw new InvalidArgumentException('Invalid activity event batch.');
        }
        $events = [];
        foreach ($input as $event) {
            if (!is_array($event) || !in_array($event['type'] ?? null, self::EVENT_TYPES, true)) {
                throw new InvalidArgumentException('Invalid activity event type.');
            }
            $at = self::integer($event['at'] ?? null, 'event timestamp');
            if ($at < $now - 900 || $at > $now) {
                continue;
            }
            $fingerprint = $event['fingerprint'] ?? '';
            if (!is_string($fingerprint) || ($fingerprint !== '' && preg_match('/\A[a-f0-9]{64}\z/D', $fingerprint) !== 1)) {
                throw new InvalidArgumentException('Invalid activity fingerprint.');
            }
            if (!is_bool($event['is_admin'] ?? false)) {
                throw new InvalidArgumentException('Invalid administrator marker.');
            }
            $events[] = [
                'id' => self::integer($event['id'] ?? 0, 'event id'), 'type' => $event['type'], 'at' => $at,
                'user_id' => self::integer($event['user_id'] ?? 0, 'user id'),
                'actor_id' => self::integer($event['actor_id'] ?? 0, 'actor id'),
                'is_admin' => $event['is_admin'] ?? false, 'fingerprint' => $fingerprint,
            ];
        }
        usort($events, static fn (array $a, array $b): int => [$a['at'], $a['id']] <=> [$b['at'], $b['id']]);
        return $events;
    }

    private static function snapshot($input): ?array
    {
        if ($input === null || $input === []) {
            return null;
        }
        if (!is_array($input) || !is_array($input['admin_ids'] ?? null) || count($input['admin_ids']) > self::MAX_ACCOUNTS
            || !is_array($input['admins'] ?? null) || count($input['admins']) > self::MAX_ACCOUNTS) {
            throw new InvalidArgumentException('Invalid activity snapshot.');
        }
        $snapshot = ['captured_at' => self::integer($input['captured_at'] ?? null, 'snapshot timestamp')];
        foreach (['complete', 'https', 'registration_open', 'default_role_privileged'] as $flag) {
            if (!is_bool($input[$flag] ?? null)) {
                throw new InvalidArgumentException('Invalid activity snapshot flag.');
            }
            $snapshot[$flag] = $input[$flag];
        }
        $snapshot['admin_ids'] = [];
        foreach ($input['admin_ids'] as $id) {
            $id = self::integer($id, 'administrator id');
            if ($id < 1) {
                throw new InvalidArgumentException('Invalid administrator id.');
            }
            $snapshot['admin_ids'][] = $id;
        }
        $snapshot['admin_ids'] = array_values(array_unique($snapshot['admin_ids']));
        sort($snapshot['admin_ids'], SORT_NUMERIC);
        $snapshot['admins'] = [];
        foreach ($snapshot['admin_ids'] as $id) {
            $value = $input['admins'][$id] ?? null;
            if (!is_string($value) || preg_match('/\A[a-f0-9]{64}\z/D', $value) !== 1) {
                throw new InvalidArgumentException('Invalid administrator fingerprint.');
            }
            $snapshot['admins'][$id] = $value;
        }
        $hash = $input['snapshot_hash'] ?? null;
        if (!is_string($hash) || preg_match('/\A[a-f0-9]{64}\z/D', $hash) !== 1) {
            throw new InvalidArgumentException('Invalid snapshot fingerprint.');
        }
        $snapshot['snapshot_hash'] = $hash;
        return $snapshot;
    }

    /** An immature, malformed or merely collected profile is never a trusted baseline. */
    private static function approvedBaseline($input, int $now): ?array
    {
        if (!is_array($input) || true !== ($input['ready'] ?? false)) {
            return null;
        }
        foreach (['samples', 'days', 'span_seconds', 'from', 'to', 'mail_attempt_max', 'login_failed_max', 'approved_at', 'approved_by'] as $key) {
            if (!is_int($input[$key] ?? null) || $input[$key] < 0) {
                return null;
            }
        }
        if ($input['samples'] < self::MIN_BASELINE_SAMPLES || $input['days'] < self::MIN_BASELINE_DAYS
            || $input['span_seconds'] < self::MIN_BASELINE_SPAN || $input['to'] - $input['from'] < self::MIN_BASELINE_SPAN
            || $input['from'] < 1 || $input['to'] - $input['from'] !== $input['span_seconds']
            || $input['approved_at'] < $input['to'] || $input['approved_at'] > $now || $input['approved_by'] < 1
            || $input['mail_attempt_max'] > intdiv(PHP_INT_MAX - 1, self::MAIL_MULTIPLIER)) {
            return null;
        }
        return $input;
    }

    private static function integer($value, string $field): int
    {
        if (!is_int($value) || $value < 0) {
            throw new InvalidArgumentException('Invalid activity field: ' . $field . '.'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Internal field names only; callers catch failures and never render the raw exception.
        }
        return $value;
    }

    private static function signal(string $key, string $kind, string $severity, array $evidence, int $first, int $last): array
    {
        return ['dedupe_key' => $key, 'kind' => $kind, 'severity' => $severity,
            'evidence' => $evidence, 'first_seen' => $first, 'last_seen' => $last];
    }
}

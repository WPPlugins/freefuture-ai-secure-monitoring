<?php
declare(strict_types=1);

namespace IGuardian;

use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

/**
 * Bounded local observation, separate from the export authorization audit.
 * Nothing in this class grants a permission or executes a recommended action.
 */
final class ActivityStore
{
    private const APPLICATION_ID = 0x49475541;
    private const SCHEMA_VERSION = 3;
    private const TYPES = ['login_success', 'login_failed', 'mail_attempt', 'user_registered', 'privileges_changed'];
    private const STATUSES = ['new', 'planned', 'resolved', 'expected'];
    private const EXECUTORS = ['unassigned', 'administrator', 'technician', 'hosting'];
    private const MAX_BATCH = 200;
    private const MAX_EVENTS = 10000;
    private const MAX_COUNTERS = 216000; // Five enumerated types per minute, for thirty days.
    private const MAX_INCIDENTS = 500;
    private const MAX_INCIDENT_OBSERVATIONS = 4096;
    private const MAX_SITE_OBSERVATIONS = 250000;
    private const MAX_LOGIN_SOURCES = 10000;
    private const LOGIN_SOURCE_RESERVE = 1000;
    private const LOGIN_FAILURE_LIMIT = 20;
    private const LOGIN_WINDOW = 300;
    private const LOGIN_COOLDOWN = 60;
    private const LOGIN_RETENTION = 3600;
    private const MAX_TRANSITIONS = 2000;
    private const MAX_SAMPLES = 8640; // Thirty days of non-overlapping five-minute windows.
    private const DAY = 86400;
    private const PAGE_SIZE = 50;
    private PDO $pdo;
    private int $siteId;

    private function __construct(PDO $pdo, int $siteId)
    {
        if ($siteId < 1 || $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite') {
            throw new InvalidArgumentException('Invalid local activity archive.');
        }
        $this->pdo = $pdo;
        $this->siteId = $siteId;
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA busy_timeout = 25');
        if ((int) $pdo->query('PRAGMA application_id')->fetchColumn() !== self::APPLICATION_ID ||
            !in_array((int) $pdo->query('PRAGMA user_version')->fetchColumn(), [2, 3], true)) {
            throw new RuntimeException('The export archive must be initialized first.');
        }
    }

    /** Only explicit setup may install the separate activity tables. */
    public static function initialize(string $path, int $siteId): self
    {
        $store = new self(self::connect($path), $siteId);
        $store->pdo->exec('PRAGMA busy_timeout = 1000');
        try {
            $store->write(function () use ($store): void {
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_schema (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL)');
                $version = $store->pdo->query('SELECT version FROM ig_activity_schema WHERE id=1')->fetchColumn();
                if ($version !== false && !in_array((int) $version, [1, 2, self::SCHEMA_VERSION], true)) {
                    throw new RuntimeException('Unsupported activity schema.');
                }
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_events (
                    id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL, type TEXT NOT NULL, at INTEGER NOT NULL,
                    user_id INTEGER NOT NULL, actor_id INTEGER NOT NULL, is_admin INTEGER NOT NULL,
                    fingerprint TEXT NOT NULL, count INTEGER NOT NULL
                )');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_events_site_time ON ig_activity_events(site_id,at,id)');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_events_user ON ig_activity_events(site_id,user_id,at)');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_events_actor ON ig_activity_events(site_id,actor_id,at)');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_counts (
                    site_id INTEGER NOT NULL, minute INTEGER NOT NULL, type TEXT NOT NULL, count INTEGER NOT NULL,
                    PRIMARY KEY(site_id,minute,type)
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_meta (
                    site_id INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(site_id,name)
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_stats (
                    site_id INTEGER PRIMARY KEY, recorded_total INTEGER NOT NULL DEFAULT 0,
                    dropped_total INTEGER NOT NULL DEFAULT 0, pruned_events INTEGER NOT NULL DEFAULT 0,
                    pruned_counters INTEGER NOT NULL DEFAULT 0, pruned_incidents INTEGER NOT NULL DEFAULT 0,
                    pruned_transitions INTEGER NOT NULL DEFAULT 0, pruned_samples INTEGER NOT NULL DEFAULT 0
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_leases (
                    site_id INTEGER PRIMARY KEY, token TEXT NOT NULL, expires INTEGER NOT NULL
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_samples (
                    site_id INTEGER NOT NULL, start INTEGER NOT NULL, login_failed INTEGER NOT NULL,
                    mail_attempt INTEGER NOT NULL, eligible INTEGER NOT NULL,
                    PRIMARY KEY(site_id,start)
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_baselines (
                    site_id INTEGER PRIMARY KEY, value TEXT NOT NULL
                )');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_login_protection (
                    site_id INTEGER NOT NULL, source_hash TEXT NOT NULL CHECK(length(source_hash)=64),
                    window_start INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                    failures INTEGER NOT NULL CHECK(failures BETWEEN 0 AND 20), blocked_until INTEGER NOT NULL,
                    PRIMARY KEY(site_id,source_hash)
                )');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_login_protection_expiry ON ig_activity_login_protection(site_id,last_seen)');
                // Optional companion to the v3 ledger. No existing counters,
                // schema versions or export tables are rewritten on upgrade.
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_login_escalation (
                    site_id INTEGER NOT NULL, source_hash TEXT NOT NULL CHECK(length(source_hash)=64),
                    last_pause INTEGER NOT NULL, duration INTEGER NOT NULL CHECK(duration IN (60,300,900)),
                    PRIMARY KEY(site_id,source_hash)
                )');
                $store->pdo->exec('CREATE TRIGGER IF NOT EXISTS ig_activity_login_escalation_cleanup
                    AFTER DELETE ON ig_activity_login_protection BEGIN
                    DELETE FROM ig_activity_login_escalation WHERE site_id=OLD.site_id AND source_hash=OLD.source_hash;
                END');
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_incidents (
                    id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL, dedupe_key TEXT NOT NULL,
                    kind TEXT NOT NULL, severity TEXT NOT NULL, evidence TEXT NOT NULL,
                    first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, occurrences INTEGER NOT NULL,
                    status TEXT NOT NULL, assignee INTEGER NOT NULL DEFAULT 0, executor TEXT NOT NULL DEFAULT \'unassigned\',
                    version INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                    UNIQUE(site_id,dedupe_key)
                )');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_incidents_state ON ig_activity_incidents(site_id,status,last_seen)');
                // A day groups cards, not observations. Remember each acquired
                // window/evidence token so recovery cannot lose a late signal or
                // repeatedly reopen the same case. Tokens contain no log payload.
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_incident_observations (
                    site_id INTEGER NOT NULL, incident_id INTEGER NOT NULL, token TEXT NOT NULL,
                    PRIMARY KEY(site_id,incident_id,token)
                )');
                $store->pdo->exec('CREATE TRIGGER IF NOT EXISTS ig_activity_incident_observations_cleanup
                    AFTER DELETE ON ig_activity_incidents BEGIN
                    DELETE FROM ig_activity_incident_observations WHERE site_id=OLD.site_id AND incident_id=OLD.id;
                END');
                if ((int) $version === 1) {
                    // Version one retained only the latest evidence. Seed what
                    // exists; older evidence was never retained in that schema.
                    $previous = $store->pdo->query("SELECT * FROM ig_activity_incidents WHERE dedupe_key GLOB '*:day:*'");
                    $seed = $store->pdo->prepare('INSERT OR IGNORE INTO ig_activity_incident_observations(site_id,incident_id,token) VALUES(?,?,?)');
                    while ($row = $previous->fetch(PDO::FETCH_ASSOC)) {
                        $incident = $store->incidentRow($row);
                        $encoded = self::json(self::canonical($incident['evidence']), 8192);
                        $token = self::dailyObservationToken($incident, $encoded);
                        if ($token !== null) { $seed->execute([$incident['site_id'], $incident['id'], $token]); }
                    }
                }
                $store->pdo->exec('CREATE TABLE IF NOT EXISTS ig_activity_transitions (
                    id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL, incident_id INTEGER NOT NULL,
                    at INTEGER NOT NULL, actor_id INTEGER NOT NULL, previous_status TEXT NOT NULL,
                    status TEXT NOT NULL, assignee INTEGER NOT NULL, executor TEXT NOT NULL, version INTEGER NOT NULL
                )');
                $store->pdo->exec('CREATE INDEX IF NOT EXISTS ig_activity_transition_site_time ON ig_activity_transitions(site_id,at,id)');
                $statement = $store->pdo->prepare('INSERT OR IGNORE INTO ig_activity_stats(site_id) VALUES (?)');
                $statement->execute([$store->siteId]);
                $store->pdo->exec('INSERT OR IGNORE INTO ig_activity_schema(id,version) VALUES(1,3)');
                $store->pdo->exec('UPDATE ig_activity_schema SET version=3 WHERE id=1');
            });
        } finally {
            $store->pdo->exec('PRAGMA busy_timeout = 25');
        }
        return $store;
    }

    /** Reads never create an archive or migrate the export schema. */
    public static function open(string $path, int $siteId): self
    {
        $store = new self(self::connect($path), $siteId);
        $version = $store->pdo->query('SELECT version FROM ig_activity_schema WHERE id=1')->fetchColumn();
        if ($version === false || (int) $version !== self::SCHEMA_VERSION) {
            throw new RuntimeException('The activity archive is not initialized.');
        }
        return $store;
    }

    private static function connect(string $path): PDO
    {
        if ($path === '' || strpos($path, "\0") !== false ||
            ($path[0] !== '/' && !preg_match('~^[A-Za-z]:[/\\\\]~', $path))) {
            throw new InvalidArgumentException('An absolute private archive path is required.');
        }
        $directory = realpath(dirname($path));
        if ($directory === false || !is_dir($directory) || is_link($path)) {
            throw new RuntimeException('The private archive is unavailable.');
        }
        $path = $directory . DIRECTORY_SEPARATOR . basename($path);
        clearstatcache(true, $path);
        if (!is_file($path) || is_link($path)) {
            throw new RuntimeException('The private archive must already exist.');
        }
        $permissions = fileperms($path);
        if (DIRECTORY_SEPARATOR === '/' && ($permissions === false || ($permissions & 0077) !== 0)) {
            throw new RuntimeException('The activity archive requires private permissions.');
        }
        $roots = [];
        // A filesystem path must be canonicalized, not rewritten by a text sanitizer.
        // Preserve both interpretations: wp_unslash can exist before WP magic quotes.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Reject invalid path types and NUL bytes before canonicalization; this comparison does not use a path.
        if (isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) && $_SERVER['DOCUMENT_ROOT'] !== '' && strpos($_SERVER['DOCUMENT_ROOT'], "\0") === false) {
            $roots[] = realpath($_SERVER['DOCUMENT_ROOT']); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Type/NUL checked; realpath validates the native root before it enters the exclusion list.
            if (function_exists('wp_unslash')) {
                $unslashedRoot = \wp_unslash($_SERVER['DOCUMENT_ROOT']); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validate type/NUL/emptiness before realpath below; text sanitizers would change the excluded directory.
                if ($unslashedRoot !== '' && strpos($unslashedRoot, "\0") === false) {
                    $roots[] = realpath($unslashedRoot);
                }
            }
        }
        foreach (['ABSPATH', 'WP_CONTENT_DIR'] as $constant) {
            if (defined($constant)) { $roots[] = constant($constant); }
        }
        foreach ($roots as $root) {
            $real = is_string($root) && $root !== '' && strpos($root, "\0") === false ? realpath($root) : false;
            if ($real !== false && (strcasecmp($path, $real) === 0 ||
                strncasecmp($path, rtrim($real, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR, strlen(rtrim($real, DIRECTORY_SEPARATOR)) + 1) === 0)) {
                throw new RuntimeException('The activity archive must be outside public roots.');
            }
        }
        return new PDO('sqlite:' . $path);
    }

    private function write(callable $callback)
    {
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $result = $callback();
            $this->pdo->exec('COMMIT');
            return $result;
        } catch (Throwable $error) {
            $this->pdo->exec('ROLLBACK');
            throw $error;
        }
    }

    /**
     * Atomically decide a final login result for a minimized per-channel source.
     * The caller derives the HMAC and applies the decision; no credentials or
     * account names reach this method. A successful result never clears failures.
     *
     * @return array{blocked:bool,new_block:bool,retry_after:int,failures:int}
     */
    public function protectLogin(string $sourceHash, bool $authenticated, int $now, int $maxPause = self::LOGIN_COOLDOWN): array
    {
        self::timestamp($now);
        if (!preg_match('/\A[a-f0-9]{64}\z/', $sourceHash) || $now > PHP_INT_MAX - self::LOGIN_RETENTION) {
            throw new InvalidArgumentException('Invalid minimized login source or time.');
        }
        if (!in_array($maxPause, [self::LOGIN_COOLDOWN, 300, 900], true)) {
            throw new InvalidArgumentException('Unsupported automatic pause limit.');
        }
        return $this->write(function () use ($sourceHash, $authenticated, $now, $maxPause): array {
            $this->pruneLoginProtection($now, 100);
            $query = $this->pdo->prepare('SELECT window_start,last_seen,failures,blocked_until FROM ig_activity_login_protection WHERE site_id=? AND source_hash=?');
            $query->execute([$this->siteId, $sourceHash]);
            $row = $query->fetch(PDO::FETCH_ASSOC);
            if ($row === false && $authenticated) {
                return ['blocked' => false, 'new_block' => false, 'retry_after' => 0, 'failures' => 0];
            }
            if ($row === false) {
                $count = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_login_protection WHERE site_id=?');
                $count->execute([$this->siteId]);
                if ((int) $count->fetchColumn() >= self::MAX_LOGIN_SOURCES + self::LOGIN_SOURCE_RESERVE
                    && !$this->makeLoginProtectionRoom($now)) {
                    // All remaining rows contain relevant repeated failures or
                    // active pauses. Keep their exact history, and report the
                    // capacity failure to the adapter's degraded-health path.
                    throw new RuntimeException('The local login source list is full of active histories.');
                }
                $row = ['window_start' => $now, 'last_seen' => $now, 'failures' => 0, 'blocked_until' => 0];
            }
            $window = (int) $row['window_start'];
            $failures = (int) $row['failures'];
            $blockedUntil = (int) $row['blocked_until'];
            $newBlock = false;
            if ($blockedUntil <= $now) {
                // Expiry always begins a fresh window, even when the original
                // five-minute failure window would otherwise remain active.
                if ($blockedUntil > 0 || $now - $window >= self::LOGIN_WINDOW) {
                    $window = $now;
                    $failures = 0;
                    $blockedUntil = 0;
                }
                if (!$authenticated) { ++$failures; }
                if ($failures >= self::LOGIN_FAILURE_LIMIT) {
                    $failures = self::LOGIN_FAILURE_LIMIT;
                    $blockedUntil = $now + $this->nextLoginPause($sourceHash, $now, $maxPause);
                    $newBlock = true;
                }
            }
            // Calls during a block update activity retention only. Neither valid
            // credentials nor more failures extend or reset its fixed cooldown.
            $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_login_protection(site_id,source_hash,window_start,last_seen,failures,blocked_until) VALUES(?,?,?,?,?,?)');
            $insert->execute([$this->siteId, $sourceHash, $window, max($now, (int) $row['last_seen']), $failures, $blockedUntil]);
            $save = $this->pdo->prepare('UPDATE ig_activity_login_protection SET window_start=?,last_seen=?,failures=?,blocked_until=? WHERE site_id=? AND source_hash=?');
            $save->execute([$window, max($now, (int) $row['last_seen']), $failures, $blockedUntil, $this->siteId, $sourceHash]);
            return ['blocked' => $blockedUntil > $now, 'new_block' => $newBlock,
                'retry_after' => max(0, $blockedUntil - $now), 'failures' => $failures];
        });
    }

    /** A restored 0.8.x archive keeps fixed protection until explicit setup. */
    public function supportsProgressiveLogin(): bool
    {
        return (int) $this->pdo->query("SELECT COUNT(*) FROM sqlite_master
            WHERE (type='table' AND name='ig_activity_login_escalation')
               OR (type='trigger' AND name='ig_activity_login_escalation_cleanup')")->fetchColumn() === 2;
    }

    /**
     * Called only for a newly reached threshold, inside the ledger transaction.
     * Each new pause within an hour of the previous one advances one step.
     * Requests during an active pause cannot extend it or increase its level.
     */
    private function nextLoginPause(string $sourceHash, int $now, int $maxPause): int
    {
        if ($maxPause === self::LOGIN_COOLDOWN || !$this->supportsProgressiveLogin()) {
            return self::LOGIN_COOLDOWN;
        }
        $query = $this->pdo->prepare('SELECT last_pause,duration FROM ig_activity_login_escalation WHERE site_id=? AND source_hash=?');
        $query->execute([$this->siteId, $sourceHash]);
        $previous = $query->fetch(PDO::FETCH_ASSOC);
        $duration = self::LOGIN_COOLDOWN;
        if ($previous && (int) $previous['last_pause'] > $now - self::LOGIN_RETENTION && (int) $previous['last_pause'] <= $now) {
            $duration = min($maxPause, (int) $previous['duration'] === self::LOGIN_COOLDOWN ? 300 : 900);
        }
        $save = $this->pdo->prepare('INSERT OR REPLACE INTO ig_activity_login_escalation(site_id,source_hash,last_pause,duration) VALUES(?,?,?,?)');
        $save->execute([$this->siteId, $sourceHash, $now, $duration]);
        return $duration;
    }

    /**
     * Capacity is not an archive fault. Reclaim one irrelevant history first,
     * then a one-off source, preserving repeated failures and fixed pauses.
     * A small reserve absorbs new identities after the ordinary list fills.
     * No counters from different identities are combined to invent a block.
     *
     * This is a bounded mitigation, not unlimited distributed-flood coverage:
     * one-off histories may be evicted, and a list full of repeated histories
     * still reports unavailable capacity rather than locking out new users.
     * Called only while holding the existing immediate write transaction.
     */
    private function makeLoginProtectionRoom(int $now): bool
    {
        $expired = $this->pdo->prepare('SELECT rowid FROM ig_activity_login_protection
            WHERE site_id=? AND blocked_until<=? AND (blocked_until>0 OR window_start<=?)
            ORDER BY last_seen LIMIT 1');
        $expired->execute([$this->siteId, $now, $now - self::LOGIN_WINDOW]);
        $id = $expired->fetchColumn();
        if ($id === false) {
            $oneOff = $this->pdo->prepare('SELECT rowid FROM ig_activity_login_protection
                WHERE site_id=? AND blocked_until=0 AND failures<=1 ORDER BY last_seen,rowid LIMIT 1');
            $oneOff->execute([$this->siteId]);
            $id = $oneOff->fetchColumn();
        }
        if ($id === false) { return false; }
        $delete = $this->pdo->prepare('DELETE FROM ig_activity_login_protection WHERE site_id=? AND rowid=?');
        $delete->execute([$this->siteId, (int) $id]);
        return $delete->rowCount() === 1;
    }

    /** Called only inside an existing write transaction; never evict active blocks. */
    private function pruneLoginProtection(int $now, int $limit): int
    {
        $delete = $this->pdo->prepare('DELETE FROM ig_activity_login_protection WHERE rowid IN (
            SELECT rowid FROM ig_activity_login_protection WHERE site_id=? AND last_seen<=? AND blocked_until<=? ORDER BY last_seen LIMIT ?)');
        foreach ([$this->siteId, $now - self::LOGIN_RETENTION, $now, $limit] as $index => $value) {
            $delete->bindValue($index + 1, $value, PDO::PARAM_INT);
        }
        $delete->execute();
        return $delete->rowCount();
    }

    /** One small transaction per request; mail/failure data is aggregated only. */
    public function appendBatch(array $events, int $now): array
    {
        self::timestamp($now);
        if (count($events) > self::MAX_BATCH) {
            throw new InvalidArgumentException('Activity batch limit exceeded.');
        }
        $valid = [];
        $dropped = 0;
        foreach ($events as $event) {
            if (!is_array($event) || array_diff(array_keys($event), ['type','at','user_id','actor_id','is_admin','fingerprint','count'])) {
                throw new InvalidArgumentException('Unsupported activity event fields.');
            }
            $type = $event['type'] ?? null;
            $at = $event['at'] ?? null;
            $user = $event['user_id'] ?? null;
            $actor = $event['actor_id'] ?? null;
            $count = $event['count'] ?? 1;
            if (!in_array($type, self::TYPES, true) || !is_int($at) || $at < 1 || $at > $now ||
                !is_int($user) || $user < 0 || !is_int($actor) || $actor < 0 ||
                !is_bool($event['is_admin'] ?? null) || !is_string($event['fingerprint'] ?? null) ||
                !preg_match('/\A[a-f0-9]{64}\z/', $event['fingerprint']) || !is_int($count) || $count < 1 || $count > 1000000) {
                throw new InvalidArgumentException('Invalid minimized activity event.');
            }
            if (in_array($type, ['mail_attempt','login_failed'], true) && ($user !== 0 || $actor !== 0 || $event['is_admin'])) {
                throw new InvalidArgumentException('Mail and failed-login counters must not identify accounts.');
            }
            if ($at < $now - 7 * self::DAY) { $dropped += $count; continue; }
            $event['count'] = $count;
            $valid[] = $event;
        }
        return $this->write(function () use ($valid, $dropped, $now): array {
            $countInsert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_counts(site_id,minute,type,count) VALUES(?,?,?,0)');
            $counts = $this->pdo->prepare('UPDATE ig_activity_counts SET count=MIN(1000000000000,count+?) WHERE site_id=? AND minute=? AND type=?');
            $raw = $this->pdo->prepare('INSERT INTO ig_activity_events(site_id,type,at,user_id,actor_id,is_admin,fingerprint,count) VALUES(?,?,?,?,?,?,?,?)');
            $accepted = 0;
            foreach ($valid as $event) {
                $minute = intdiv($event['at'], 60) * 60;
                $countInsert->execute([$this->siteId, $minute, $event['type']]);
                $counts->execute([$event['count'], $this->siteId, $minute, $event['type']]);
                if (!in_array($event['type'], ['mail_attempt','login_failed'], true)) {
                    $raw->execute([$this->siteId, $event['type'], $event['at'], $event['user_id'], $event['actor_id'], (int) $event['is_admin'], $event['fingerprint'], $event['count']]);
                }
                $accepted += $event['count'];
            }
            if ($valid) {
                $last = max(array_column($valid, 'at'));
                $last = max($last, (int) ($this->meta('last_event') ?? 0));
                $this->putMeta('last_event', $last);
                $this->putMeta('last_collection', $now);
                // A long request may flush after its event's window was analysed.
                // Only mark it dirty here: an active worker may still advance its
                // cursor, but cannot erase this independent recovery marker.
                $earliest = min(array_column($valid, 'at'));
                $cursor = $this->meta('analysis_window');
                $inflight = $this->meta('analysis_inflight_until');
                $highWater = max(is_int($cursor) ? $cursor : 0, is_int($inflight) ? $inflight : 0);
                if ($highWater > $earliest) {
                    $dirty = $this->meta('dirty_from');
                    if ($dirty !== null && (!is_int($dirty) || $dirty < 1)) {
                        throw new RuntimeException('Invalid late-activity marker.');
                    }
                    $this->putMeta('dirty_from', $dirty === null ? $earliest : min($dirty, $earliest));
                }
            }
            $removed = $this->capEvents();
            $removedCounters = $this->capRows('ig_activity_counts', self::MAX_COUNTERS, 'minute');
            $this->addStats(['recorded_total' => $accepted, 'dropped_total' => $dropped + $removed + $removedCounters,
                'pruned_events' => $removed, 'pruned_counters' => $removedCounters]);
            return ['accepted' => $accepted, 'dropped' => $dropped + $removed + $removedCounters];
        });
    }

    /**
     * Called under the worker lease. Rewinding and consuming the dirty marker
     * commit together, so a crash cannot lose a late batch's recovery position.
     * Later appends create a fresh marker even while that worker is running.
     */
    public function rewindLateAnalysis(): ?int
    {
        return $this->write(function (): ?int {
            $dirty = $this->meta('dirty_from');
            if ($dirty === null) { return null; }
            $cursor = $this->meta('analysis_window');
            if (!is_int($dirty) || $dirty < 1 || ($cursor !== null && (!is_int($cursor) || $cursor < 0 || $cursor % 300 !== 0))) {
                throw new RuntimeException('Invalid late-activity recovery position.');
            }
            // A first worker may have crashed before persisting its initial cursor.
            $rewound = $cursor === null ? intdiv($dirty, 300) * 300 : min($cursor, intdiv($dirty, 300) * 300);
            $this->putMeta('analysis_window', $rewound);
            $this->putMeta('dirty_from', null);
            return $rewound;
        });
    }

    public function recentEvents(int $since, int $limit = 100, ?int $until = null): array
    {
        self::timestamp($since, true);
        if ($until !== null) {
            self::timestamp($until, true);
            if ($until < $since) { throw new InvalidArgumentException('Invalid observation interval.'); }
        }
        $limit = max(1, min(1000, $limit));
        $query = $this->pdo->prepare('SELECT id,type,at,user_id,actor_id,is_admin,fingerprint,count FROM ig_activity_events WHERE site_id=? AND at>=?' . ($until === null ? '' : ' AND at<?') . ' ORDER BY at DESC,id DESC LIMIT ?');
        $query->bindValue(1, $this->siteId, PDO::PARAM_INT);
        $query->bindValue(2, $since, PDO::PARAM_INT);
        if ($until !== null) { $query->bindValue(3, $until, PDO::PARAM_INT); }
        $query->bindValue($until === null ? 3 : 4, $limit, PDO::PARAM_INT);
        $query->execute();
        return array_map(static function (array $row): array {
            foreach (['id','at','user_id','actor_id','count'] as $key) { $row[$key] = (int) $row[$key]; }
            $row['is_admin'] = (bool) $row['is_admin'];
            return $row;
        }, $query->fetchAll(PDO::FETCH_ASSOC));
    }

    /** Complete minute buckets in [since, until); no claim of second precision. */
    public function windowCounts(int $since, int $until): array
    {
        self::timestamp($since, true);
        self::timestamp($until, true);
        if ($until < $since) { throw new InvalidArgumentException('Invalid observation interval.'); }
        $result = array_fill_keys(self::TYPES, 0);
        $query = $this->pdo->prepare('SELECT type,SUM(count) AS total FROM ig_activity_counts WHERE site_id=? AND minute>=? AND minute<? GROUP BY type');
        $query->execute([$this->siteId, intdiv($since, 60) * 60, intdiv($until, 60) * 60]);
        foreach ($query->fetchAll(PDO::FETCH_ASSOC) as $row) {
            if (array_key_exists($row['type'], $result)) { $result[$row['type']] = (int) $row['total']; }
        }
        return $result;
    }

    /** Serialize the read/modify/write so simultaneous logins cannot erase counters. */
    public function recordTraffic(int $now, string $channel, string $token, string $country, string $network, string $previousToken = ''): ?array
    {
        return $this->write(function () use ($now, $channel, $token, $country, $network, $previousToken): ?array {
            $previous = $this->meta('login_traffic') ?? [];
            // Merge yesterday's token at UTC rollover within the same transaction.
            if ($previousToken !== '' && $token !== '' && preg_match('/\A[a-f0-9]{24}\z/', $previousToken)) {
                unset($previous['sources'][$previousToken]);
            }
            [$state, $signal] = LoginTraffic::record($previous, $now, $channel, $token, $country, $network);
            if ($signal !== null) { $state['pending'] = $signal; }
            $this->putMeta('login_traffic', $state);
            return $signal;
        });
    }

    public function acknowledgeTraffic(int $at): void
    {
        $this->write(function () use ($at): void {
            $state = $this->meta('login_traffic');
            if (($state['pending']['window_end'] ?? null) === $at) {
                unset($state['pending']);
                $this->putMeta('login_traffic', $state);
            }
        });
    }

    public function trimTraffic(int $now): void
    {
        $this->write(function () use ($now): void {
            $snapshot = $this->meta('login_traffic');
            if (!is_array($snapshot)) { return; }
            $trimmed = LoginTraffic::trim($snapshot, $now);
            if ($snapshot !== $trimmed) { $this->putMeta('login_traffic', $trimmed); }
        });
    }

    public function meta(string $key)
    {
        self::metaKey($key);
        $query = $this->pdo->prepare('SELECT value FROM ig_activity_meta WHERE site_id=? AND name=?');
        $query->execute([$this->siteId, $key]);
        $value = $query->fetchColumn();
        return $value === false ? null : json_decode($value, true, 32, JSON_THROW_ON_ERROR);
    }

    public function setMeta(string $key, $value): void
    {
        self::metaKey($key);
        $encoded = self::json($value, 65536);
        $this->write(function () use ($key, $encoded): void {
            $this->putMeta($key, json_decode($encoded, true, 32, JSON_THROW_ON_ERROR));
        });
    }

    private function putMeta(string $key, $value): void
    {
        self::metaKey($key);
        $encoded = self::json($value, 65536);
        $query = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_meta WHERE site_id=?');
        $query->execute([$this->siteId]);
        $exists = $this->pdo->prepare('SELECT 1 FROM ig_activity_meta WHERE site_id=? AND name=?');
        $exists->execute([$this->siteId, $key]);
        if ((int) $query->fetchColumn() >= 32 && $exists->fetchColumn() === false) {
            throw new RuntimeException('Activity metadata limit reached.');
        }
        $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_meta(site_id,name,value) VALUES(?,?,?)');
        $insert->execute([$this->siteId, $key, $encoded]);
        $update = $this->pdo->prepare('UPDATE ig_activity_meta SET value=? WHERE site_id=? AND name=?');
        $update->execute([$encoded, $this->siteId, $key]);
    }

    public function acquireLease(int $now, int $ttl = 60): ?string
    {
        self::timestamp($now);
        if ($ttl < 1 || $ttl > 300) { throw new InvalidArgumentException('Invalid observation lease.'); }
        return $this->write(function () use ($now, $ttl): ?string {
            $query = $this->pdo->prepare('SELECT expires FROM ig_activity_leases WHERE site_id=?');
            $query->execute([$this->siteId]);
            $expires = $query->fetchColumn();
            if ($expires !== false && (int) $expires > $now) { return null; }
            $token = bin2hex(random_bytes(16));
            $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_leases(site_id,token,expires) VALUES(?,?,?)');
            $insert->execute([$this->siteId, $token, $now + $ttl]);
            $update = $this->pdo->prepare('UPDATE ig_activity_leases SET token=?,expires=? WHERE site_id=?');
            $update->execute([$token, $now + $ttl, $this->siteId]);
            return $token;
        });
    }

    public function releaseLease(string $token): bool
    {
        $query = $this->pdo->prepare('DELETE FROM ig_activity_leases WHERE site_id=? AND token=?');
        $query->execute([$this->siteId, $token]);
        return $query->rowCount() === 1;
    }

    /** An excluded or re-observed window can never silently become trusted. */
    public function sampleWindow(int $start, array $counts, bool $eligible): void
    {
        self::timestamp($start);
        if ($start % 300 !== 0) { throw new InvalidArgumentException('Samples require aligned five-minute windows.'); }
        foreach (['login_failed','mail_attempt'] as $type) {
            if (!is_int($counts[$type] ?? null) || $counts[$type] < 0 || $counts[$type] > 1000000000000) {
                throw new InvalidArgumentException('Invalid observation sample.');
            }
        }
        $this->write(function () use ($start, $counts, $eligible): void {
            $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_samples(site_id,start,login_failed,mail_attempt,eligible) VALUES(?,?,?,?,?)');
            $insert->execute([$this->siteId, $start, $counts['login_failed'], $counts['mail_attempt'], (int) $eligible]);
            $query = $this->pdo->prepare('UPDATE ig_activity_samples SET login_failed=MAX(login_failed,CAST(? AS INTEGER)),mail_attempt=MAX(mail_attempt,CAST(? AS INTEGER)),eligible=MIN(eligible,CAST(? AS INTEGER)) WHERE site_id=? AND start=?');
            $query->execute([$counts['login_failed'], $counts['mail_attempt'], (int) $eligible, $this->siteId, $start]);
            $removed = $this->capRows('ig_activity_samples', self::MAX_SAMPLES, 'start');
            $this->addStats(['pruned_samples' => $removed]);
        });
    }

    public function baselineCandidate(int $now): array
    {
        self::timestamp($now);
        $query = $this->pdo->prepare('SELECT COUNT(*) AS samples,COUNT(DISTINCT CAST(start/86400 AS INTEGER)) AS days,MIN(start) AS first,MAX(start) AS last,MAX(login_failed) AS login_max,MAX(mail_attempt) AS mail_max FROM ig_activity_samples WHERE site_id=? AND eligible=1 AND start>=? AND start+300<=?');
        $query->execute([$this->siteId, $now - 30 * self::DAY, $now]);
        $row = $query->fetch(PDO::FETCH_ASSOC);
        $from = (int) ($row['first'] ?? 0);
        $to = (int) ($row['last'] ?? 0);
        $samples = (int) $row['samples'];
        $days = (int) $row['days'];
        $span = $to > 0 ? $to + 300 - $from : 0;
        return ['ready' => $samples >= 72 && $days >= 3 && $span >= 48 * 3600,
            'samples' => $samples, 'days' => $days, 'span_seconds' => $span,
            'from' => $from, 'to' => $to > 0 ? $to + 300 : 0,
            'login_failed_max' => (int) ($row['login_max'] ?? 0), 'mail_attempt_max' => (int) ($row['mail_max'] ?? 0)];
    }

    public function baseline(): ?array
    {
        $query = $this->pdo->prepare('SELECT value FROM ig_activity_baselines WHERE site_id=?');
        $query->execute([$this->siteId]);
        $row = $query->fetchColumn();
        return $row === false ? null : json_decode($row, true, 16, JSON_THROW_ON_ERROR);
    }

    /** Baseline changes are explicit administrator decisions, never incident closure. */
    public function saveBaseline(array $baseline): void
    {
        $keys = ['ready','samples','days','span_seconds','from','to','login_failed_max','mail_attempt_max','approved_at','approved_by'];
        if (array_diff(array_keys($baseline), $keys) || ($baseline['ready'] ?? false) !== true) {
            throw new InvalidArgumentException('Invalid reviewed baseline.');
        }
        foreach (array_diff($keys, ['ready']) as $key) {
            if (!is_int($baseline[$key] ?? null) || $baseline[$key] < 0) { throw new InvalidArgumentException('Invalid reviewed baseline value.'); }
        }
        if ($baseline['samples'] < 72 || $baseline['days'] < 3 || $baseline['span_seconds'] < 48 * 3600 ||
            $baseline['from'] < 1 || $baseline['to'] - $baseline['from'] !== $baseline['span_seconds'] ||
            $baseline['approved_at'] < $baseline['to'] || $baseline['approved_by'] < 1) {
            throw new InvalidArgumentException('The observation history is not ready for review.');
        }
        $this->write(function () use ($baseline, $keys): void {
            // A late batch may arrive after the controller checked health. Keep
            // this gate under the same writer lock as the approved reference.
            if ($this->meta('dirty_from') !== null) {
                throw new RuntimeException('Late activity must be analysed before approving a reference.');
            }
            // Keep candidate validation and replacement in the same transaction.
            $candidate = $this->baselineCandidate($baseline['approved_at']);
            foreach (array_diff($keys, ['approved_at','approved_by']) as $key) {
                if ($candidate[$key] !== $baseline[$key]) { throw new InvalidArgumentException('The baseline must match the current observation candidate.'); }
            }
            $encoded = self::json($baseline, 4096);
            $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_baselines(site_id,value) VALUES(?,?)');
            $insert->execute([$this->siteId, $encoded]);
            $query = $this->pdo->prepare('UPDATE ig_activity_baselines SET value=? WHERE site_id=?');
            $query->execute([$encoded, $this->siteId]);
        });
    }

    /** Repeated analysis is idempotent; a genuinely new occurrence reopens a closed case. */
    public function upsertIncident(array $candidate, int $now): array
    {
        self::timestamp($now);
        $keys = ['dedupe_key','kind','severity','evidence','first_seen','last_seen'];
        if (array_diff(array_keys($candidate), $keys) || !is_string($candidate['dedupe_key'] ?? null) ||
            !preg_match('/\A[a-zA-Z0-9_:.-]{1,160}\z/', $candidate['dedupe_key']) ||
            !is_string($candidate['kind'] ?? null) || !preg_match('/\A[a-z_]{1,50}\z/', $candidate['kind']) ||
            !in_array($candidate['severity'] ?? null, ['info','medium','high'], true) || !is_array($candidate['evidence'] ?? null)) {
            throw new InvalidArgumentException('Invalid observation incident.');
        }
        foreach (['first_seen','last_seen'] as $key) { self::timestamp($candidate[$key] ?? null); }
        if ($candidate['first_seen'] > $candidate['last_seen'] || $candidate['last_seen'] > $now) {
            throw new InvalidArgumentException('Invalid incident interval.');
        }
        self::evidence($candidate['evidence']);
        $encoded = self::json(self::canonical($candidate['evidence']), 8192);
        $token = self::dailyObservationToken($candidate, $encoded);
        return $this->write(function () use ($candidate, $encoded, $token, $now): array {
            $query = $this->pdo->prepare('SELECT * FROM ig_activity_incidents WHERE site_id=? AND dedupe_key=?');
            $query->execute([$this->siteId, $candidate['dedupe_key']]);
            $row = $query->fetch(PDO::FETCH_ASSOC);
            if ($row !== false) {
                if ($row['kind'] !== $candidate['kind']) {
                    throw new InvalidArgumentException('An incident key cannot change its kind.');
                }
                $unchanged = $token !== null
                    ? !$this->rememberObservation((int) $row['id'], $token)
                    : ((int) $row['last_seen'] > $candidate['last_seen'] ||
                        ((int) $row['last_seen'] === $candidate['last_seen'] && $row['evidence'] === $encoded));
                if ($unchanged) {
                    return $this->incidentRow($row) + ['new' => false, 'changed' => false];
                }
                $status = in_array($row['status'], ['resolved','expected'], true) ? 'new' : $row['status'];
                // Show the newly acquired facts, including a previously unseen
                // historical window. Keep the overall chronological interval.
                $update = $this->pdo->prepare('UPDATE ig_activity_incidents SET severity=?,evidence=?,first_seen=MIN(first_seen,CAST(? AS INTEGER)),last_seen=MAX(last_seen,CAST(? AS INTEGER)),occurrences=occurrences+1,status=?,version=version+1,updated_at=? WHERE id=? AND site_id=?');
                $update->execute([$candidate['severity'], $encoded, $candidate['first_seen'], $candidate['last_seen'], $status, $now, $row['id'], $this->siteId]);
                if ($status !== $row['status']) {
                    $this->transition((int) $row['id'], $now, 0, $row['status'], $status, (int) $row['assignee'], $row['executor'], (int) $row['version'] + 1);
                }
                return $this->findIncident((int) $row['id']) + ['new' => false, 'changed' => true];
            }
            $count = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_incidents WHERE site_id=?');
            $count->execute([$this->siteId]);
            if ((int) $count->fetchColumn() >= self::MAX_INCIDENTS) {
                // Open cases are never silently discarded to make room for another alert.
                $old = $this->pdo->prepare("DELETE FROM ig_activity_incidents WHERE id IN (SELECT id FROM ig_activity_incidents WHERE site_id=? AND status IN ('resolved','expected') ORDER BY updated_at,id LIMIT 1)");
                $old->execute([$this->siteId]);
                if ($old->rowCount() !== 1) { throw new RuntimeException('The local incident list is full.'); }
                $this->addStats(['pruned_incidents' => 1]);
            }
            $insert = $this->pdo->prepare("INSERT INTO ig_activity_incidents(site_id,dedupe_key,kind,severity,evidence,first_seen,last_seen,occurrences,status,version,updated_at) VALUES(?,?,?,?,?,?,?,1,'new',1,?)");
            $insert->execute([$this->siteId, $candidate['dedupe_key'], $candidate['kind'], $candidate['severity'], $encoded, $candidate['first_seen'], $candidate['last_seen'], $now]);
            $id = (int) $this->pdo->lastInsertId();
            if ($token !== null) { $this->rememberObservation($id, $token); }
            return $this->findIncident($id) + ['new' => true, 'changed' => true];
        });
    }

    /** Only the four daily aggregates need a history of acquired observations. */
    private static function dailyObservationToken(array $candidate, string $encoded): ?string
    {
        if (!preg_match('/\A(login_burst|mail_burst|mail_anomaly|suspicious_sequence):day:([0-9]+)\z/', $candidate['dedupe_key'], $match)) {
            return null;
        }
        $start = $candidate['evidence']['window_start'] ?? null;
        $end = $candidate['evidence']['window_end'] ?? null;
        if ($match[1] !== $candidate['kind'] || !is_int($start) || !is_int($end) ||
            $start < 0 || $end - $start !== 300 || $end % 60 !== 0 ||
            $end !== $candidate['last_seen'] || (string) intdiv(max(0, $end - 1), self::DAY) !== $match[2]) {
            throw new InvalidArgumentException('A daily case requires a matching complete observation window.');
        }
        return hash('sha256', $end . ':' . $encoded);
    }

    /** Called inside the incident transaction; capacity failure rolls everything back. */
    private function rememberObservation(int $incidentId, string $token): bool
    {
        $seen = $this->pdo->prepare('SELECT 1 FROM ig_activity_incident_observations WHERE site_id=? AND incident_id=? AND token=?');
        $seen->execute([$this->siteId, $incidentId, $token]);
        if ($seen->fetchColumn() !== false) { return false; }
        $caseCount = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_incident_observations WHERE site_id=? AND incident_id=?');
        $caseCount->execute([$this->siteId, $incidentId]);
        $siteCount = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_incident_observations WHERE site_id=?');
        $siteCount->execute([$this->siteId]);
        if ((int) $caseCount->fetchColumn() >= self::MAX_INCIDENT_OBSERVATIONS || (int) $siteCount->fetchColumn() >= self::MAX_SITE_OBSERVATIONS) {
            // Dropping a still-needed token would make polling look like a new
            // occurrence. Report incomplete analysis instead of inventing alerts.
            throw new RuntimeException('The local observation history is full.');
        }
        $insert = $this->pdo->prepare('INSERT INTO ig_activity_incident_observations(site_id,incident_id,token) VALUES(?,?,?)');
        $insert->execute([$this->siteId, $incidentId, $token]);
        return true;
    }

    public function incidents(?string $status = null, int $limit = 100): array
    {
        if ($status !== null && !in_array($status, self::STATUSES, true)) { throw new InvalidArgumentException('Invalid incident state.'); }
        $sql = 'SELECT * FROM ig_activity_incidents WHERE site_id=?' . ($status === null ? '' : ' AND status=?') . " ORDER BY CASE status WHEN 'new' THEN 0 WHEN 'planned' THEN 1 ELSE 2 END,last_seen DESC,id DESC LIMIT ?";
        $query = $this->pdo->prepare($sql);
        $query->bindValue(1, $this->siteId, PDO::PARAM_INT);
        if ($status !== null) { $query->bindValue(2, $status); }
        $query->bindValue($status === null ? 2 : 3, max(1, min(500, $limit)), PDO::PARAM_INT);
        $query->execute();
        return array_map(fn (array $row): array => $this->incidentRow($row), $query->fetchAll(PDO::FETCH_ASSOC));
    }

    public function findIncident(int $id): ?array
    {
        $query = $this->pdo->prepare('SELECT * FROM ig_activity_incidents WHERE site_id=? AND id=?');
        $query->execute([$this->siteId, $id]);
        $row = $query->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->incidentRow($row);
    }

    /** A stale browser cannot overwrite a new occurrence or another administrator's decision. */
    public function updateIncident(int $id, int $expectedVersion, string $status, int $assignee, string $executor, int $actor, int $now): bool
    {
        self::timestamp($now);
        if ($id < 1 || $expectedVersion < 1 || !in_array($status, self::STATUSES, true) || $assignee < 0 || $actor < 1 || !in_array($executor, self::EXECUTORS, true) ||
            ($status === 'planned' && ($assignee < 1 || $executor === 'unassigned'))) {
            throw new InvalidArgumentException('Invalid administrator decision.');
        }
        return $this->write(function () use ($id, $expectedVersion, $status, $assignee, $executor, $actor, $now): bool {
            $row = $this->findIncident($id);
            if ($row === null || $row['version'] !== $expectedVersion) { return false; }
            if ($row['status'] === $status && $row['assignee'] === $assignee && $row['executor'] === $executor) { return true; }
            $update = $this->pdo->prepare('UPDATE ig_activity_incidents SET status=?,assignee=?,executor=?,version=version+1,updated_at=? WHERE site_id=? AND id=? AND version=?');
            $update->execute([$status, $assignee, $executor, $now, $this->siteId, $id, $expectedVersion]);
            if ($update->rowCount() !== 1) { return false; }
            $this->transition($id, $now, $actor, $row['status'], $status, $assignee, $executor, $expectedVersion + 1);
            return true;
        });
    }

    private function incidentRow(array $row): array
    {
        foreach (['id','site_id','first_seen','last_seen','occurrences','assignee','version','updated_at'] as $key) { $row[$key] = (int) $row[$key]; }
        $row['evidence'] = json_decode($row['evidence'], true, 16, JSON_THROW_ON_ERROR);
        return $row;
    }

    private function transition(int $id, int $now, int $actor, string $previous, string $status, int $assignee, string $executor, int $version): void
    {
        $query = $this->pdo->prepare('INSERT INTO ig_activity_transitions(site_id,incident_id,at,actor_id,previous_status,status,assignee,executor,version) VALUES(?,?,?,?,?,?,?,?,?)');
        $query->execute([$this->siteId, $id, $now, $actor, $previous, $status, $assignee, $executor, $version]);
        $this->addStats(['pruned_transitions' => $this->capRows('ig_activity_transitions', self::MAX_TRANSITIONS, 'at,id')]);
    }

    public function incidentHistory(int $id, int $limit = 10): array
    {
        if ($this->findIncident($id) === null) { return []; }
        $query = $this->pdo->prepare('SELECT previous_status AS from_status,status AS to_status,actor_id AS actor,at,assignee,executor,version FROM ig_activity_transitions WHERE site_id=? AND incident_id=? ORDER BY at DESC,id DESC LIMIT ?');
        $query->bindValue(1, $this->siteId, PDO::PARAM_INT);
        $query->bindValue(2, $id, PDO::PARAM_INT);
        $query->bindValue(3, max(1, min(100, $limit)), PDO::PARAM_INT);
        $query->execute();
        return array_map(static function (array $row): array {
            foreach (['actor','at','assignee','version'] as $key) { $row[$key] = (int) $row[$key]; }
            return $row;
        }, $query->fetchAll(PDO::FETCH_ASSOC));
    }

    /** Privacy export reveals only the requested account's own participation. */
    public function accountEvents(int $userId, int $page = 1): array
    {
        if ($userId < 1 || $page < 1) { throw new InvalidArgumentException('Invalid account export.'); }
        $query = $this->pdo->prepare('SELECT id,type,at,user_id,actor_id FROM ig_activity_events WHERE site_id=? AND (user_id=? OR actor_id=?) ORDER BY id LIMIT ? OFFSET ?');
        foreach ([$this->siteId, $userId, $userId, self::PAGE_SIZE + 1, ($page - 1) * self::PAGE_SIZE] as $index => $value) { $query->bindValue($index + 1, $value, PDO::PARAM_INT); }
        $query->execute();
        $rows = $query->fetchAll(PDO::FETCH_ASSOC);
        $done = count($rows) <= self::PAGE_SIZE;
        $items = array_map(static fn (array $row): array => ['id' => (int) $row['id'], 'type' => $row['type'], 'at' => (int) $row['at'],
            'participation' => (int) $row['user_id'] === $userId ? ((int) $row['actor_id'] === $userId ? 'both' : 'subject') : 'actor'], array_slice($rows, 0, self::PAGE_SIZE));
        return ['items' => $items, 'done' => $done];
    }

    public function accountTransitions(int $userId, int $page = 1): array
    {
        if ($userId < 1 || $page < 1) { throw new InvalidArgumentException('Invalid account export.'); }
        $query = $this->pdo->prepare('SELECT id,incident_id,at,actor_id,assignee,previous_status,status FROM ig_activity_transitions WHERE site_id=? AND (actor_id=? OR assignee=?) ORDER BY id LIMIT ? OFFSET ?');
        foreach ([$this->siteId, $userId, $userId, self::PAGE_SIZE + 1, ($page - 1) * self::PAGE_SIZE] as $index => $value) { $query->bindValue($index + 1, $value, PDO::PARAM_INT); }
        $query->execute();
        $rows = $query->fetchAll(PDO::FETCH_ASSOC);
        $done = count($rows) <= self::PAGE_SIZE;
        $items = array_map(static fn (array $row): array => ['id' => (int) $row['id'], 'incident_id' => (int) $row['incident_id'], 'at' => (int) $row['at'],
            'previous_status' => $row['previous_status'], 'status' => $row['status'],
            'participation' => (int) $row['actor_id'] === $userId ? ((int) $row['assignee'] === $userId ? 'both' : 'actor') : 'assignee'], array_slice($rows, 0, self::PAGE_SIZE));
        return ['items' => $items, 'done' => $done];
    }

    /** Retention touches activity tables only, never WXR decisions or export history. */
    public function cleanup(int $now): array
    {
        self::timestamp($now);
        return $this->write(function () use ($now): array {
            $removed = [];
            foreach ([['ig_activity_events','at',$now-7*self::DAY,'pruned_events'], ['ig_activity_counts','minute',$now-30*self::DAY,'pruned_counters'],
                ['ig_activity_samples','start',$now-30*self::DAY,'pruned_samples'], ['ig_activity_transitions','at',$now-90*self::DAY,'pruned_transitions']] as [$table,$column,$cutoff,$key]) {
                $query = $this->pdo->prepare("DELETE FROM $table WHERE rowid IN (SELECT rowid FROM $table WHERE site_id=? AND $column<? ORDER BY $column LIMIT 1000)");
                $query->execute([$this->siteId, $cutoff]);
                $removed[$key] = $query->rowCount();
            }
            $query = $this->pdo->prepare("DELETE FROM ig_activity_incidents WHERE id IN (SELECT id FROM ig_activity_incidents WHERE site_id=? AND status IN ('resolved','expected') AND updated_at<? ORDER BY updated_at LIMIT 1000)");
            $query->execute([$this->siteId, $now - 90 * self::DAY]);
            $removed['pruned_incidents'] = $query->rowCount();
            $this->addStats($removed);
            $removed['pruned_login_sources'] = $this->pruneLoginProtection($now, 1000);
            return $removed;
        });
    }

    public function stats(): array
    {
        $query = $this->pdo->prepare('SELECT * FROM ig_activity_stats WHERE site_id=?');
        $query->execute([$this->siteId]);
        $row = $query->fetch(PDO::FETCH_ASSOC) ?: ['recorded_total' => 0, 'dropped_total' => 0, 'pruned_events' => 0, 'pruned_counters' => 0, 'pruned_incidents' => 0, 'pruned_transitions' => 0, 'pruned_samples' => 0];
        unset($row['site_id']);
        $result = array_map('intval', $row);
        foreach (['events','counts','samples','incidents','transitions','incident_observations','login_protection'] as $table) {
            $query = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_' . $table . ' WHERE site_id=?');
            $query->execute([$this->siteId]);
            $result[$table . '_count'] = (int) $query->fetchColumn();
        }
        return $result;
    }

    private function capEvents(): int
    {
        $query = $this->pdo->prepare('SELECT COUNT(*) FROM ig_activity_events WHERE site_id=?');
        $query->execute([$this->siteId]);
        $excess = max(0, (int) $query->fetchColumn() - self::MAX_EVENTS);
        if ($excess === 0) { return 0; }
        // Prefer preserving changes of privilege over repeated successful logins.
        $delete = $this->pdo->prepare("DELETE FROM ig_activity_events WHERE id IN (SELECT id FROM ig_activity_events WHERE site_id=? ORDER BY CASE WHEN type='login_success' THEN 0 ELSE 1 END,at,id LIMIT ?)");
        $delete->bindValue(1, $this->siteId, PDO::PARAM_INT);
        $delete->bindValue(2, $excess, PDO::PARAM_INT);
        $delete->execute();
        return $delete->rowCount();
    }

    private function capRows(string $table, int $limit, string $order): int
    {
        $query = $this->pdo->prepare("SELECT COUNT(*) FROM $table WHERE site_id=?");
        $query->execute([$this->siteId]);
        $excess = max(0, (int) $query->fetchColumn() - $limit);
        if ($excess === 0) { return 0; }
        $delete = $this->pdo->prepare("DELETE FROM $table WHERE rowid IN (SELECT rowid FROM $table WHERE site_id=? ORDER BY $order LIMIT ?)");
        $delete->bindValue(1, $this->siteId, PDO::PARAM_INT);
        $delete->bindValue(2, $excess, PDO::PARAM_INT);
        $delete->execute();
        return $delete->rowCount();
    }

    private function addStats(array $values): void
    {
        $allowed = ['recorded_total','dropped_total','pruned_events','pruned_counters','pruned_incidents','pruned_transitions','pruned_samples'];
        $insert = $this->pdo->prepare('INSERT OR IGNORE INTO ig_activity_stats(site_id) VALUES(?)');
        $insert->execute([$this->siteId]);
        foreach ($values as $key => $value) {
            if (!in_array($key, $allowed, true) || !is_int($value) || $value < 0) { throw new InvalidArgumentException('Invalid activity statistics.'); }
            if ($value === 0) { continue; }
            $update = $this->pdo->prepare("UPDATE ig_activity_stats SET $key=MIN(1000000000000,$key+?) WHERE site_id=?");
            $update->execute([$value, $this->siteId]);
        }
    }

    private static function timestamp($value, bool $allowZero = false): void
    {
        if (!is_int($value) || $value < ($allowZero ? 0 : 1)) { throw new InvalidArgumentException('Invalid observation timestamp.'); }
    }

    private static function metaKey(string $key): void
    {
        if (!preg_match('/\A[a-z_]{1,50}\z/', $key)) { throw new InvalidArgumentException('Invalid activity metadata name.'); }
    }

    private static function json($value, int $limit): string
    {
        $encoded = json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE, 32);
        if (strlen($encoded) > $limit) { throw new InvalidArgumentException('Activity metadata exceeds its size limit.'); }
        return $encoded;
    }

    private static function evidence($value, int $depth = 0): void
    {
        if ($depth > 4) { throw new InvalidArgumentException('Incident evidence is too deeply nested.'); }
        if (is_array($value)) {
            if (count($value) > (self::isList($value) ? 100 : 64)) { throw new InvalidArgumentException('Incident evidence is too large.'); }
            foreach ($value as $key => $child) {
                if (!is_int($key) && (!is_string($key) || !preg_match('/\A[a-z0-9_]{1,64}\z/', $key))) { throw new InvalidArgumentException('Invalid evidence field.'); }
                self::evidence($child, $depth + 1);
            }
            return;
        }
        if (is_string($value) && preg_match('/\A[a-zA-Z0-9_:.-]{0,160}\z/', $value)) { return; }
        if (is_int($value) || is_bool($value) || $value === null) { return; }
        throw new InvalidArgumentException('Evidence must contain minimized numbers and enumerated values.');
    }

    private static function canonical($value)
    {
        if (!is_array($value)) { return $value; }
        if (!self::isList($value)) { ksort($value); }
        return array_map(static fn ($item) => self::canonical($item), $value);
    }

    /** Equivalent list-key check without requiring PHP 8.1 or global polyfills. */
    private static function isList(array $value): bool
    {
        $next = 0;
        foreach ($value as $key => $unused) {
            if ($key !== $next++) { return false; }
        }
        return true;
    }
}

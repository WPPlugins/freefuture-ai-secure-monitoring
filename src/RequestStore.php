<?php
declare(strict_types=1);

namespace IGuardian;

use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

final class RequestStore
{
    private const APPLICATION_ID = 0x49475541; // IGUA
    private const VALIDITY_SECONDS = 86400;
    private const NOTIFICATION_LEASE_SECONDS = 60;
    private const MAX_DESTINATIONS = 20;
    private const WINDOW_SECONDS = 300;
    private PDO $pdo;

    public static function open(string $path): self
    {
        if ($path === '' || strpos($path, "\0") !== false ||
            ($path[0] !== '/' && !preg_match('~^[A-Za-z]:[/\\\\]~', $path))) {
            throw new InvalidArgumentException('Serve un percorso assoluto al database SQLite.');
        }
        $directory = realpath(dirname($path));
        if ($directory === false || !is_dir($directory)) {
            throw new RuntimeException('Creare prima la directory privata del database.');
        }
        $path = $directory . DIRECTORY_SEPARATOR . basename($path);
        // WordPress slashes server values after loading plugins. Preserve the native
        // candidate too: its helper may exist before magic quotes, or outside WordPress.
        $documentRoot = $_SERVER['DOCUMENT_ROOT'] ?? ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Both native and WordPress-unslashed candidates are type/NUL checked and canonicalized below.
        $roots = [$documentRoot];
        if (is_string($documentRoot) && function_exists('wp_unslash')) {
            $roots[] = \wp_unslash($documentRoot);
        }
        foreach ($roots as $root) {
            $webRoot = !is_string($root) || $root === '' || strpos($root, "\0") !== false ? false : realpath($root);
            if ($webRoot !== false && strpos($path, rtrim($webRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) === 0) {
                throw new RuntimeException('Il database deve essere fuori dalla directory pubblica del sito.');
            }
        }
        if (!file_exists($path) && !is_link($path)) {
            $mask = umask(0077);
            try {
                // Exclusive creation also prevents truncation when two processes start together.
                $handle = @fopen($path, 'xb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Exclusive local creation is needed to prevent truncation across simultaneous PHP workers.
                if ($handle !== false) {
                    try {
                        if (DIRECTORY_SEPARATOR === '/' && !chmod($path, 0600)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Set private OS file permissions before SQLite opens the file.
                            throw new RuntimeException('Impossibile proteggere il nuovo database.');
                        }
                    } finally {
                        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the exclusively created local file descriptor.
                    }
                }
            } finally {
                umask($mask);
            }
        }
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path)) {
            throw new RuntimeException('Il database deve essere un file regolare, senza collegamenti simbolici.');
        }
        $permissions = fileperms($path);
        if (DIRECTORY_SEPARATOR === '/' && ($permissions === false || ($permissions & 0077) !== 0)) {
            throw new RuntimeException('Il file del database richiede permessi privati (0600).');
        }
        return new self(new PDO('sqlite:' . $path));
    }

    public function __construct(PDO $pdo)
    {
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'sqlite') {
            throw new InvalidArgumentException('È richiesto il driver PDO SQLite.');
        }
        $this->pdo = $pdo;
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->exec('PRAGMA busy_timeout = 5000');
        // Opening an installed store is read-only. Do not compete with a writer
        // merely to inspect the audit; installation/migration still serializes below.
        if ((int) $pdo->query('PRAGMA application_id')->fetchColumn() === self::APPLICATION_ID &&
            (int) $pdo->query('PRAGMA user_version')->fetchColumn() === 3) {
            return;
        }
        $this->write(function () use ($pdo) {
            // Another worker may have installed the schema while this one waited.
            $application = (int) $pdo->query('PRAGMA application_id')->fetchColumn();
            $version = (int) $pdo->query('PRAGMA user_version')->fetchColumn();
            if ($application === self::APPLICATION_ID && $version === 3) {
                return;
            }
            if ($application === self::APPLICATION_ID && in_array($version, [1, 2], true)) {
                if ($version === 1) {
                    $this->installWindowSchema();
                }
                $this->installActiveRequestConstraints();
                return;
            }
            $objects = (int) $pdo->query("SELECT COUNT(*) FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'")->fetchColumn();
            if ($application !== 0 || $version !== 0 || $objects !== 0) {
                throw new RuntimeException('Database estraneo o versione dello schema non supportata.');
            }
            $pdo->exec("CREATE TABLE requests (
                id TEXT PRIMARY KEY NOT NULL,
                actor TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','blocked','consumed','expired')),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                decided_by TEXT,
                decision TEXT,
                decided_at TEXT,
                consumed_at TEXT,
                notification_claimed_until TEXT,
                notified_at TEXT
            )");
            $pdo->exec('CREATE INDEX recent_requests ON requests(created_at)');
            $pdo->exec("CREATE TABLE profiles (
                profile_key TEXT PRIMARY KEY NOT NULL,
                observation_count INTEGER NOT NULL,
                max_quantity INTEGER NOT NULL,
                destinations TEXT NOT NULL
            )");
            $pdo->exec('PRAGMA application_id = ' . self::APPLICATION_ID);
            $this->installWindowSchema();
            $this->installActiveRequestConstraints();
        });
    }

    /** Keep database-level active uniqueness without SQLite 3.8 partial indexes. */
    private function installActiveRequestConstraints(): void
    {
        // Installation and migration hold BEGIN IMMEDIATE: no worker can write
        // between replacing the old index and installing the equivalent checks.
        $this->pdo->exec('DROP INDEX IF EXISTS active_request');
        $this->pdo->exec('CREATE INDEX active_request ON requests(actor, fingerprint, status)');
        $this->pdo->exec('DROP TRIGGER IF EXISTS active_request_insert');
        $this->pdo->exec('DROP TRIGGER IF EXISTS active_request_update');
        $this->pdo->exec("CREATE TRIGGER active_request_insert BEFORE INSERT ON requests
            WHEN NEW.status IN ('pending','approved','denied','blocked')
            BEGIN
                SELECT RAISE(ABORT, 'Duplicate active request') WHERE EXISTS (
                    SELECT 1 FROM requests WHERE actor = NEW.actor AND fingerprint = NEW.fingerprint
                        AND status IN ('pending','approved','denied','blocked')
                );
            END");
        $this->pdo->exec("CREATE TRIGGER active_request_update BEFORE UPDATE OF actor, fingerprint, status ON requests
            WHEN NEW.status IN ('pending','approved','denied','blocked')
            BEGIN
                SELECT RAISE(ABORT, 'Duplicate active request') WHERE EXISTS (
                    SELECT 1 FROM requests WHERE actor = NEW.actor AND fingerprint = NEW.fingerprint
                        AND id <> OLD.id AND status IN ('pending','approved','denied','blocked')
                );
            END");
        $this->pdo->exec('PRAGMA user_version = 3');
    }

    private function installWindowSchema(): void
    {
        $this->pdo->exec('CREATE TABLE window_usage (
            key_digest TEXT NOT NULL,
            second INTEGER NOT NULL,
            units INTEGER NOT NULL,
            PRIMARY KEY (key_digest, second)
        )');
        $this->pdo->exec('CREATE INDEX window_expiry ON window_usage(second)');
        $this->pdo->exec('PRAGMA user_version = 2');
    }

    // BEGIN IMMEDIATE serializes the lookup and mutation as one operation across processes.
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

    public function request(string $actor, string $fingerprint, string $reason, bool $blocked = false): array
    {
        if (trim($actor) === '' || trim($fingerprint) === '' || trim($reason) === '') {
            throw new InvalidArgumentException('Identità, impronta e motivo sono obbligatori.');
        }
        return $this->write(function () use ($actor, $fingerprint, $reason, $blocked) {
            $time = time();
            $now = gmdate('Y-m-d\TH:i:s\Z', $time);
            $release = $this->pdo->prepare("UPDATE requests SET status = 'expired'
                WHERE actor = ? AND fingerprint = ? AND expires_at <= ?
                    AND status IN ('pending','approved','denied','blocked')");
            $release->execute([$actor, $fingerprint, $now]);
            $row = $this->activeAt($actor, $fingerprint, $now);
            if ($row !== null && (!$blocked || $row['status'] === 'blocked')) {
                $row['new'] = false;
                return $row;
            }
            if ($row !== null) {
                $retire = $this->pdo->prepare("UPDATE requests SET status = 'expired' WHERE id = ?");
                $retire->execute([$row['id']]);
            }
            $id = bin2hex(random_bytes(16));
            $expires = gmdate('Y-m-d\TH:i:s\Z', $time + self::VALIDITY_SECONDS);
            $insert = $this->pdo->prepare("INSERT INTO requests
                (id, actor, fingerprint, reason, status, created_at, expires_at, decision)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
            $insert->execute([$id, $actor, $fingerprint, $reason, $blocked ? 'blocked' : 'pending',
                $now, $expires, $blocked ? 'blocked' : null]);
            $row = $this->find($id);
            $row['new'] = true;
            return $row;
        });
    }

    public function activeRequest(string $actor, string $fingerprint): ?array
    {
        return $this->activeAt($actor, $fingerprint, gmdate('Y-m-d\TH:i:s\Z'));
    }

    private function activeAt(string $actor, string $fingerprint, string $now): ?array
    {
        $select = $this->pdo->prepare("SELECT * FROM requests WHERE actor = ? AND fingerprint = ?
            AND status IN ('pending','approved','denied','blocked') AND expires_at > ?");
        $select->execute([$actor, $fingerprint, $now]);
        $row = $select->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    /** Self-approval requires a trusted adapter's fresh identity verification. */
    public function decide(string $id, string $reviewer, string $decision, bool $verifiedSelfApproval = false): bool
    {
        if (trim($reviewer) === '' || !in_array($decision, ['approved', 'denied'], true)) {
            return false;
        }
        $now = gmdate('Y-m-d\TH:i:s\Z');
        // Cancelling one's own request releases no data and needs no approval exception.
        $allowSelf = $verifiedSelfApproval || $decision === 'denied';
        $update = $this->pdo->prepare("UPDATE requests SET status = ?, decision = ?, decided_by = ?, decided_at = ?
            WHERE id = ? AND (actor <> ? OR CAST(? AS INTEGER) = 1) AND status = 'pending' AND expires_at > ?");
        $update->execute([$decision, $decision, $reviewer, $now, $id, $reviewer, $allowSelf ? 1 : 0, $now]);
        return $update->rowCount() === 1;
    }

    public function consume(string $id, string $actor, string $fingerprint, ?string $windowKey = null, int $quantity = 0): bool
    {
        if ($windowKey === '' || $quantity < 0) {
            throw new InvalidArgumentException('Chiave o quantità della finestra non valide.');
        }
        return $this->write(function () use ($id, $actor, $fingerprint, $windowKey, $quantity) {
            $second = time();
            $now = gmdate('Y-m-d\TH:i:s\Z', $second);
            $update = $this->pdo->prepare("UPDATE requests SET status = 'consumed', consumed_at = ?
                WHERE id = ? AND actor = ? AND fingerprint = ? AND status = 'approved' AND expires_at > ?");
            $update->execute([$now, $id, $actor, $fingerprint, $now]);
            if ($update->rowCount() !== 1) {
                return false;
            }
            if ($windowKey !== null) {
                $this->addWindowUsage($windowKey, $quantity, null, $second);
            }
            return true;
        });
    }

    public function claimNotification(string $id): bool
    {
        $time = time();
        $now = gmdate('Y-m-d\TH:i:s\Z', $time);
        $until = gmdate('Y-m-d\TH:i:s\Z', $time + self::NOTIFICATION_LEASE_SECONDS);
        $claim = $this->pdo->prepare("UPDATE requests SET notification_claimed_until = ?
            WHERE id = ? AND status IN ('pending','blocked') AND expires_at > ? AND notified_at IS NULL
                AND (notification_claimed_until IS NULL OR notification_claimed_until <= ?)");
        $claim->execute([$until, $id, $now, $now]);
        return $claim->rowCount() === 1;
    }

    public function markNotified(string $id): void
    {
        $mark = $this->pdo->prepare('UPDATE requests SET notified_at = ?, notification_claimed_until = NULL
            WHERE id = ? AND notification_claimed_until IS NOT NULL AND notified_at IS NULL');
        $mark->execute([gmdate('Y-m-d\TH:i:s\Z'), $id]);
    }

    public function pendingNotificationIds(): array
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $due = $this->pdo->prepare("SELECT id FROM requests WHERE status IN ('pending','blocked') AND expires_at > ?
            AND notified_at IS NULL AND (notification_claimed_until IS NULL OR notification_claimed_until <= ?)
            ORDER BY created_at, rowid LIMIT 100");
        $due->execute([$now, $now]);
        return $due->fetchAll(PDO::FETCH_COLUMN);
    }

    private function withEffectiveStatus(array $row): array
    {
        if (in_array($row['status'], ['pending', 'approved', 'denied', 'blocked'], true) &&
            $row['expires_at'] <= gmdate('Y-m-d\TH:i:s\Z')) {
            $row['status'] = 'expired';
        }
        return $row;
    }

    public function find(string $id): ?array
    {
        $select = $this->pdo->prepare('SELECT * FROM requests WHERE id = ?');
        $select->execute([$id]);
        $row = $select->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->withEffectiveStatus($row);
    }

    public function recent(): array
    {
        $rows = $this->pdo->query('SELECT * FROM requests ORDER BY created_at DESC, rowid DESC LIMIT 100');
        return array_map([$this, 'withEffectiveStatus'], $rows->fetchAll(PDO::FETCH_ASSOC));
    }

    /** Return only this account's audit entries, in stable order for WordPress privacy exports. */
    public function auditForAccount(string $actor, int $page): array
    {
        if ($actor === '' || $page < 1 || $page > intdiv(PHP_INT_MAX, 50)) {
            throw new InvalidArgumentException('Account o pagina non validi.');
        }
        $query = $this->pdo->prepare('SELECT id, actor, decided_by, status, created_at, expires_at, decided_at, consumed_at
            FROM requests WHERE actor = :actor OR decided_by = :actor ORDER BY rowid LIMIT 50 OFFSET :offset');
        $query->bindValue(':actor', $actor, PDO::PARAM_STR);
        $query->bindValue(':offset', ($page - 1) * 50, PDO::PARAM_INT);
        $query->execute();
        return array_map([$this, 'withEffectiveStatus'], $query->fetchAll(PDO::FETCH_ASSOC));
    }

    public function reserveWindow(string $key, int $quantity, int $limit): array
    {
        if ($key === '' || $quantity < 0 || $limit < 0) {
            throw new InvalidArgumentException('Chiave, quantità o limite della finestra non validi.');
        }
        return $this->write(fn () => $this->addWindowUsage($key, $quantity, $limit, time()));
    }

    // Called inside the same write transaction as the normal reservation or approved grant.
    private function addWindowUsage(string $key, int $quantity, ?int $limit, int $second): array
    {
        $digest = hash('sha256', $key);
        $purge = $this->pdo->prepare('DELETE FROM window_usage WHERE second <= ?');
        $purge->execute([$second - self::WINDOW_SECONDS]);
        $select = $this->pdo->prepare('SELECT COALESCE(SUM(units), 0) FROM window_usage WHERE key_digest = ?');
        $select->execute([$digest]);
        $previous = (int) $select->fetchColumn();
        if ($limit !== null && $quantity > $limit - $previous) {
            return ['allowed' => false, 'previous' => $previous];
        }
        if ($quantity > PHP_INT_MAX - $previous) {
            throw new RuntimeException('Quantità cumulativa non rappresentabile.');
        }
        if ($quantity > 0) {
            $insert = $this->pdo->prepare('INSERT OR IGNORE INTO window_usage (key_digest, second, units) VALUES (?, ?, 0)');
            $insert->execute([$digest, $second]);
            $add = $this->pdo->prepare('UPDATE window_usage SET units = units + ? WHERE key_digest = ? AND second = ?');
            $add->execute([$quantity, $digest, $second]);
        }
        return ['allowed' => true, 'previous' => $previous];
    }

    public function profile(string $profileKey): array
    {
        $select = $this->pdo->prepare('SELECT observation_count, max_quantity, destinations FROM profiles WHERE profile_key = ?');
        $select->execute([$profileKey]);
        $row = $select->fetch(PDO::FETCH_ASSOC);
        if ($row === false) {
            return ['count' => 0, 'max_quantity' => 0, 'known_destinations' => []];
        }
        return [
            'count' => (int) $row['observation_count'],
            'max_quantity' => (int) $row['max_quantity'],
            'known_destinations' => json_decode($row['destinations'], true, 512, JSON_THROW_ON_ERROR),
        ];
    }

    public function observe(string $profileKey, int $quantity, string $destination): void
    {
        if ($profileKey === '' || $quantity < 0) {
            throw new InvalidArgumentException('Profilo o quantità non validi.');
        }
        $this->write(function () use ($profileKey, $quantity, $destination) {
            $profile = $this->profile($profileKey);
            $destinations = $profile['known_destinations'];
            if ($destination !== '') {
                // Keep the most recent distinct destination digests, never the labels.
                $destinations = array_values(array_diff($destinations, [$destination]));
                $destinations[] = $destination;
                $destinations = array_slice($destinations, -self::MAX_DESTINATIONS);
            }
            $insert = $this->pdo->prepare("INSERT OR IGNORE INTO profiles
                (profile_key, observation_count, max_quantity, destinations) VALUES (?, 0, 0, '[]')");
            $insert->execute([$profileKey]);
            $save = $this->pdo->prepare('UPDATE profiles
                SET observation_count = ?, max_quantity = ?, destinations = ? WHERE profile_key = ?');
            $save->execute([
                $profile['count'] + 1, max($quantity, $profile['max_quantity']),
                json_encode($destinations, JSON_THROW_ON_ERROR), $profileKey,
            ]);
        });
    }
}

<?php
declare(strict_types=1);

namespace IGuardian;

use Closure;
use InvalidArgumentException;
use Throwable;

final class Guardian
{
    private const MIN_OBSERVATIONS = 5;
    private const VOLUME_MULTIPLIER = 4;
    private Closure $notifier;
    private RequestStore $store;

    public function __construct(RequestStore $store, callable $notifier)
    {
        $this->store = $store;
        $this->notifier = Closure::fromCallable($notifier);
    }

    /**
     * The caller derives the event from the authenticated operation on the server.
     * Only an allow result authorizes the caller to perform that exact operation.
     */
    public function check(string $actor, array $event, ?string $approvalId = null): array
    {
        $actor = $this->label($actor, 'actor');
        $action = $this->label($event['action'] ?? null, 'action');
        $role = $this->label($event['role'] ?? null, 'role');
        $resource = $this->label($event['resource'] ?? null, 'resource');
        $destination = $this->label($event['destination'] ?? null, 'destination');
        $quantity = $event['quantity'] ?? null;
        $context = $event['context'] ?? '';
        $policy = $event['policy'] ?? 'observe';
        $windowLimit = $event['limit_5m'] ?? null;
        if ($windowLimit !== null && (!is_int($windowLimit) || $windowLimit < 1)) {
            throw new InvalidArgumentException('Il limite su cinque minuti deve essere un intero positivo.');
        }
        if (!is_int($quantity) || $quantity < 0 || !is_string($context) || strlen($context) > 512
            || !in_array($policy, ['observe', 'review', 'block'], true)) {
            throw new InvalidArgumentException('Quantità, contesto o regola di FreeFuture AI Secure Monitoring non validi.');
        }

        $fingerprint = $this->digest([$actor, $action, $role, $resource, $destination, $quantity, $context, $policy, $windowLimit]);
        $summary = "$action su $resource, ruolo $role, quantità $quantity, destinazione $destination.";

        if ($policy === 'block') {
            return $this->hold($actor, $fingerprint, "$summary Operazione vietata dalla regola del sito.", true);
        }
        $windowKey = $windowLimit === null ? null : $this->digest([$actor, $action, $resource]);
        if ($approvalId !== null) {
            return $this->resume($approvalId, $actor, $fingerprint, $windowKey, $quantity);
        }

        $active = $this->store->activeRequest($actor, $fingerprint);
        if ($active !== null) {
            return $this->pendingResult($active);
        }

        $profileKey = $this->digest([$role, $action, $resource]);
        $destinationKey = $this->digest([$destination]);
        $reason = $policy === 'review'
            ? 'Il sito richiede la decisione del responsabile per questa operazione.'
            : $this->unusual($profileKey, $quantity, $destinationKey);
        if ($reason === null && $windowLimit !== null) {
            $window = $this->store->reserveWindow($windowKey, $quantity, $windowLimit);
            if (!$window['allowed']) {
                $reason = "Negli ultimi cinque minuti questo account ha già richiesto "
                    . $window['previous'] . " unità. Il limite configurato è $windowLimit.";
            }
        }
        if ($reason !== null) {
            if ($context === '') {
                return $this->hold($actor, $fingerprint, "$summary $reason Manca il riferimento all’operazione esatta per autorizzarla.", true);
            }
            return $this->hold($actor, $fingerprint, "$summary $reason");
        }

        // Only ordinary authorized attempts train the baseline. One-time exceptions never do.
        $this->store->observe($profileKey, $quantity, $destinationKey);
        return $this->result('allow', 'Operazione consentita.');
    }

    private function unusual(string $profileKey, int $quantity, string $destinationKey): ?string
    {
        $profile = $this->store->profile($profileKey);
        if ($profile['count'] < self::MIN_OBSERVATIONS) {
            return null;
        }
        $signals = [];
        $usualMax = $profile['max_quantity'];
        if ($quantity > self::VOLUME_MULTIPLIER * max(1, $usualMax)) {
            $signals[] = "Il massimo osservato per questo ruolo era $usualMax.";
        }
        if (!in_array($destinationKey, $profile['known_destinations'], true)) {
            $signals[] = 'La destinazione non compare tra quelle osservate per questo ruolo.';
        }
        return $signals === [] ? null : implode(' ', $signals);
    }

    private function hold(string $actor, string $fingerprint, string $reason, bool $blocked = false): array
    {
        $request = $this->store->request($actor, $fingerprint, $reason, $blocked);
        return $this->pendingResult($request);
    }

    private function pendingResult(array $request): array
    {
        if ($request['status'] === 'denied') {
            return $this->result('deny', 'Il responsabile ha rifiutato questa operazione.', $request['id']);
        }
        $this->notify($request);
        return $this->result($request['status'] === 'blocked' ? 'deny' : 'hold', $request['reason'], $request['id']);
    }

    private function resume(string $id, string $actor, string $fingerprint, ?string $windowKey, int $quantity): array
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $id) !== 1) {
            return $this->result('deny', 'Autorizzazione non valida per questa operazione.');
        }
        $row = $this->store->find($id);
        if (!$row || $row['actor'] !== $actor || !hash_equals($row['fingerprint'], $fingerprint)) {
            return $this->result('deny', 'Autorizzazione non valida per questa operazione.');
        }
        if ($row['status'] === 'pending') {
            $this->notify($row);
            return $this->result('hold', $row['reason'], $id);
        }
        if ($this->store->consume($id, $actor, $fingerprint, $windowKey, $quantity)) {
            return $this->result('allow', 'Il responsabile ha autorizzato questa singola operazione.', $id);
        }
        return $this->result('deny', 'La richiesta è chiusa, scaduta o già utilizzata.', $id);
    }

    private function notify(array $request): bool
    {
        $id = $request['id'];
        if (!$this->store->claimNotification($id)) {
            return false;
        }
        try {
            ($this->notifier)($request);
        } catch (Throwable $error) {
            // The reason and request remain available locally if the channel is offline.
            return false;
        }
        $this->store->markNotified($id);
        return true;
    }

    public function retryNotification(string $id): bool
    {
        $request = $this->store->find($id);
        return $request !== null && $this->notify($request);
    }

    public function retryNotifications(): int
    {
        $sent = 0;
        foreach ($this->store->pendingNotificationIds() as $id) {
            if ($this->retryNotification($id)) {
                $sent++;
            }
        }
        return $sent;
    }

    private function label($value, string $name): string
    {
        if (!is_string($value) || trim($value) === '' || strlen($value) > 160 || preg_match('/[[:cntrl:]]/', $value)) {
            throw new InvalidArgumentException("Campo FreeFuture AI Secure Monitoring non valido: $name."); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- $name is a constant field label from check(), never the submitted value.
        }
        return $value;
    }

    private function digest(array $values): string
    {
        return hash('sha256', json_encode($values, JSON_THROW_ON_ERROR));
    }

    private function result(string $status, string $reason, ?string $id = null): array
    {
        return ['status' => $status, 'reason' => $reason, 'request_id' => $id];
    }
}

<?php
declare(strict_types=1);

namespace IGuardian;

use InvalidArgumentException;

/** Closed, bounded vocabulary for remote analysis. No raw log text leaves the site. */
final class AiReportPayload
{
    public const MAX_BYTES = 49152;
    private const TYPES = ['login_success','login_failed','mail_attempt','user_registered','privileges_changed'];
    private const CASES = ['initial_review','new_admin','privileges_changed','login_burst','mail_burst','mail_anomaly','suspicious_sequence','admin_inventory_changed','unsafe_registration','https_missing'];
    private const REASONS = ['schedule_missing','analysis_delayed','analysis_backlog','snapshot_incomplete','collection_error','collection_gap','storage_unavailable','history_short','history_unknown','retention_limited'];
    private const BASELINE = ['approved_at','samples','days','span_seconds','from','to','login_failed_max','mail_attempt_max'];
    private const METRIC_INTS = ['count','login_success','login_failed','mail_attempt','user_registered','privileges_changed','threshold','baseline_mail_max','baseline_samples','occurrences','added_admins','removed_admins','changed_admins','admin_count','related_login_at','related_admin_at','window_start','window_end','snapshot_at','baseline_approved_at'];
    private const METRIC_BOOLS = ['is_admin','https','registration_open','default_role_privileged','inventory_complete'];

    /**
     * Context: health=activity_status(); controls={login_protection:bool,
     * export_review:bool,email_alerts_verified:bool,outbound_mode:off|observe|enforce}.
     * siteSecret must be persistent and site-specific, never sent remotely. Account
     * aliases are derived with this report's identity and rotate between reports.
     */
    public static function fromStore(ActivityStore $store, array $context, int $now, string $kind, string $language, string $siteSecret): array
    {
        if (strlen($siteSecret) < 32) { throw new InvalidArgumentException('A private site-specific pseudonym secret is required.'); }
        self::integer($now, 60, PHP_INT_MAX);
        $end = intdiv($now, 60) * 60;
        $start = max(0, $end - 7 * 86400);
        $reportSecret = hash_hmac('sha256','iguardian-ai-report-v1:'.$kind.':'.$now.':'.$start.':'.$end,$siteSecret,true);
        $health = is_array($context['health'] ?? null) ? $context['health'] : [];
        $since = self::localInt($health['started_at'] ?? 0);
        $reasons = [];
        foreach (self::REASONS as $reason) {
            if (in_array($reason, $health['reasons'] ?? [], true)) { $reasons[] = $reason; }
        }
        if ($since === 0) { $reasons[] = 'history_unknown'; }
        elseif ($since > $start) { $reasons[] = 'history_short'; }
        $stats = $store->stats();
        // Cumulative retention counters cannot prove which time range was lost.
        if (array_sum(array_intersect_key($stats, array_flip(['dropped_total','pruned_events','pruned_counters','pruned_incidents']))) > 0) {
            $reasons[] = 'retention_limited';
        }
        $daily = [];
        for ($cursor = $start; $cursor < $end;) {
            $next = min($end, (intdiv($cursor, 86400) + 1) * 86400);
            $daily[] = ['start'=>$cursor, 'end'=>$next, 'counts'=>$store->windowCounts($cursor, $next)];
            $cursor = $next;
        }
        $cases = array_values(array_filter($store->incidents(null, 500), static function (array $case) use ($start, $now): bool {
            return in_array($case['kind'], self::CASES, true) && $case['last_seen'] <= $now &&
                ($case['last_seen'] >= $start || in_array($case['status'], ['new','planned'], true));
        }));
        $events = $store->recentEvents($start, 1000, $end);
        // Preserve privilege changes before repeated successful logins within this bounded sample.
        usort($events, static function (array $a, array $b): int {
            $rank = ['privileges_changed'=>0, 'user_registered'=>1, 'login_success'=>2, 'login_failed'=>3, 'mail_attempt'=>4];
            return (($rank[$a['type']] ?? 5) <=> ($rank[$b['type']] ?? 5)) ?: (($b['at'] <=> $a['at']) ?: ($b['id'] <=> $a['id']));
        });
        $facts = [];
        foreach (array_slice($cases, 0, 32) as $case) {
            $e = $case['evidence'];
            $metrics = ['occurrences'=>self::localInt($case['occurrences'])];
            foreach (self::METRIC_INTS as $key) {
                if (isset($e[$key]) && is_int($e[$key]) && $e[$key] >= 0) { $metrics[$key] = self::localInt($e[$key]); }
            }
            foreach (self::METRIC_BOOLS as $key) {
                if (isset($e[$key]) && is_bool($e[$key])) { $metrics[$key] = $e[$key]; }
            }
            foreach (['added_ids'=>'added_admins','removed_ids'=>'removed_admins','changed_ids'=>'changed_admins','user_ids'=>'admin_count'] as $key=>$metric) {
                if (isset($e[$key]) && is_array($e[$key])) { $metrics[$metric] = count($e[$key]); }
            }
            if (isset($e['complete']) && is_bool($e['complete'])) { $metrics['inventory_complete'] = $e['complete']; }
            $facts[] = ['id'=>sprintf('f%03d', count($facts)+1), 'kind'=>$case['kind'], 'source'=>'case',
                'severity'=>$case['severity'], 'status'=>$case['status'], 'first_seen'=>$case['first_seen'], 'last_seen'=>$case['last_seen'],
                'actors'=>self::actors($e, $reportSecret), 'metrics'=>$metrics];
        }
        foreach (array_slice($events, 0, 32) as $event) {
            $facts[] = ['id'=>sprintf('f%03d', count($facts)+1), 'kind'=>$event['type'], 'source'=>'event',
                'severity'=>'info', 'status'=>'observed', 'first_seen'=>$event['at'], 'last_seen'=>$event['at'],
                'actors'=>self::actors($event, $reportSecret), 'metrics'=>['count'=>$event['count'], 'is_admin'=>$event['is_admin']]];
        }
        $baseline = $store->baseline();
        $baseline = $baseline === null ? null : array_intersect_key($baseline, array_flip(self::BASELINE));
        return self::validate([
            'schema_version'=>1, 'kind'=>$kind, 'language'=>$language, 'generated_at'=>$now,
            'period'=>['start'=>$start, 'end'=>$end, 'observed_since'=>$since],
            'coverage'=>['enabled'=>($health['enabled'] ?? false) === true, 'ready'=>($health['ready'] ?? false) === true,
                'degraded'=>($health['degraded'] ?? true) === true, 'reasons'=>array_values(array_unique($reasons)),
                'events_truncated'=>count($events)>32, 'cases_truncated'=>count($cases)>32,
                'baseline_status'=>$health['baseline_status'] ?? 'unavailable'],
            'controls'=>$context['controls'] ?? [],
            'snapshots'=>['initial'=>self::snapshot($store->meta('initial_snapshot')), 'current'=>self::snapshot($store->meta('last_snapshot'))],
            'totals'=>$store->windowCounts($start,$end), 'daily'=>$daily, 'baseline'=>$baseline, 'facts'=>$facts,
        ]);
    }

    /** Reject unknown fields, input text, coercions and internally inconsistent intervals. */
    public static function validate(array $input): array
    {
        $p = self::object($input, ['schema_version','kind','language','generated_at','period','coverage','controls','snapshots','totals','daily','baseline','facts']);
        self::integer($p['schema_version'],1,1);
        self::choice($p['kind'],['initial','weekly']); self::choice($p['language'],['it','en']);
        self::integer($p['generated_at'],60,PHP_INT_MAX);
        $p['period'] = self::object($p['period'], ['start','end','observed_since']);
        foreach ($p['period'] as $time) { self::integer($time,0,$p['generated_at']); }
        $start=$p['period']['start']; $end=$p['period']['end'];
        if ($start % 60 || $end % 60 || $end !== intdiv($p['generated_at'],60)*60 || $start !== max(0,$end-604800)) {
            throw new InvalidArgumentException('Report must cover the preceding seven days of complete minute buckets.');
        }
        $p['coverage'] = self::object($p['coverage'], ['enabled','ready','degraded','reasons','events_truncated','cases_truncated','baseline_status']);
        foreach (['enabled','ready','degraded','events_truncated','cases_truncated'] as $key) { self::boolean($p['coverage'][$key]); }
        self::choice($p['coverage']['baseline_status'],['off','learning','frozen','ready','candidate','unavailable']);
        self::listValue($p['coverage']['reasons'], count(self::REASONS));
        foreach ($p['coverage']['reasons'] as $reason) { self::choice($reason,self::REASONS); }
        if (count(array_unique($p['coverage']['reasons'])) !== count($p['coverage']['reasons'])) { throw new InvalidArgumentException('Duplicate coverage reason.'); }
        $p['coverage']['reasons'] = array_values(array_intersect(self::REASONS,$p['coverage']['reasons']));
        if (($p['period']['observed_since'] === 0 && !in_array('history_unknown',$p['coverage']['reasons'],true)) ||
            ($p['period']['observed_since'] > $start && !in_array('history_short',$p['coverage']['reasons'],true))) {
            throw new InvalidArgumentException('Incomplete history must be disclosed.');
        }
        $p['controls'] = self::object($p['controls'],['login_protection','export_review','email_alerts_verified','outbound_mode']);
        foreach (['login_protection','export_review','email_alerts_verified'] as $key) { self::boolean($p['controls'][$key]); }
        self::choice($p['controls']['outbound_mode'],['off','observe','enforce']);
        $p['snapshots'] = self::object($p['snapshots'],['initial','current']);
        foreach ($p['snapshots'] as &$snapshot) {
            if ($snapshot === null) { continue; }
            $snapshot = self::object($snapshot,['captured_at','complete','admin_count','https','registration_open','default_role_privileged','wp_version','php_version']);
            self::integer($snapshot['captured_at'],1,$p['generated_at']); self::integer($snapshot['admin_count'],0,100);
            foreach (['complete','https','registration_open','default_role_privileged'] as $key) { self::boolean($snapshot[$key]); }
            foreach (['wp_version','php_version'] as $key) {
                if (!is_string($snapshot[$key]) || self::version($snapshot[$key]) !== $snapshot[$key]) { throw new InvalidArgumentException('Invalid snapshot version.'); }
            }
        }
        unset($snapshot);
        $p['totals'] = self::counts($p['totals']);
        self::listValue($p['daily'],8); $cursor=$start; $sums=array_fill_keys(self::TYPES,0);
        foreach ($p['daily'] as &$day) {
            $day = self::object($day,['start','end','counts']);
            self::integer($day['start'],$start,$end); self::integer($day['end'],$start,$end);
            if ($day['start'] !== $cursor || $day['end'] !== min($end,(intdiv($cursor,86400)+1)*86400)) { throw new InvalidArgumentException('Daily buckets must be contiguous UTC days.'); }
            $day['counts'] = self::counts($day['counts']); $cursor=$day['end'];
            foreach (self::TYPES as $type) { $sums[$type]+=$day['counts'][$type]; }
        }
        unset($day);
        if ($cursor !== $end || $sums !== $p['totals']) { throw new InvalidArgumentException('Daily counts must equal the interval totals.'); }
        if ($p['baseline'] !== null) {
            $p['baseline'] = self::object($p['baseline'],self::BASELINE);
            foreach ($p['baseline'] as $number) { self::integer($number,0,1000000000000); }
            foreach (['approved_at','from','to'] as $key) { self::integer($p['baseline'][$key],1,$p['generated_at']); }
            if ($p['baseline']['from'] > $p['baseline']['to'] || $p['baseline']['to'] > $p['baseline']['approved_at']) { throw new InvalidArgumentException('Invalid baseline interval.'); }
        }
        self::listValue($p['facts'],64);
        foreach ($p['facts'] as $index=>&$fact) {
            $fact = self::object($fact,['id','kind','source','severity','status','first_seen','last_seen','actors','metrics']);
            if ($fact['id'] !== sprintf('f%03d',$index+1)) { throw new InvalidArgumentException('Invalid fact reference.'); }
            self::choice($fact['source'],['event','case']); self::choice($fact['kind'],$fact['source']==='event' ? self::TYPES : self::CASES);
            self::choice($fact['severity'],['info','medium','high']);
            self::choice($fact['status'],$fact['source']==='event' ? ['observed'] : ['new','planned','resolved','expected']);
            self::integer($fact['first_seen'],1,$p['generated_at']); self::integer($fact['last_seen'],$fact['first_seen'],$p['generated_at']);
            if ($fact['source']==='event' && ($fact['first_seen']<$start || $fact['last_seen']>=$end || $fact['first_seen']!==$fact['last_seen'])) { throw new InvalidArgumentException('Event is outside the report interval.'); }
            self::listValue($fact['actors'],8); $seen=[];
            foreach ($fact['actors'] as &$actor) {
                $actor = self::object($actor,['role','ref']); self::choice($actor['role'],['subject','actor','login','administrator']);
                if (!is_string($actor['ref']) || !preg_match('/\Aa_[a-f0-9]{24}\z/',$actor['ref']) || isset($seen[$actor['role'].':'.$actor['ref']])) { throw new InvalidArgumentException('Invalid pseudonymous actor.'); }
                $seen[$actor['role'].':'.$actor['ref']]=true;
            }
            unset($actor);
            $fact['metrics'] = self::object($fact['metrics'],array_merge(self::METRIC_INTS,self::METRIC_BOOLS),false);
            if ($fact['metrics'] === []) { throw new InvalidArgumentException('Facts require numeric or boolean evidence.'); }
            foreach ($fact['metrics'] as $key=>$number) {
                if (in_array($key,self::METRIC_BOOLS,true)) { self::boolean($number); }
                else { self::integer($number,0,1000000000000); }
            }
        }
        unset($fact);
        if (strlen(self::json($p))>self::MAX_BYTES) { throw new InvalidArgumentException('AI report payload is too large.'); }
        return $p;
    }

    public static function encode(array $payload): string { return self::json(self::validate($payload)); }

    private static function json(array $value): string { return json_encode($value,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE); }
    private static function localInt($value): int { return is_int($value) ? max(0,min(1000000000000,$value)) : 0; }
    private static function counts($value): array
    {
        $value=self::object($value,self::TYPES);
        foreach ($value as $number) { self::integer($number,0,1000000000000); }
        return $value;
    }
    private static function actors(array $source, string $secret): array
    {
        $result=[];
        foreach (['user_id'=>'subject','actor_id'=>'actor','login_user_id'=>'login','admin_user_id'=>'administrator'] as $key=>$role) {
            if (is_int($source[$key] ?? null) && $source[$key]>0) {
                $result[]=['role'=>$role,'ref'=>'a_'.substr(hash_hmac('sha256','iguardian-ai-actor-v1:'.$source[$key],$secret),0,24)];
            }
        }
        return $result;
    }
    private static function snapshot($input): ?array
    {
        if (!is_array($input) || !is_int($input['captured_at'] ?? null) || $input['captured_at']<1) { return null; }
        foreach (['complete','https','registration_open','default_role_privileged'] as $key) { if (!is_bool($input[$key] ?? null)) { return null; } }
        if (!is_array($input['admin_ids'] ?? null)) { return null; }
        return ['captured_at'=>$input['captured_at'],'complete'=>$input['complete'] && count($input['admin_ids'])<=100,
            'admin_count'=>min(100,count($input['admin_ids'])),'https'=>$input['https'],'registration_open'=>$input['registration_open'],
            'default_role_privileged'=>$input['default_role_privileged'], 'wp_version'=>self::version($input['wp_version'] ?? ''),'php_version'=>self::version($input['php_version'] ?? '')];
    }
    private static function version($value): string
    {
        return is_string($value) && strlen($value)<=40 && preg_match('/\A(?:unknown|[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}(?:[-+.]?[A-Za-z]{1,12}[0-9]{0,6})?)\z/',$value) ? $value : 'unknown';
    }
    private static function object($value,array $keys,bool $all=true): array
    {
        if (!is_array($value) || array_diff(array_keys($value),$keys) || ($all && array_diff($keys,array_keys($value)))) { throw new InvalidArgumentException('Unexpected or missing report fields.'); }
        $out=[]; foreach ($keys as $key) { if (array_key_exists($key,$value)) { $out[$key]=$value[$key]; } } return $out;
    }
    private static function integer($value,int $min,int $max): void
    {
        if (!is_int($value) || $value<$min || $value>$max) { throw new InvalidArgumentException('Invalid report number.'); }
    }
    private static function boolean($value): void { if (!is_bool($value)) { throw new InvalidArgumentException('Invalid report boolean.'); } }
    private static function choice($value,array $options): void { if (!is_string($value) || !in_array($value,$options,true)) { throw new InvalidArgumentException('Invalid report enumeration.'); } }
    private static function listValue($value,int $max): void
    {
        if (!is_array($value) || count($value)>$max || ($value!==[] && array_keys($value)!==range(0,count($value)-1))) { throw new InvalidArgumentException('Invalid report list.'); }
    }
}

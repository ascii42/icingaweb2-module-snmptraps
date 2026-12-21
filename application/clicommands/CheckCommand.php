<?php

namespace Icinga\Module\Snmptraps\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;

/**
 * Check SNMP trap monitoring rules and satellites
 *
 * Usage:
 *   icingacli snmptraps check rule --id 1
 *   icingacli snmptraps check rule --name "Firewall Cluster"
 *   icingacli snmptraps check host --host 10.0.0.1
 *   icingacli snmptraps check satellite --satellite sat-01
 *   icingacli snmptraps check redis
 *
 * Passive submission (all check commands):
 *   --passive           Submit result to Icinga2 API AND output to stdout
 *   --passive-only      Submit result to Icinga2 API only; exit 0 (use from cron)
 *   --passive-host      Icinga2 host object name (required for passive)
 *   --passive-service   Icinga2 service object name (required for service check)
 */
class CheckCommand extends Command
{
    private int    $_passiveExitCode = 0;
    private bool   $_passive         = false;
    private bool   $_passiveOnly     = false;

    /**
     * Check a monitor rule and output an Icinga-compatible result.
     *
     * USAGE
     *
     *   icingacli snmptraps check rule --id ID
     *   icingacli snmptraps check rule --name NAME
     *
     * OPTIONS
     *
     *   --id             ID     Monitor rule ID from snmptrap_monitor table
     *   --name           NAME   Monitor rule name (alternative to --id)
     *   --include-acked         Include acknowledged traps (overrides rule's only_unacked setting)
     *   --passive               Also submit result to Icinga2 API (hybrid active+passive)
     *   --passive-only          Submit to Icinga2 API only; exit 0 (pure passive / cron use)
     *   --passive-host   HOST   Icinga2 host object name
     *   --passive-service SVC   Icinga2 service object name
     */
    public function ruleAction(): void
    {
        $this->_initPassive();
        $pdo = $this->_buildPdo();

        $id           = $this->params->get('id');
        $ruleName     = $this->params->get('name');
        $includeAcked = $this->params->get('include-acked') !== null;

        if ($id !== null) {
            $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE id = ?');
            $stmt->execute([(int)$id]);
        } elseif ($ruleName !== null) {
            $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE name = ?');
            $stmt->execute([$ruleName]);
        } else {
            echo "[UNKNOWN] Specify --id or --name\n";
            $this->_doExit(3);
        }

        $rule = $stmt->fetch();
        if (!$rule) {
            echo "[UNKNOWN] Monitor rule not found\n";
            $this->_doExit(3);
        }
        if (!$rule['enabled']) {
            echo "[UNKNOWN] Monitor rule is disabled\n";
            $this->_doExit(3);
        }

        $patterns      = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $trapOidFilter = $rule['trap_oid_filter'] ?: null;
        $minSeverity   = $rule['min_severity'] ?? 'info';
        $lookbackHours = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $label         = $rule['name'];

        if ($includeAcked) {
            $onlyUnacked = false;
        }

        if (empty($patterns)) {
            echo "[UNKNOWN] No host patterns defined in rule\n";
            $this->_doExit(3);
        }

        $severityOrder = [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7,
            'unknown' => 8,
        ];
        $minSevNum = $severityOrder[$minSeverity] ?? 1;

        $since  = date('Y-m-d H:i:s', time() - $lookbackHours * 3600);
        $sql    = 'SELECT host_address, host_name, trap_oid, severity FROM snmptrap WHERE received_at >= ?';
        $params = [$since];
        if ($onlyUnacked) {
            $sql .= ' AND acknowledged = 0';
        }
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $allTraps = $stmt->fetchAll();

        $counts = [
            'emergency' => 0, 'alert' => 0, 'critical' => 0,
            'error' => 0, 'warning' => 0, 'unknown' => 0,
            'notice' => 0, 'info' => 0, 'debug' => 0,
        ];
        $matched = 0;

        foreach ($allTraps as $trap) {
            $trapSevNum = $severityOrder[$trap['severity']] ?? 1;
            if ($trapSevNum < $minSevNum) {
                continue;
            }

            if ($trapOidFilter !== null) {
                if (strncmp($trap['trap_oid'] ?? '', $trapOidFilter, strlen($trapOidFilter)) !== 0) {
                    continue;
                }
            }

            $hostAddr  = $trap['host_address'] ?? '';
            $hostName  = $trap['host_name']    ?? '';
            $hostMatch = false;
            foreach ($patterns as $pattern) {
                if ($this->_matchPattern($pattern, $hostAddr)
                    || ($hostName && $this->_matchPattern($pattern, $hostName))) {
                    $hostMatch = true;
                    break;
                }
            }
            if (!$hostMatch) {
                continue;
            }

            $matched++;
            $sev = $trap['severity'] ?? 'info';
            if (array_key_exists($sev, $counts)) {
                $counts[$sev]++;
            } else {
                $counts['unknown']++;
            }
        }

        $window    = "last {$lookbackHours}h" . ($onlyUnacked ? ', unacked' : '');
        $critCount = $counts['critical'] + $counts['alert'] + $counts['emergency'] + $counts['error'];
        $warnCount = $counts['warning'];
        $unknCount = $counts['unknown'];

        $perfdata = sprintf(
            'traps_critical=%d traps_warning=%d traps_unknown=%d traps_info=%d traps_total=%d',
            $critCount,
            $warnCount,
            $unknCount,
            $counts['info'] + $counts['notice'] + $counts['debug'],
            $matched
        );

        if ($critCount > 0) {
            echo "[CRITICAL] \"{$label}\": {$critCount} critical trap(s) ({$window}) | {$perfdata}\n";
            $this->_doExit(2);
        }
        if ($warnCount > 0) {
            echo "[WARNING] \"{$label}\": {$warnCount} warning trap(s) ({$window}) | {$perfdata}\n";
            $this->_doExit(1);
        }
        if ($unknCount > 0) {
            echo "[UNKNOWN] \"{$label}\": {$unknCount} unknown trap(s) ({$window}) | {$perfdata}\n";
            $this->_doExit(3);
        }
        if ($matched > 0) {
            echo "[OK] \"{$label}\": {$matched} info trap(s) ({$window}) | {$perfdata}\n";
            $this->_doExit(0);
        }
        echo "[OK] No Traps found ({$window}) | {$perfdata}\n";
        $this->_doExit(0);
    }

    /**
     * Check all traps from a specific host directly (no monitor rule needed).
     *
     * USAGE
     *
     *   icingacli snmptraps check host --host HOST [OPTIONS]
     *
     * OPTIONS
     *
     *   --host            IP, hostname, or FQDN to check (required)
     *   --hours           Lookback window in hours (default: 2)
     *   --severity        Minimum severity: debug|info|notice|warning|error|critical|alert|emergency (default: warning)
     *   --unacked         Only count unacknowledged traps: 0|1 (default: 1)
     *   --include-acked   Include acknowledged traps (overrides --unacked)
     *   --oid             Only count traps whose OID starts with this prefix
     *   --short           One-line summary output instead of per-trap lines
     *   --all             Show all traps regardless of severity (overrides --severity)
     *   --last-trap-only  Show only the most recently received trap; exit code based on that trap alone
     *   --reset-on-ok     If the most recent trap is OK-level (debug/info/notice), return OK regardless of older traps
     *   --passive         Also submit result to Icinga2 API
     *   --passive-only    Submit to Icinga2 API only; exit 0
     *   --passive-host    Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function hostAction(): void
    {
        $this->_initPassive();
        $host         = $this->params->getRequired('host');
        $hours        = (int)$this->params->get('hours', 2);
        $unacked      = (bool)(int)$this->params->get('unacked', 1);
        $includeAcked = $this->params->get('include-acked') !== null;
        $oidFilter    = $this->params->get('oid', null);
        $short        = $this->params->get('short') !== null;
        $all          = $this->params->get('all') !== null;
        $lastTrapOnly = $this->params->get('last-trap-only') !== null;
        $resetOnOk    = $this->params->get('reset-on-ok') !== null;
        $minSev       = $all ? 'debug' : $this->params->get('severity', 'warning');

        if ($includeAcked) {
            $unacked = false;
        }

        $pdo = $this->_buildPdo();

        $severityOrder = [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7,
            'unknown' => 8,
        ];
        $minSevNum = $severityOrder[$minSev] ?? 3;

        $since     = date('Y-m-d H:i:s', time() - $hours * 3600);
        $shortHost = strpos($host, '.') !== false ? strstr($host, '.', true) : $host;

        $hostWhere  = ' AND (host_address = ? OR host_name = ? OR host_name = ?)';
        $hostParams = [$host, $host, $shortHost];

        $lastReceived = null;
        if ($lastTrapOnly || $resetOnOk) {
            $lSql    = 'SELECT severity, trap_name, message, received_at FROM snmptrap WHERE received_at >= ?';
            $lParams = [$since];
            if ($unacked) {
                $lSql .= ' AND acknowledged = 0';
            }
            $lSql   .= $hostWhere . ' ORDER BY received_at DESC LIMIT 1';
            $lStmt   = $pdo->prepare($lSql);
            $lStmt->execute(array_merge($lParams, $hostParams));
            $lastReceived = $lStmt->fetch() ?: null;
        }

        $sql    = 'SELECT severity, trap_name, message, received_at FROM snmptrap WHERE received_at >= ?';
        $params = [$since];
        if ($unacked) {
            $sql .= ' AND acknowledged = 0';
        }
        $sql    .= $hostWhere . ' ORDER BY received_at DESC';
        $params  = array_merge($params, $hostParams);

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $allTraps = $stmt->fetchAll();

        $counts = [
            'emergency' => 0, 'alert' => 0, 'critical' => 0,
            'error' => 0, 'warning' => 0, 'unknown' => 0,
            'notice' => 0, 'info' => 0, 'debug' => 0,
        ];
        $matched = [];

        foreach ($allTraps as $trap) {
            $sev        = $trap['severity'] ?? 'info';
            $trapSevNum = $severityOrder[$sev] ?? 1;
            if ($trapSevNum < $minSevNum) {
                continue;
            }
            if ($oidFilter !== null) {
                if (strncmp($trap['trap_oid'] ?? '', $oidFilter, strlen($oidFilter)) !== 0) {
                    continue;
                }
            }
            if (array_key_exists($sev, $counts)) {
                $counts[$sev]++;
            } else {
                $counts['unknown']++;
                $sev = 'unknown';
            }
            $matched[] = [
                'sev'    => $sev,
                'sevNum' => $trapSevNum,
                'msg'    => $trap['message'] ?? $trap['trap_name'] ?? '',
                'time'   => substr($trap['received_at'] ?? '', 0, 19),
            ];
        }

        $matchedCount = count($matched);
        $window       = "last {$hours}h" . ($unacked ? ', unacked' : '');

        $critCount = $counts['critical'] + $counts['alert'] + $counts['emergency'] + $counts['error'];
        $warnCount = $counts['warning'];
        $unknCount = $counts['unknown'];

        $perfdata = sprintf(
            'traps_critical=%d traps_warning=%d traps_unknown=%d traps_info=%d traps_total=%d',
            $critCount,
            $warnCount,
            $unknCount,
            $counts['info'] + $counts['notice'] + $counts['debug'],
            $matchedCount
        );

        if ($lastTrapOnly) {
            if ($lastReceived === null) {
                echo "[OK] No Traps found ({$window}) | {$perfdata}\n";
                $this->_doExit(0);
            }
            [$label, $exitCode] = $this->_sevToIcingaState($lastReceived['severity'] ?? 'unknown');
            $msg      = $lastReceived['message'] ?? $lastReceived['trap_name'] ?? '';
            $received = $lastReceived['received_at'] !== ''
                ? 'Received: ' . substr($lastReceived['received_at'], 0, 19)
                : '';
            echo $this->_formatTrapOutput($label, $msg, $received, $perfdata) . "\n";
            $this->_doExit($exitCode);
        }

        if ($resetOnOk && $lastReceived !== null) {
            [, $lastExitCode] = $this->_sevToIcingaState($lastReceived['severity'] ?? 'unknown');
            if ($lastExitCode === 0) {
                $msg      = $lastReceived['message'] ?? $lastReceived['trap_name'] ?? '';
                $received = $lastReceived['received_at'] !== ''
                    ? 'Received: ' . substr($lastReceived['received_at'], 0, 19)
                    : '';
                echo $this->_formatTrapOutput('OK', $msg, $received, $perfdata) . "\n";
                $this->_doExit(0);
            }
        }

        if ($critCount > 0) {
            $overallStatus   = 'CRITICAL';
            $overallExitCode = 2;
        } elseif ($warnCount > 0) {
            $overallStatus   = 'WARNING';
            $overallExitCode = 1;
        } elseif ($unknCount > 0) {
            $overallStatus   = 'UNKNOWN';
            $overallExitCode = 3;
        } else {
            $overallStatus   = 'OK';
            $overallExitCode = 0;
        }

        if ($short || $matchedCount === 0) {
            if ($matchedCount === 0) {
                echo "[OK] No Traps found ({$window}) | {$perfdata}\n";
            } else {
                $summary = $critCount > 0
                    ? "{$critCount} critical trap(s)"
                    : ($warnCount > 0 ? "{$warnCount} warning trap(s)" : "{$matchedCount} info trap(s)");
                echo "[{$overallStatus}] {$summary} ({$window}) | {$perfdata}\n";
            }
            $this->_doExit($overallExitCode);
        }

        usort($matched, fn($a, $b) => $b['sevNum'] <=> $a['sevNum']);
        $first = true;
        foreach ($matched as $t) {
            [$label] = $this->_sevToIcingaState($t['sev']);
            $msg      = $t['msg'] !== '' ? $t['msg'] : '(no message)';
            $received = $t['time'] !== '' ? 'Received: ' . $t['time'] : '';
            $pd       = $first ? $perfdata : '';
            echo $this->_formatTrapOutput($label, $msg, $received, $pd) . "\n";
            $first = false;
        }
        $this->_doExit($overallExitCode);
    }

    /**
     * Check a satellite forwarder's heartbeat beacon status.
     *
     * USAGE
     *
     *   icingacli snmptraps check satellite --satellite ID [OPTIONS]
     *
     * OPTIONS
     *
     *   --satellite      Satellite ID as configured in SATELLITE_ID (required)
     *   --warn-minutes   Warn if no beacon received within this many minutes (default: 10)
     *   --crit-minutes   Critical if no beacon received within this many minutes (default: 60)
     *   --passive        Also submit result to Icinga2 API
     *   --passive-only   Submit to Icinga2 API only; exit 0
     *   --passive-host   Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function satelliteAction(): void
    {
        $this->_initPassive();
        $satId    = $this->params->getRequired('satellite');
        $warnMins = (int)$this->params->get('warn-minutes', 10);
        $critMins = (int)$this->params->get('crit-minutes', 60);

        $pdo  = $this->_buildPdo();
        $stmt = $pdo->prepare('SELECT * FROM snmptrap_satellite WHERE satellite_id = ?');
        $stmt->execute([$satId]);
        $sat = $stmt->fetch();

        if (!$sat) {
            echo "[UNKNOWN] Satellite '{$satId}' not found - no beacon or trap received yet\n";
            $this->_doExit(3);
        }

        $trapCount  = (int)($sat['trap_count'] ?? 0);
        $lastBeacon = $sat['last_beacon_at'] ?? null;

        if (!$lastBeacon) {
            $perfdata = "beacon_age_seconds=U trap_count={$trapCount}";
            echo "[UNKNOWN] Satellite '{$satId}' has never sent a beacon | {$perfdata}\n";
            $this->_doExit(3);
        }

        $beaconTime = strtotime($lastBeacon);
        if ($beaconTime === false) {
            echo "[UNKNOWN] Satellite '{$satId}' - cannot parse beacon timestamp\n";
            $this->_doExit(3);
        }

        $ageSeconds = max(0, time() - $beaconTime);
        $warnSecs   = $warnMins * 60;
        $critSecs   = $critMins * 60;

        $perfdata = sprintf(
            'beacon_age_seconds=%d;%d;%d trap_count=%d',
            $ageSeconds,
            $warnSecs,
            $critSecs,
            $trapCount
        );

        $ageStr = $ageSeconds < 60
            ? "{$ageSeconds}s"
            : (floor($ageSeconds / 60) . 'min');

        if ($ageSeconds >= $critSecs) {
            echo "[CRITICAL] Satellite '{$satId}' last beacon {$ageStr} ago"
                . " (threshold: {$critMins}min) | {$perfdata}\n";
            $this->_doExit(2);
        }
        if ($ageSeconds >= $warnSecs) {
            echo "[WARNING] Satellite '{$satId}' last beacon {$ageStr} ago"
                . " (threshold: {$warnMins}min) | {$perfdata}\n";
            $this->_doExit(1);
        }

        echo "[OK] Satellite '{$satId}' last beacon {$ageStr} ago,"
            . " {$trapCount} trap(s) forwarded | {$perfdata}\n";
        $this->_doExit(0);
    }

    /**
     * Check Redis health: connectivity, queue depth, memory usage.
     *
     * USAGE
     *
     *   icingacli snmptraps check redis [OPTIONS]
     *
     * OPTIONS
     *
     *   --host      Redis host (default: from config.ini, fallback 127.0.0.1)
     *   --port      Redis port (default: from config.ini, fallback 6381)
     *   --password  Redis password (default: from config.ini)
     *   --db        Redis DB index (default: 0)
     *   --key       Queue list key to check depth of (default: snmptraps:incoming)
     *   --warn      Queue depth warning threshold (default: 1000)
     *   --crit      Queue depth critical threshold (default: 5000)
     *   --passive   Also submit result to Icinga2 API
     *   --passive-only Submit to Icinga2 API only; exit 0
     */
    public function redisAction(): void
    {
        $this->_initPassive();
        $daemonConf = '/etc/icingaweb2/modules/snmptraps/daemon.conf';
        $ini        = @parse_ini_file($daemonConf, true) ?: [];

        $host  = (string)$this->params->get('host',     $ini['redis']['host']     ?? '127.0.0.1');
        $port  = (int)$this->params->get('port',        $ini['redis']['port']     ?? 6381);
        $pass  = (string)$this->params->get('password', $ini['redis']['password'] ?? '');
        $db    = (int)$this->params->get('db',          $ini['redis']['db']       ?? 0);
        $key   = (string)$this->params->get('key',      $ini['redis']['list_key'] ?? 'snmptraps:incoming');
        $warnQ = (int)$this->params->get('warn', 1000);
        $critQ = (int)$this->params->get('crit', 5000);

        $perfdata = "queue_depth=U;{$warnQ};{$critQ};0 memory_mb=U uptime_seconds=U connected_clients=U";

        try {
            $sock = @fsockopen($host, $port, $errno, $errstr, 2.0);
            if ($sock === false) {
                throw new \RuntimeException("Cannot connect to {$host}:{$port}: {$errstr} ({$errno})");
            }
            stream_set_timeout($sock, 2);

            if ($pass !== '') {
                $resp = $this->_rCmd($sock, ['AUTH', $pass]);
                if ($resp !== 'OK') {
                    throw new \RuntimeException("AUTH failed");
                }
            }
            if ($db !== 0) {
                $this->_rCmd($sock, ['SELECT', (string)$db]);
            }

            $this->_rCmd($sock, ['PING']);

            $queueDepth = (int)$this->_rCmd($sock, ['LLEN', $key]);
            $infoRaw    = (string)$this->_rCmd($sock, ['INFO', 'all']);
            fclose($sock);

            $info = [];
            foreach (explode("\n", $infoRaw) as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#') {
                    continue;
                }
                [$k, $v] = array_pad(explode(':', $line, 2), 2, '');
                $info[trim($k)] = trim($v);
            }

            $memBytes  = (int)($info['used_memory'] ?? 0);
            $memMb     = round($memBytes / 1048576, 1);
            $uptimeSec = (int)($info['uptime_in_seconds'] ?? 0);
            $clients   = (int)($info['connected_clients'] ?? 0);
            $version   = $info['redis_version'] ?? '?';

            $perfdata = sprintf(
                'queue_depth=%d;%d;%d;0 memory_mb=%.1f uptime_seconds=%d connected_clients=%d',
                $queueDepth, $warnQ, $critQ, $memMb, $uptimeSec, $clients
            );

            $uptimeStr = $uptimeSec < 60 ? "{$uptimeSec}s"
                : ($uptimeSec < 3600 ? floor($uptimeSec / 60) . 'min'
                : (floor($uptimeSec / 3600) . 'h'));

            if ($queueDepth >= $critQ) {
                echo "[CRITICAL] Redis {$host}:{$port} queue={$queueDepth} (crit>={$critQ}) | {$perfdata}\n";
                $this->_doExit(2);
            }
            if ($queueDepth >= $warnQ) {
                echo "[WARNING] Redis {$host}:{$port} queue={$queueDepth} (warn>={$warnQ}) | {$perfdata}\n";
                $this->_doExit(1);
            }

            echo "[OK] Redis {$version} at {$host}:{$port},"
                . " queue={$queueDepth}, mem={$memMb}MB, uptime={$uptimeStr} | {$perfdata}\n";
            $this->_doExit(0);

        } catch (\RuntimeException $e) {
            echo "[CRITICAL] Redis at {$host}:{$port} unreachable: " . $e->getMessage() . " | {$perfdata}\n";
            $this->_doExit(2);
        }
    }

    // -------------------------------------------------------------------------
    // Passive check support
    // -------------------------------------------------------------------------

    private function _initPassive(): void
    {
        $this->_passive     = $this->params->get('passive')      !== null;
        $this->_passiveOnly = $this->params->get('passive-only') !== null;
        if (!$this->_passive && !$this->_passiveOnly) {
            return;
        }
        ob_start();
        $self = $this;
        register_shutdown_function(static function() use ($self) {
            $output = ob_get_clean() ?? '';
            if (!$self->_passiveOnly) {
                echo $output;
            }
            $self->_submitPassive(rtrim($output), $self->_passiveExitCode);
        });
    }

    private function _doExit(int $code): never
    {
        $this->_passiveExitCode = $code;
        exit($this->_passiveOnly ? 0 : $code);
    }

    private function _submitPassive(string $output, int $exitCode): void
    {
        $cfg  = Config::module('snmptraps')->getSection('icinga2api');
        $url  = rtrim(
            (string)($this->params->get('icinga2-url')  ?? $cfg->get('url',      'https://localhost:5665')),
            '/'
        );
        $user = (string)($this->params->get('icinga2-user')  ?? $cfg->get('username', ''));
        $pass = (string)($this->params->get('icinga2-pass')  ?? $cfg->get('password', ''));
        $ssl  = (bool)(int)($cfg->get('verify_ssl', '0'));

        $passiveHost    = (string)($this->params->get('passive-host',    '') ?? '');
        $passiveService = (string)($this->params->get('passive-service', '') ?? '');

        if ($passiveHost === '' || $user === '') {
            fwrite(STDERR, "snmptraps: passive submission skipped - --passive-host and [icinga2api] username required\n");
            return;
        }

        $filter = $passiveService !== ''
            ? "host.name==\"{$passiveHost}\" && service.name==\"{$passiveService}\""
            : "host.name==\"{$passiveHost}\"";
        $type = $passiveService !== '' ? 'Service' : 'Host';

        $body = json_encode([
            'type'          => $type,
            'filter'        => $filter,
            'exit_status'   => $exitCode,
            'plugin_output' => $output,
            'check_source'  => 'snmptraps',
        ]);

        $ctx = stream_context_create([
            'http' => [
                'method'        => 'POST',
                'header'        => implode("\r\n", [
                    'Authorization: Basic ' . base64_encode("{$user}:{$pass}"),
                    'Accept: application/json',
                    'Content-Type: application/json',
                    'Content-Length: ' . strlen($body),
                ]),
                'content'       => $body,
                'ignore_errors' => true,
                'timeout'       => 5,
            ],
            'ssl'  => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        $result = @file_get_contents("{$url}/v1/actions/process-check-result", false, $ctx);
        if ($result === false) {
            fwrite(STDERR, "snmptraps: passive submission to {$url} failed\n");
        }
    }

    // -------------------------------------------------------------------------
    // Redis RESP helpers
    // -------------------------------------------------------------------------

    /** Minimal inline Redis command sender (RESP protocol). */
    private function _rCmd($sock, array $args): mixed
    {
        $cmd = '*' . count($args) . "\r\n";
        foreach ($args as $a) {
            $cmd .= '$' . strlen((string)$a) . "\r\n" . $a . "\r\n";
        }
        fwrite($sock, $cmd);
        return $this->_rRead($sock);
    }

    private function _rRead($sock): mixed
    {
        $line = rtrim((string)fgets($sock, 4096), "\r\n");
        if ($line === '') {
            return null;
        }
        $type = $line[0];
        $data = substr($line, 1);
        switch ($type) {
            case '+':
                return $data;
            case '-':
                throw new \RuntimeException("Redis error: {$data}");
            case ':':
                return (int)$data;
            case '$':
                $len = (int)$data;
                if ($len === -1) {
                    return null;
                }
                $bulk = '';
                $need = $len + 2;
                while (strlen($bulk) < $need) {
                    $chunk = fread($sock, $need - strlen($bulk));
                    if ($chunk === false || $chunk === '') {
                        break;
                    }
                    $bulk .= $chunk;
                }
                return rtrim($bulk, "\r\n");
            case '*':
                $n = (int)$data;
                if ($n === -1) {
                    return null;
                }
                $arr = [];
                for ($i = 0; $i < $n; $i++) {
                    $arr[] = $this->_rRead($sock);
                }
                return $arr;
            default:
                throw new \RuntimeException("Unknown Redis reply type: {$line}");
        }
    }

    // -------------------------------------------------------------------------
    // Shared helpers
    // -------------------------------------------------------------------------

    /** Collapse newlines and runs of whitespace so messages stay on a single output line. */
    private function _oneliner(string $msg): string
    {
        return trim(preg_replace('/\s+/', ' ', str_replace(["\r\n", "\r", "\n"], ' ', $msg)));
    }

    /**
     * Format one trap entry for plugin output.
     * First line:  [STATUS] first_line_of_message (Received: ts) | perfdata
     * Detail lines: remaining message lines (collapsed blank lines)
     * When $perfdata is '', no pipe section is appended.
     */
    private function _formatTrapOutput(
        string $label,
        string $msg,
        string $received,
        string $perfdata
    ): string {
        $msg   = rtrim(preg_replace('/[ \t]*\n[ \t]*\n[ \t]*/u', "\n", $msg));
        $lines = explode("\n", $msg);
        $first = rtrim(array_shift($lines));
        $pd    = $perfdata !== '' ? " | {$perfdata}" : '';
        $ts    = $received !== '' ? " ({$received})" : '';
        $out   = "[{$label}] {$first}{$ts}{$pd}";
        foreach ($lines as $l) {
            $l = rtrim($l);
            if ($l !== '') {
                $out .= "\n{$l}";
            }
        }
        return $out;
    }

    /** Returns [icingaLabel, exitCode] for a given SNMP severity string. */
    private function _sevToIcingaState(string $sev): array
    {
        switch ($sev) {
            case 'debug':
            case 'info':
            case 'notice':
                return ['OK', 0];
            case 'warning':
                return ['WARNING', 1];
            case 'error':
            case 'critical':
            case 'alert':
            case 'emergency':
                return ['CRITICAL', 2];
            default:
                return ['UNKNOWN', 3];
        }
    }

    private function _buildPdo(): \PDO
    {
        $cfg   = Config::module('snmptraps');
        $dbSec = $cfg->getSection('database');
        $type  = strtolower($dbSec->get('type', 'mysql'));
        $host  = $dbSec->get('host', 'localhost');
        $port  = (int)$dbSec->get('port', 3306);
        $name  = $dbSec->get('dbname', '');
        $user  = $dbSec->get('username', '');
        $pass  = $dbSec->get('password', '');

        try {
            if (in_array($type, ['mysql', 'mariadb'], true)) {
                $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            } else {
                $dsn = "pgsql:host={$host};port={$port};dbname={$name}";
            }
            return new \PDO($dsn, $user, $pass, [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
        } catch (\PDOException $e) {
            echo "[UNKNOWN] DB connection failed: " . $e->getMessage() . "\n";
            $this->_doExit(3);
        }
    }

    private function _matchPattern(string $pattern, string $value): bool
    {
        if ($pattern === '' || $value === '') {
            return false;
        }
        if ($pattern === '*') {
            return true;
        }
        if (preg_match('|^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/24$|', $pattern, $m)) {
            return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
        }
        if (preg_match('|^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}/16$|', $pattern, $m)) {
            return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
        }
        if (strpos($pattern, '*') !== false) {
            $regex = '/^' . str_replace(['.', '*'], ['\.', '.*'], preg_quote($pattern, '/')) . '$/';
            return (bool)@preg_match($regex, $value);
        }
        return $value === $pattern;
    }
}

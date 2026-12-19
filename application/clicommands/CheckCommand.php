<?php

namespace Icinga\Module\Snmptraps\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;

/**
 * Check SNMP trap monitoring rules
 *
 * Usage:
 *   icingacli snmptraps check rule --id 1
 *   icingacli snmptraps check rule --name "Firewall Cluster"
 */
class CheckCommand extends Command
{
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
     *   --id    ID     Monitor rule ID from snmptrap_monitor table
     *   --name  NAME   Monitor rule name (alternative to --id)
     */
    public function ruleAction(): void
    {
        $pdo = $this->_buildPdo();

        $id       = $this->params->get('id');
        $ruleName = $this->params->get('name');

        if ($id !== null) {
            $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE id = ?');
            $stmt->execute([(int)$id]);
        } elseif ($ruleName !== null) {
            $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE name = ?');
            $stmt->execute([$ruleName]);
        } else {
            echo "UNKNOWN: Specify --id or --name\n";
            exit(3);
        }

        $rule = $stmt->fetch();
        if (!$rule) {
            echo "UNKNOWN: Monitor rule not found\n";
            exit(3);
        }
        if (!$rule['enabled']) {
            echo "UNKNOWN: Monitor rule is disabled\n";
            exit(3);
        }

        $patterns      = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $trapOidFilter = $rule['trap_oid_filter'] ?: null;
        $minSeverity   = $rule['min_severity'] ?? 'info';
        $lookbackHours = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $label         = $rule['name'];

        if (empty($patterns)) {
            echo "UNKNOWN: No host patterns defined in rule\n";
            exit(3);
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
            echo "CRITICAL: \"{$label}\": {$critCount} critical trap(s) ({$window}) | {$perfdata}\n";
            exit(2);
        }
        if ($warnCount > 0) {
            echo "WARNING: \"{$label}\": {$warnCount} warning trap(s) ({$window}) | {$perfdata}\n";
            exit(1);
        }
        if ($unknCount > 0) {
            echo "UNKNOWN: \"{$label}\": {$unknCount} unknown trap(s) ({$window}) | {$perfdata}\n";
            exit(3);
        }
        if ($matched > 0) {
            echo "OK: \"{$label}\": {$matched} info trap(s) ({$window}) | {$perfdata}\n";
            exit(0);
        }
        echo "OK: No Traps found ({$window}) | {$perfdata}\n";
        exit(0);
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
     *   --oid             Only count traps whose OID starts with this prefix
     *   --short           One-line summary output instead of per-trap lines
     *   --all             Show all traps regardless of severity (overrides --severity)
     *   --last-trap-only  Show only the most recently received trap; exit code based on that trap alone
     *   --reset-on-ok     If the most recent trap is OK-level (debug/info/notice), return OK regardless of older traps
     *
     * SEVERITY -> ICINGA STATE MAPPING
     *
     *   debug, info, notice           -> [OK]      (exit 0)
     *   warning                       -> [WARNING]  (exit 1)
     *   error, critical, alert, emergency -> [CRITICAL] (exit 2)
     *   unknown                       -> [UNKNOWN]  (exit 3)
     */
    public function hostAction(): void
    {
        $host         = $this->params->getRequired('host');
        $hours        = (int)$this->params->get('hours', 2);
        $unacked      = (bool)(int)$this->params->get('unacked', 1);
        $oidFilter    = $this->params->get('oid', null);
        $short        = $this->params->get('short') !== null;
        $all          = $this->params->get('all') !== null;
        $lastTrapOnly = $this->params->get('last-trap-only') !== null;
        $resetOnOk    = $this->params->get('reset-on-ok') !== null;
        $minSev       = $all ? 'debug' : $this->params->get('severity', 'warning');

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

        // For --last-trap-only / --reset-on-ok we need the absolute most recent trap,
        // ignoring the severity filter (an info "all-clear" trap would otherwise be hidden).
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

        // --last-trap-only: show the absolute most recent trap regardless of severity filter
        if ($lastTrapOnly) {
            if ($lastReceived === null) {
                echo "[OK] No Traps found ({$window}) | {$perfdata}\n";
                exit(0);
            }
            [$label, $exitCode] = $this->_sevToIcingaState($lastReceived['severity'] ?? 'unknown');
            $msg      = $lastReceived['message'] ?? $lastReceived['trap_name'] ?? '';
            $received = $lastReceived['received_at'] !== ''
                ? ' (Received: ' . substr($lastReceived['received_at'], 0, 19) . ')'
                : '';
            echo "[{$label}] {$msg}{$received} | {$perfdata}\n";
            exit($exitCode);
        }

        // --reset-on-ok: if the absolute most recent trap is OK-level, force OK
        if ($resetOnOk && $lastReceived !== null) {
            [, $lastExitCode] = $this->_sevToIcingaState($lastReceived['severity'] ?? 'unknown');
            if ($lastExitCode === 0) {
                $msg      = $lastReceived['message'] ?? $lastReceived['trap_name'] ?? '';
                $received = $lastReceived['received_at'] !== ''
                    ? ' (Received: ' . substr($lastReceived['received_at'], 0, 19) . ')'
                    : '';
                echo "[OK] {$msg}{$received} | {$perfdata}\n";
                exit(0);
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
            exit($overallExitCode);
        }

        // Verbose: one line per trap, worst severity first; perfdata on first line only
        usort($matched, fn($a, $b) => $b['sevNum'] <=> $a['sevNum']);
        $first = true;
        foreach ($matched as $t) {
            [$label] = $this->_sevToIcingaState($t['sev']);
            $msg      = $t['msg'] !== '' ? $t['msg'] : '(no message)';
            $received = $t['time'] !== '' ? " (Received: {$t['time']})" : '';
            if ($first) {
                echo "[{$label}] {$msg}{$received} | {$perfdata}\n";
                $first = false;
            } else {
                echo "[{$label}] {$msg}{$received}\n";
            }
        }
        exit($overallExitCode);
    }

    /** Collapse newlines and runs of whitespace so messages stay on a single output line. */
    private function _oneliner(string $msg): string
    {
        return trim(preg_replace('/\s+/', ' ', str_replace(["\r\n", "\r", "\n"], ' ', $msg)));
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
            echo "UNKNOWN: DB connection failed: " . $e->getMessage() . "\n";
            exit(3);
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

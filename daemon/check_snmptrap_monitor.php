#!/usr/bin/env php
<?php
declare(strict_types=1);
/**
 * check_snmptrap_monitor.php
 * Icinga / Nagios check plugin for icingaweb2-module-snmptraps.
 *
 * Loads a monitoring rule from the snmptrap_monitor table (or accepts inline
 * parameters) and returns an Icinga-compatible exit code based on the
 * severity of unacknowledged traps within the configured lookback window.
 *
 * Exit codes: 0=OK  1=WARNING  2=CRITICAL  3=UNKNOWN
 *
 * Usage:
 *   check_snmptrap_monitor.php --config /etc/icingaweb2/modules/snmptraps/config.ini --id 1
 *   check_snmptrap_monitor.php --config ... --name "Firewall Cluster"
 *   check_snmptrap_monitor.php --config ... --host "192.168.1.*" --lookback 24
 *
 * Requirements: PHP CLI, pdo, pdo_mysql (or pdo_pgsql)
 */

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------
function plugin_exit(int $code, string $status, string $msg, array $perfdata = []): void
{
    $perf = '';
    if (!empty($perfdata)) {
        $perf = ' | ' . implode(' ', $perfdata);
    }
    echo $status . ': ' . $msg . $perf . "\n";
    exit($code);
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------
$opts   = [];
$argv_c = array_slice($argv ?? [], 1);
while ($argv_c) {
    $a = array_shift($argv_c);
    foreach (['--config', '--id', '--name', '--host', '--oid-filter',
              '--min-severity', '--lookback', '--all-traps'] as $flag) {
        if ($a === $flag) {
            $opts[ltrim($flag, '-')] = array_shift($argv_c) ?? '';
            continue 2;
        }
        if (strpos($a, $flag . '=') === 0) {
            $opts[ltrim($flag, '-')] = substr($a, strlen($flag) + 1);
            continue 2;
        }
    }
    if ($a === '--all-traps') {
        $opts['all-traps'] = true;
        continue;
    }
    if ($a === '--help' || $a === '-h') {
        echo <<<'HELP'
Usage: check_snmptrap_monitor.php [OPTIONS]

Options (load from DB rule):
  --config PATH       Path to module config.ini [default: /etc/icingaweb2/modules/snmptraps/config.ini]
  --id    ID          Monitor rule ID (from snmptrap_monitor table)
  --name  NAME        Monitor rule name

Options (inline, no DB rule needed):
  --host          PATTERN  Host IP/hostname pattern to match (can repeat, OR logic)
  --oid-filter    PREFIX   Only count traps whose OID starts with PREFIX
  --min-severity  LEVEL    info|warning|critical|unknown  [default: info]
  --lookback      HOURS    Look back this many hours [default: 24]
  --all-traps              Count all traps (not just unacknowledged)

HELP;
        exit(3);
    }
}

$configPath = $opts['config'] ?? '/etc/icingaweb2/modules/snmptraps/config.ini';

// ---------------------------------------------------------------------------
// Load database config
// ---------------------------------------------------------------------------
if (!is_readable($configPath)) {
    plugin_exit(3, 'UNKNOWN', 'Config file not readable: ' . $configPath);
}

$ini = parse_ini_file($configPath, true, INI_SCANNER_RAW);
if ($ini === false) {
    plugin_exit(3, 'UNKNOWN', 'Failed to parse config file: ' . $configPath);
}

$dbCfg = $ini['database'] ?? [];
$type  = strtolower($dbCfg['type'] ?? 'mysql');
$host  = $dbCfg['host']     ?? 'localhost';
$port  = (int)($dbCfg['port'] ?? 3306);
$name  = $dbCfg['dbname']   ?? 'icingaweb2';
$user  = $dbCfg['username'] ?? '';
$pass  = $dbCfg['password'] ?? '';

try {
    if (in_array($type, ['mysql', 'mariadb'], true)) {
        $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
    } else {
        $dsn = "pgsql:host={$host};port={$port};dbname={$name}";
    }
    $pdo = new \PDO($dsn, $user, $pass, [
        \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
        \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
    ]);
} catch (\PDOException $e) {
    plugin_exit(3, 'UNKNOWN', 'DB connection failed: ' . $e->getMessage());
}

// ---------------------------------------------------------------------------
// Determine check parameters (from DB rule or inline options)
// ---------------------------------------------------------------------------
$hostPatterns  = [];
$trapOidFilter = null;
$minSeverity   = 'info';
$lookbackHours = 2;
$onlyUnacked   = true;
$ruleName      = '';

if (isset($opts['id']) || isset($opts['name'])) {
    // Load from monitor rule table
    if (isset($opts['id'])) {
        $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE id = ?');
        $stmt->execute([(int)$opts['id']]);
    } else {
        $stmt = $pdo->prepare('SELECT * FROM snmptrap_monitor WHERE name = ?');
        $stmt->execute([$opts['name']]);
    }
    $rule = $stmt->fetch();
    if (!$rule) {
        plugin_exit(3, 'UNKNOWN', 'Monitor rule not found');
    }
    if (!$rule['enabled']) {
        plugin_exit(3, 'UNKNOWN', 'Monitor rule is disabled');
    }
    $patterns     = is_string($rule['host_patterns'])
        ? (json_decode($rule['host_patterns'], true) ?? [])
        : (array)$rule['host_patterns'];
    $hostPatterns  = $patterns;
    $trapOidFilter = $rule['trap_oid_filter'] ?: null;
    $minSeverity   = $rule['min_severity']    ?? 'info';
    $lookbackHours = (int)($rule['lookback_hours'] ?? 2);
    $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
    $ruleName      = $rule['name'];
} elseif (isset($opts['host'])) {
    $hostPatterns  = [$opts['host']];
    $trapOidFilter = $opts['oid-filter'] ?? null;
    $minSeverity   = $opts['min-severity'] ?? 'info';
    $lookbackHours = (int)($opts['lookback'] ?? 24);
    $onlyUnacked   = !isset($opts['all-traps']);
    $ruleName      = $opts['host'];
} else {
    plugin_exit(3, 'UNKNOWN', 'Specify --id, --name, or --host. Use --help for usage.');
}

if (empty($hostPatterns)) {
    plugin_exit(3, 'UNKNOWN', 'No host patterns defined in monitor rule');
}

// ---------------------------------------------------------------------------
// Fetch recent traps from the database
// ---------------------------------------------------------------------------
$severityOrder = ['info' => 0, 'warning' => 1, 'critical' => 2, 'unknown' => 3];
$minSevNum     = $severityOrder[$minSeverity] ?? 0;

// Calculate the cutoff timestamp in PHP — works for both MySQL and PostgreSQL
$since = date('Y-m-d H:i:s', time() - $lookbackHours * 3600);

$sql = 'SELECT host_address, host_name, trap_oid, severity FROM snmptrap'
     . ' WHERE received_at >= ?';

$params = [$since];

if ($onlyUnacked) {
    $sql .= ' AND acknowledged = 0';
}

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$allTraps = $stmt->fetchAll();

// ---------------------------------------------------------------------------
// Match traps against host patterns
// ---------------------------------------------------------------------------
function matchPattern(string $pattern, string $value): bool
{
    if ($pattern === '' || $value === '') {
        return false;
    }
    if ($pattern === '*') {
        return true;
    }
    // CIDR /24 → startswith first three octets
    if (preg_match('|^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/24$|', $pattern, $m)) {
        return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
    }
    // CIDR /16 → startswith first two octets
    if (preg_match('|^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}/16$|', $pattern, $m)) {
        return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
    }
    // Glob-style wildcard: 10.0.0.*
    if (strpos($pattern, '*') !== false) {
        $regex = '/' . str_replace(['.', '*'], ['\.', '.*'], preg_quote($pattern, '/')) . '/';
        return (bool)@preg_match($regex, $value);
    }
    // Exact match
    return $value === $pattern;
}

$counts = ['critical' => 0, 'warning' => 0, 'unknown' => 0, 'info' => 0];
$matched = 0;

foreach ($allTraps as $trap) {
    // Check if this trap's severity meets the minimum
    $trapSevNum = $severityOrder[$trap['severity']] ?? 0;
    if ($trapSevNum < $minSevNum) {
        continue;
    }

    // Check if trap OID matches the filter
    if ($trapOidFilter !== null) {
        $trapOid = $trap['trap_oid'] ?? '';
        if (strncmp($trapOid, $trapOidFilter, strlen($trapOidFilter)) !== 0) {
            continue;
        }
    }

    // Check host patterns against host_address and host_name
    $hostAddr = $trap['host_address'] ?? '';
    $hostName = $trap['host_name']    ?? '';
    $hostMatch = false;
    foreach ($hostPatterns as $pattern) {
        if (matchPattern($pattern, $hostAddr) || ($hostName && matchPattern($pattern, $hostName))) {
            $hostMatch = true;
            break;
        }
    }
    if (!$hostMatch) {
        continue;
    }

    $matched++;
    $sev = $trap['severity'] ?? 'info';
    if (isset($counts[$sev])) {
        $counts[$sev]++;
    } else {
        $counts['unknown']++;
    }
}

// ---------------------------------------------------------------------------
// Determine exit code and output
// ---------------------------------------------------------------------------
$perfdata = [
    'traps_critical=' . $counts['critical'],
    'traps_warning='  . $counts['warning'],
    'traps_unknown='  . $counts['unknown'],
    'traps_info='     . $counts['info'],
    'traps_total='    . $matched,
];

$window = "last {$lookbackHours}h" . ($onlyUnacked ? ', unacked' : '');
$label  = $ruleName ? '"' . $ruleName . '"' : implode(', ', $hostPatterns);

if ($counts['critical'] > 0) {
    plugin_exit(2, 'CRITICAL',
        "{$label}: {$counts['critical']} critical, {$counts['warning']} warning"
        . " ({$window})", $perfdata);
}

if ($counts['warning'] > 0 || $counts['unknown'] > 0) {
    plugin_exit(1, 'WARNING',
        "{$label}: {$counts['warning']} warning, {$counts['unknown']} unknown"
        . " ({$window})", $perfdata);
}

if ($matched > 0) {
    plugin_exit(0, 'OK',
        "{$label}: {$counts['info']} info trap(s) ({$window})", $perfdata);
}

plugin_exit(0, 'OK',
    "{$label}: no matching traps ({$window})", $perfdata);

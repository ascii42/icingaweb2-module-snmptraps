<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Web\Controller;

/**
 * HTTP ingest API for satellite/agent-based trap forwarders.
 *
 * Authentication: IcingaWeb2 HTTP Basic auth with a dedicated machine user
 * that has the 'snmptraps/ingest' permission.
 *
 * --- Ingest endpoint ---
 * POST /icingaweb2/snmptraps/api/ingest
 * Content-Type: application/json
 * Authorization: Basic base64(username:password)
 *
 * {
 *   "satellite_id": "sat-prod-01",
 *   "host_address": "192.168.1.1",
 *   "trap_oid":     "1.3.6.1.4.1.9.9.187.0.0.1",
 *   "community":    "public",
 *   "varbinds": [
 *     {"oid": "1.3.6.1.2.1.1.3.0", "value": "123456"}
 *   ]
 * }
 *
 * Response: {"ok": true}  |  {"ok": true, "deduped": true}  |  {"error": "..."}
 *
 * --- Beacon endpoint ---
 * POST /icingaweb2/snmptraps/api/beacon
 * Content-Type: application/json
 * Authorization: Basic base64(username:password)
 *
 * {
 *   "satellite_id": "sat-prod-01",
 *   "version":      "1.0",
 *   "hostname":     "satellite.example.com"
 * }
 *
 * Response: {"ok": true}  |  {"error": "..."}
 */
class ApiController extends Controller
{
    public function init(): void
    {
        // IcingaWeb2 handles session/Basic auth before this runs.
        // Permission is checked inside each action to return JSON instead of an HTML redirect.
    }

    // -------------------------------------------------------------------------
    // POST /snmptraps/api/ingest
    // -------------------------------------------------------------------------
    public function ingestAction(): void
    {
        $this->prepareApiResponse();

        if (!$this->hasPermission('snmptraps/ingest')) {
            $this->apiError(403, 'Forbidden: snmptraps/ingest permission required');
            return;
        }
        if (!$this->getRequest()->isPost()) {
            $this->apiError(405, 'Method not allowed');
            return;
        }

        $data = $this->parseJsonBody();
        if ($data === null) {
            $this->apiError(400, 'Invalid JSON body');
            return;
        }

        $satelliteId = trim($data['satellite_id'] ?? '');
        $hostAddress = trim($data['host_address'] ?? '');
        $trapOid     = trim($data['trap_oid'] ?? '');
        $community   = trim($data['community'] ?? '');
        $varbinds    = is_array($data['varbinds'] ?? null) ? $data['varbinds'] : [];
        $snmpVersion = (int)($data['snmp_version'] ?? 2);
        if (!in_array($snmpVersion, [1, 2, 3], true)) {
            $snmpVersion = 2;
        }

        if ($hostAddress === '' || $trapOid === '') {
            $this->apiError(422, 'host_address and trap_oid are required');
            return;
        }

        try {
            $cfg     = Config::module('snmptraps');
            $pdo     = $this->buildPdo($cfg->getSection('database'));
            $isPg    = strtolower($cfg->get('database', 'type', 'mysql')) === 'pgsql';
            $sourceIp = $this->getRequest()->getServer('REMOTE_ADDR', '');

            // Check per-version accept flags (default: enabled)
            $versionKey = ['', 'accept_v1', 'accept_v2c', 'accept_v3'][$snmpVersion];
            if ($cfg->get('daemon', $versionKey, '1') === '0') {
                $this->apiError(403, "SNMPv{$snmpVersion} traps are disabled");
                return;
            }

            $deduped = $this->insertTrap($pdo, $isPg, $satelliteId, $hostAddress, $trapOid, $community, $varbinds, $snmpVersion);

            $this->autoResolveTrap($pdo, $trapOid, $hostAddress, $varbinds);

            if ($satelliteId !== '') {
                $this->upsertSatellite($pdo, $isPg, $satelliteId, $sourceIp, null, true);
            }

            echo json_encode(['ok' => true, 'deduped' => $deduped]);
        } catch (\Exception $e) {
            $this->apiError(500, $e->getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // POST /snmptraps/api/beacon
    // -------------------------------------------------------------------------
    public function beaconAction(): void
    {
        $this->prepareApiResponse();

        if (!$this->hasPermission('snmptraps/ingest')) {
            $this->apiError(403, 'Forbidden: snmptraps/ingest permission required');
            return;
        }
        if (!$this->getRequest()->isPost()) {
            $this->apiError(405, 'Method not allowed');
            return;
        }

        $data = $this->parseJsonBody();
        if ($data === null) {
            $this->apiError(400, 'Invalid JSON body');
            return;
        }

        $satelliteId = trim($data['satellite_id'] ?? '');
        if ($satelliteId === '') {
            $this->apiError(422, 'satellite_id is required');
            return;
        }

        try {
            $cfg      = Config::module('snmptraps');
            $pdo      = $this->buildPdo($cfg->getSection('database'));
            $isPg     = strtolower($cfg->get('database', 'type', 'mysql')) === 'pgsql';
            $sourceIp = $this->getRequest()->getServer('REMOTE_ADDR', '');
            $version  = trim($data['version'] ?? '');

            $this->upsertSatellite($pdo, $isPg, $satelliteId, $sourceIp, $version ?: null, false);

            $satConfig = $this->buildSatelliteConfig($pdo, $cfg);

            echo json_encode(['ok' => true, 'config' => $satConfig]);
        } catch (\Exception $e) {
            $this->apiError(500, $e->getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Build config payload for satellite pre-filtering
    // -------------------------------------------------------------------------
    private function buildSatelliteConfig(\PDO $pdo, $cfg): array
    {
        $rows = $pdo->query(
            "SELECT id, name, priority, action, action_param, match_mode, conditions
               FROM snmptrap_filter
              WHERE enabled = 1
              ORDER BY priority ASC"
        )->fetchAll(\PDO::FETCH_ASSOC);

        $rules = [];
        foreach ($rows as $row) {
            $row['conditions'] = is_string($row['conditions'])
                ? (json_decode($row['conditions'], true) ?? [])
                : (array) $row['conditions'];
            $rules[] = $row;
        }

        $payload = [
            'accept_v1'    => $cfg->get('daemon', 'accept_v1',  '1') !== '0',
            'accept_v2c'   => $cfg->get('daemon', 'accept_v2c', '1') !== '0',
            'accept_v3'    => $cfg->get('daemon', 'accept_v3',  '1') !== '0',
            'filter_rules' => $rules,
        ];
        $payload['hash'] = md5(json_encode($payload));
        return $payload;
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private function prepareApiResponse(): void
    {
        $this->_helper->layout->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $this->getResponse()->setHeader('Content-Type', 'application/json', true);
    }

    private function apiError(int $code, string $message): void
    {
        $this->getResponse()->setHttpResponseCode($code);
        echo json_encode(['error' => $message]);
    }

    private function parseJsonBody(): ?array
    {
        $body = $this->getRequest()->getRawBody();
        $data = @json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    private function insertTrap(
        \PDO   $pdo,
        bool   $isPg,
        string $satelliteId,
        string $hostAddress,
        string $trapOid,
        string $community,
        array  $varbinds,
        int    $snmpVersion = 2
    ): bool {
        $falseLit = $isPg ? 'FALSE' : '0';

        // Resolve trap name from oid_map / oid_override
        $trapName = $trapOid;
        $stmtName = $pdo->prepare(
            "SELECT COALESCE(NULLIF(oo.display_name,''), om.name) AS name
               FROM snmptrap_oid_map om
               LEFT JOIN snmptrap_oid_override oo ON oo.oid = om.oid
              WHERE om.oid = ?"
        );
        $stmtName->execute([$trapOid]);
        $row = $stmtName->fetch(\PDO::FETCH_ASSOC);
        if ($row && !empty($row['name'])) {
            $trapName = $row['name'];
        }

        $fingerprint = sha1($hostAddress . '|' . $trapOid);
        $satParam    = $satelliteId !== '' ? $satelliteId : null;

        // Deduplication: bump counter on open existing trap with same fingerprint
        $stmtChk = $pdo->prepare(
            "SELECT id FROM snmptrap WHERE fingerprint = ? AND acknowledged = {$falseLit} LIMIT 1"
        );
        $stmtChk->execute([$fingerprint]);
        $existing = $stmtChk->fetch(\PDO::FETCH_ASSOC);
        if ($existing) {
            $pdo->prepare(
                "UPDATE snmptrap SET event_count = event_count + 1, last_seen_at = NOW() WHERE id = ?"
            )->execute([$existing['id']]);
            return true;
        }

        // Derive severity: name heuristics first, then filter rules
        $severity = $this->nameBasedSeverity($trapName) ?? 'info';
        $severity = $this->applyFilterRules($pdo, $trapName, $trapOid, $community, $hostAddress, $severity, $varbinds);
        if ($severity === 'drop') {
            return true;   // silently drop — report as deduped so the sender doesn't retry
        }

        // Insert new trap
        $pdo->prepare(
            "INSERT INTO snmptrap
               (host_address, host_name, community, snmp_version, trap_oid, trap_name, severity,
                received_at, acknowledged, fingerprint, event_count, last_seen_at, satellite)
             VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), {$falseLit}, ?, 1, NULL, ?)"
        )->execute([$hostAddress, $hostAddress, $community, $snmpVersion, $trapOid, $trapName, $severity, $fingerprint, $satParam]);

        $trapId = $isPg
            ? (int) $pdo->query("SELECT lastval()")->fetchColumn()
            : (int) $pdo->lastInsertId();

        if ($trapId > 0 && !empty($varbinds)) {
            $stmtVb  = $pdo->prepare(
                "INSERT INTO snmptrap_varbind (trap_id, position, oid, oid_name, value) VALUES (?, ?, ?, ?, ?)"
            );
            $stmtOid = $pdo->prepare("SELECT name FROM snmptrap_oid_map WHERE oid = ?");
            $pos = 0;
            foreach ($varbinds as $vb) {
                if (!is_array($vb)) {
                    continue;
                }
                $vbOid = trim($vb['oid'] ?? '');
                if ($vbOid === '') {
                    continue;
                }
                $stmtOid->execute([$vbOid]);
                $nameRow = $stmtOid->fetch(\PDO::FETCH_ASSOC);
                $stmtVb->execute([$trapId, $pos++, $vbOid, $nameRow ? $nameRow['name'] : $vbOid, $vb['value'] ?? '']);
            }
        }

        return false;
    }

    private function nameBasedSeverity(string $trapName): ?string
    {
        if ($trapName === '' || str_starts_with($trapName, '1.3.6')) {
            return null;
        }
        $lower = strtolower($trapName);
        $okWords   = ['linkup', 'tunup', 'vpnup', 'portup', 'ifup', 'recover', 'restored',
                      'established', 'connected', 'resume', 'clear'];
        $critWords = ['halt', 'emergency', 'crash', 'fatal', 'unreachable', 'offline'];
        $warnWords = ['down', 'fail', 'error', 'alarm', 'loss', 'timeout', 'cold', 'warm',
                      'auth', 'exceed', 'thresh', 'flap', 'degrad', 'mismatch', 'expire',
                      'drop', 'denied', 'reject', 'warn', 'miss', 'overheat', 'overtemp',
                      'overflow', 'removed', 'lost'];
        foreach ($okWords   as $w) { if (str_contains($lower, $w)) return 'info';     }
        foreach ($critWords as $w) { if (str_contains($lower, $w)) return 'critical'; }
        foreach ($warnWords as $w) { if (str_contains($lower, $w)) return 'warning';  }
        return null;
    }

    private function applyFilterRules(
        \PDO   $pdo,
        string $trapName,
        string $trapOid,
        string $community,
        string $hostAddress,
        string $currentSeverity,
        array  $varbinds
    ): string {
        try {
            $rows = $pdo->query(
                "SELECT conditions, action, action_param, match_mode
                   FROM snmptrap_filter
                  WHERE enabled = 1
                  ORDER BY priority ASC"
            )->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Exception $e) {
            return $currentSeverity;
        }

        $fields = [
            'trap_name'    => $trapName,
            'trap_oid'     => $trapOid,
            'community'    => $community,
            'host_address' => $hostAddress,
        ];

        $severitySet = false;
        foreach ($rows as $row) {
            $conditions = @json_decode((string)($row['conditions'] ?? ''), true);
            if (!is_array($conditions) || empty($conditions)) {
                continue;
            }
            $matchMode = ($row['match_mode'] ?? 'all') === 'any' ? 'any' : 'all';
            $match = ($matchMode === 'all');   // all=true until a fail; any=false until a pass
            foreach ($conditions as $cond) {
                $field    = $cond['field']    ?? '';
                $operator = $cond['operator'] ?? '';
                $expected = (string)($cond['value'] ?? '');
                $actual   = (string)($fields[$field] ?? '');
                switch ($operator) {
                    case 'eq':
                    case 'equals':     $ok = strcasecmp($actual, $expected) === 0; break;
                    case 'ne':         $ok = strcasecmp($actual, $expected) !== 0; break;
                    case 'contains':   $ok = stripos($actual, $expected) !== false; break;
                    case 'startswith': $ok = strncasecmp($actual, $expected, strlen($expected)) === 0; break;
                    case 'endswith':   $ok = strcasecmp(substr($actual, -strlen($expected)), $expected) === 0; break;
                    case 'regex':
                        $ok = @preg_match('/' . str_replace('/', '\/', $expected) . '/i', $actual) === 1;
                        break;
                    case 'lt':         $ok = is_numeric($actual) && is_numeric($expected) && (float)$actual <  (float)$expected; break;
                    case 'lte':        $ok = is_numeric($actual) && is_numeric($expected) && (float)$actual <= (float)$expected; break;
                    case 'gt':         $ok = is_numeric($actual) && is_numeric($expected) && (float)$actual >  (float)$expected; break;
                    case 'gte':        $ok = is_numeric($actual) && is_numeric($expected) && (float)$actual >= (float)$expected; break;
                    default:           $ok = false;
                }
                if ($matchMode === 'all' && !$ok) { $match = false; break; }
                if ($matchMode === 'any' &&  $ok) { $match = true;  break; }
            }
            if (!$match) {
                continue;
            }
            $action = $row['action']       ?? '';
            $param  = $row['action_param'] ?? '';
            if ($action === 'set_severity' && $param !== '' && $param !== null && !$severitySet) {
                $currentSeverity = $param;
                $severitySet = true;
            } elseif ($action === 'drop') {
                return 'drop';
            }
        }
        return $currentSeverity;
    }

    private function autoResolveTrap(\PDO $pdo, string $trapOid, string $hostAddress, array $varbinds): void
    {
        try {
            $st = $pdo->prepare(
                'SELECT resolves_oid, resolve_varbind FROM snmptrap_oid_override'
                . ' WHERE oid = ? AND resolves_oid IS NOT NULL'
            );
            $st->execute([$trapOid]);
            $row = $st->fetch(\PDO::FETCH_ASSOC);
            if (!$row) {
                return;
            }
            $resolvesOid    = (string)$row['resolves_oid'];
            $resolveVarbind = $row['resolve_varbind'] ?: null;
            $now            = date('Y-m-d H:i:s');

            // Parse comma-separated varbind keys
            $vbKeys = $resolveVarbind
                ? array_values(array_filter(array_map('trim', explode(',', $resolveVarbind))))
                : [];

            if (!empty($vbKeys)) {
                $matchValues = [];
                foreach ($vbKeys as $vbKey) {
                    $found = null;
                    foreach ($varbinds as $vb) {
                        if (!is_array($vb)) continue;
                        $vbOid  = trim($vb['oid'] ?? '');
                        $vbName = trim($vb['oid_name'] ?? $vb['name'] ?? '');
                        if ($vbOid === $vbKey || $vbName === $vbKey) {
                            $found = (string)($vb['value'] ?? '');
                            break;
                        }
                    }
                    if ($found === null) {
                        return; // Required varbind absent in recovery trap
                    }
                    $matchValues[$vbKey] = $found;
                }

                $existsClauses = [];
                $params = [$hostAddress, $resolvesOid, $resolvesOid];
                foreach ($matchValues as $vbKey => $matchValue) {
                    $existsClauses[] = 'EXISTS (SELECT 1 FROM snmptrap_varbind v'
                        . ' WHERE v.trap_id = s.id'
                        . '   AND (v.oid = ? OR v.oid_name = ?)'
                        . '   AND v.value = ?)';
                    array_push($params, $vbKey, $vbKey, $matchValue);
                }

                $st2 = $pdo->prepare(
                    'SELECT s.id FROM snmptrap s'
                    . ' WHERE s.host_address = ?'
                    . '   AND (s.trap_oid = ? OR s.trap_name = ?)'
                    . '   AND s.acknowledged = 0'
                    . '   AND ' . implode(' AND ', $existsClauses)
                );
                $st2->execute($params);
            } else {
                $st2 = $pdo->prepare(
                    'SELECT id FROM snmptrap'
                    . ' WHERE host_address = ?'
                    . '   AND (trap_oid = ? OR trap_name = ?)'
                    . '   AND acknowledged = 0'
                );
                $st2->execute([$hostAddress, $resolvesOid, $resolvesOid]);
            }

            $ids = $st2->fetchAll(\PDO::FETCH_COLUMN);
            if (!empty($ids)) {
                $placeholders = implode(',', array_fill(0, count($ids), '?'));
                $pdo->prepare(
                    "UPDATE snmptrap SET acknowledged = 1, acknowledged_by = 'auto-resolve',"
                    . " acknowledged_at = ? WHERE id IN ({$placeholders})"
                )->execute(array_merge([$now], $ids));
            }
        } catch (\Exception $_) {
            // Non-critical — don't fail the ingest on auto-resolve errors
        }
    }

    private function upsertSatellite(
        \PDO    $pdo,
        bool    $isPg,
        string  $satelliteId,
        string  $sourceIp,
        ?string $version,
        bool    $isTrap        // true = trap ingest, false = beacon
    ): void {
        $versionParam = $version !== '' ? $version : null;

        if ($isPg) {
            if ($isTrap) {
                $pdo->prepare(
                    "INSERT INTO snmptrap_satellite (satellite_id, last_seen_at, last_ip, trap_count, created_at)
                     VALUES (?, NOW(), ?, 1, NOW())
                     ON CONFLICT (satellite_id) DO UPDATE
                       SET last_seen_at = NOW(),
                           last_ip      = EXCLUDED.last_ip,
                           trap_count   = snmptrap_satellite.trap_count + 1"
                )->execute([$satelliteId, $sourceIp]);
            } else {
                $pdo->prepare(
                    "INSERT INTO snmptrap_satellite (satellite_id, last_beacon_at, last_ip, version, trap_count, created_at)
                     VALUES (?, NOW(), ?, ?, 0, NOW())
                     ON CONFLICT (satellite_id) DO UPDATE
                       SET last_beacon_at = NOW(),
                           last_ip        = EXCLUDED.last_ip,
                           version        = COALESCE(EXCLUDED.version, snmptrap_satellite.version)"
                )->execute([$satelliteId, $sourceIp, $versionParam]);
            }
        } else {
            if ($isTrap) {
                $pdo->prepare(
                    "INSERT INTO snmptrap_satellite (satellite_id, last_seen_at, last_ip, trap_count, created_at)
                     VALUES (?, NOW(), ?, 1, NOW())
                     ON DUPLICATE KEY UPDATE
                       last_seen_at = NOW(),
                       last_ip      = VALUES(last_ip),
                       trap_count   = trap_count + 1"
                )->execute([$satelliteId, $sourceIp]);
            } else {
                $pdo->prepare(
                    "INSERT INTO snmptrap_satellite (satellite_id, last_beacon_at, last_ip, version, trap_count, created_at)
                     VALUES (?, NOW(), ?, ?, 0, NOW())
                     ON DUPLICATE KEY UPDATE
                       last_beacon_at = NOW(),
                       last_ip        = VALUES(last_ip),
                       version        = COALESCE(VALUES(version), version)"
                )->execute([$satelliteId, $sourceIp, $versionParam]);
            }
        }
    }

    private function buildPdo($dbSec): \PDO
    {
        $type = strtolower($dbSec->get('type', 'mysql'));
        $host = $dbSec->get('host', 'localhost');
        $port = (int) $dbSec->get('port', 3306);
        $name = $dbSec->get('dbname', '');
        $user = $dbSec->get('username', '');
        $pass = $dbSec->get('password', '');

        if (in_array($type, ['mysql', 'mariadb'])) {
            $dsn  = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ];
        } else {
            $dsn  = "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=5";
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ];
        }

        return new \PDO($dsn, $user, $pass, $opts);
    }
}

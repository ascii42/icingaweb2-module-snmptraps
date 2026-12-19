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

        if ($hostAddress === '' || $trapOid === '') {
            $this->apiError(422, 'host_address and trap_oid are required');
            return;
        }

        try {
            $cfg     = Config::module('snmptraps');
            $pdo     = $this->buildPdo($cfg->getSection('database'));
            $isPg    = strtolower($cfg->get('database', 'type', 'mysql')) === 'pgsql';
            $sourceIp = $this->getRequest()->getServer('REMOTE_ADDR', '');

            $deduped = $this->insertTrap($pdo, $isPg, $satelliteId, $hostAddress, $trapOid, $community, $varbinds);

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

            echo json_encode(['ok' => true]);
        } catch (\Exception $e) {
            $this->apiError(500, $e->getMessage());
        }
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
        array  $varbinds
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

        // Insert new trap
        $pdo->prepare(
            "INSERT INTO snmptrap
               (host_address, host_name, community, trap_oid, trap_name, severity,
                received_at, acknowledged, fingerprint, event_count, last_seen_at, satellite)
             VALUES (?, ?, ?, ?, ?, 'unknown', NOW(), {$falseLit}, ?, 1, NULL, ?)"
        )->execute([$hostAddress, $hostAddress, $community, $trapOid, $trapName, $fingerprint, $satParam]);

        $trapId = $isPg
            ? (int) $pdo->query("SELECT lastval()")->fetchColumn()
            : (int) $pdo->lastInsertId();

        if ($trapId > 0 && !empty($varbinds)) {
            $stmtVb  = $pdo->prepare(
                "INSERT INTO snmptrap_varbind (trap_id, oid, oid_name, value) VALUES (?, ?, ?, ?)"
            );
            $stmtOid = $pdo->prepare("SELECT name FROM snmptrap_oid_map WHERE oid = ?");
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
                $stmtVb->execute([$trapId, $vbOid, $nameRow ? $nameRow['name'] : $vbOid, $vb['value'] ?? '']);
            }
        }

        return false;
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

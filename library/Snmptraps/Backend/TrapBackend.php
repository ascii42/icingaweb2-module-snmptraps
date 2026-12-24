<?php

namespace Icinga\Module\Snmptraps\Backend;

use Icinga\Application\Config;

/**
 * Data-access layer for SNMP traps — wraps the database connection
 * and provides query helpers used by all controllers.
 */
class TrapBackend
{
    /** @var \Zend_Db_Adapter_Abstract */
    protected $db;

    /** @var string  'mysql' or 'pgsql' */
    protected $dbType = 'mysql';

    public function __construct(\Zend_Db_Adapter_Abstract $db, string $dbType = 'mysql')
    {
        $this->db     = $db;
        $this->dbType = $dbType;
    }

    protected function isPgsql(): bool
    {
        return $this->dbType === 'pgsql';
    }

    public function isPgsqlPublic(): bool
    {
        return $this->isPgsql();
    }

    // -------------------------------------------------------------------------
    // Factory
    // -------------------------------------------------------------------------

    public static function fromConfig(): self
    {
        $cfg  = Config::module('snmptraps');
        $sec  = $cfg->getSection('database');
        $type = strtolower($sec->get('type', 'mysql'));

        if (in_array($type, ['mysql', 'mariadb'])) {
            $adapter = 'Pdo_Mysql';
            $params  = [
                'host'     => $sec->get('host', 'localhost'),
                'port'     => (int)$sec->get('port', 3306),
                'dbname'   => $sec->get('dbname', 'icingaweb2'),
                'username' => $sec->get('username', ''),
                'password' => $sec->get('password', ''),
                'charset'  => 'utf8mb4',
                'driver_options' => [\PDO::MYSQL_ATTR_FOUND_ROWS => true],
            ];
        } else {
            $adapter = 'Pdo_Pgsql';
            $params  = [
                'host'     => $sec->get('host', 'localhost'),
                'port'     => (int)$sec->get('port', 5432),
                'dbname'   => $sec->get('dbname', 'icingaweb2'),
                'username' => $sec->get('username', ''),
                'password' => $sec->get('password', ''),
            ];
        }

        $db = \Zend_Db::factory($adapter, $params);
        $db->setFetchMode(\Zend_Db::FETCH_ASSOC);
        return new static($db, in_array($type, ['mysql', 'mariadb']) ? 'mysql' : 'pgsql');
    }

    public function getDb(): \Zend_Db_Adapter_Abstract
    {
        return $this->db;
    }

    // -------------------------------------------------------------------------
    // Trap queries
    // -------------------------------------------------------------------------

    /**
     * Return a Zend_Db_Select for the trap list, with optional column filters.
     *
     * @param array $filters  Associative array of column => value filters
     * @param string|null $search  Free-text search (host, trap_name, message)
     */
    public function selectTraps(array $filters = [], ?string $search = null): \Zend_Db_Select
    {
        $tagsExpr = $this->isPgsql()
            ? "(SELECT STRING_AGG(tag, ',' ORDER BY tag) FROM snmptrap_tag WHERE trap_id = t.id)"
            : "(SELECT GROUP_CONCAT(tag ORDER BY tag SEPARATOR ',') FROM snmptrap_tag WHERE trap_id = t.id)";

        $select = $this->db->select()
            ->from(['t' => 'snmptrap'], [
                'id', 'received_at', 'host_address', 'host_name',
                'community', 'snmp_version', 'trap_oid',
                'trap_name' => new \Zend_Db_Expr(
                    "COALESCE(NULLIF(oo.display_name,''), NULLIF(om.name,''), t.trap_name, t.trap_oid)"
                ),
                'severity' => new \Zend_Db_Expr("COALESCE(NULLIF(oo.severity,''), t.severity)"),
                'message', 'acknowledged', 'acknowledged_by',
                'acknowledged_at', 'event_count', 'last_seen_at', 'satellite',
                'tags' => new \Zend_Db_Expr($tagsExpr),
            ])
            ->joinLeft(['oo' => 'snmptrap_oid_override'], 't.trap_oid = oo.oid', [])
            ->joinLeft(['om' => 'snmptrap_oid_map'],      't.trap_oid = om.oid', [])
            ->where('t.delete_pending = 0')
            ->order(new \Zend_Db_Expr('COALESCE(t.last_seen_at, t.received_at) DESC'));

        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $select->where("t.{$col} = ?", $val);
            }
        }

        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $select->where(
                $this->db->quoteInto('t.host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('t.host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('t.trap_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('t.trap_oid LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('t.message LIKE ?', $like)
            );
        }

        return $select;
    }

    public function fetchTrap(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('snmptrap')->where('id = ?', $id)
        );
        if (!$row) return null;
        $row = (array) $row;
        $tags = $this->db->fetchCol(
            $this->db->select()->from('snmptrap_tag', ['tag'])->where('trap_id = ?', $id)->order('tag')
        );
        $row['tags'] = $tags ? implode(',', $tags) : null;
        // Live-resolve name from current override/map tables so old traps benefit from new MIB uploads
        $liveResolved = $this->resolveOidName($row['trap_oid']);
        if ($liveResolved !== null) {
            $row['trap_name'] = $liveResolved;
        } elseif (empty($row['trap_name'])) {
            $row['trap_name'] = $row['trap_oid'];
        }
        return $row;
    }

    public function fetchVarbinds(int $trapId): array
    {
        $rows = $this->db->fetchAll(
            $this->db->select()
                ->from('snmptrap_varbind')
                ->where('trap_id = ?', $trapId)
                ->order('position ASC')
        );
        return array_map(function ($vb) {
            $vb = (array) $vb;
            $resolved = $this->resolveOidName($vb['oid']);
            if ($resolved !== null) {
                $vb['oid_name'] = $resolved;
            } elseif (empty($vb['oid_name'])) {
                $vb['oid_name'] = $vb['oid'];
            }
            return $vb;
        }, $rows);
    }

    /** Live-lookup OID display name from override table then MIB map. Strips .0 instance suffix. */
    public function resolveOidName(string $oid): ?string
    {
        foreach ([$oid, str_ends_with($oid, '.0') ? substr($oid, 0, -2) : null] as $lookup) {
            if ($lookup === null) continue;
            $row = $this->db->fetchRow(
                $this->db->select()->from('snmptrap_oid_override', ['display_name'])->where('oid = ?', $lookup)
            );
            if ($row && !empty($row['display_name'])) return $row['display_name'];
            $row = $this->db->fetchRow(
                $this->db->select()->from('snmptrap_oid_map', ['name'])->where('oid = ?', $lookup)
            );
            if ($row) return $row['name'];
            if (isset(self::BUILTIN_OIDS[$lookup])) return self::BUILTIN_OIDS[$lookup];
        }
        return null;
    }

    /** Well-known standard SNMP OIDs resolved without requiring MIB uploads. */
    private const BUILTIN_OIDS = [
        // SNMPv2-MIB / RFC1213 — system group
        '1.3.6.1.2.1.1.1'  => 'sysDescr',
        '1.3.6.1.2.1.1.2'  => 'sysObjectID',
        '1.3.6.1.2.1.1.3'  => 'sysUpTime',
        '1.3.6.1.2.1.1.4'  => 'sysContact',
        '1.3.6.1.2.1.1.5'  => 'sysName',
        '1.3.6.1.2.1.1.6'  => 'sysLocation',
        '1.3.6.1.2.1.1.7'  => 'sysServices',
        // SNMPv2-MIB — trap infrastructure
        '1.3.6.1.6.3.1.1.4.1'  => 'snmpTrapOID',
        '1.3.6.1.6.3.1.1.4.3'  => 'snmpTrapEnterprise',
        '1.3.6.1.6.3.18.1.3'   => 'snmpTrapAddress',
        '1.3.6.1.6.3.18.1.4'   => 'snmpTrapCommunity',
        // SNMPv2-MIB — standard trap types
        '1.3.6.1.6.3.1.1.5.1'  => 'coldStart',
        '1.3.6.1.6.3.1.1.5.2'  => 'warmStart',
        '1.3.6.1.6.3.1.1.5.3'  => 'linkDown',
        '1.3.6.1.6.3.1.1.5.4'  => 'linkUp',
        '1.3.6.1.6.3.1.1.5.5'  => 'authenticationFailure',
        '1.3.6.1.6.3.1.1.5.6'  => 'egpNeighborLoss',
        // IF-MIB — ifTable
        '1.3.6.1.2.1.2.1'      => 'ifNumber',
        '1.3.6.1.2.1.2.2.1.1'  => 'ifIndex',
        '1.3.6.1.2.1.2.2.1.2'  => 'ifDescr',
        '1.3.6.1.2.1.2.2.1.3'  => 'ifType',
        '1.3.6.1.2.1.2.2.1.4'  => 'ifMtu',
        '1.3.6.1.2.1.2.2.1.5'  => 'ifSpeed',
        '1.3.6.1.2.1.2.2.1.6'  => 'ifPhysAddress',
        '1.3.6.1.2.1.2.2.1.7'  => 'ifAdminStatus',
        '1.3.6.1.2.1.2.2.1.8'  => 'ifOperStatus',
        '1.3.6.1.2.1.2.2.1.9'  => 'ifLastChange',
        '1.3.6.1.2.1.2.2.1.10' => 'ifInOctets',
        '1.3.6.1.2.1.2.2.1.16' => 'ifOutOctets',
        // IF-MIB — ifXTable (high-capacity)
        '1.3.6.1.2.1.31.1.1.1.1'  => 'ifName',
        '1.3.6.1.2.1.31.1.1.1.6'  => 'ifHCInOctets',
        '1.3.6.1.2.1.31.1.1.1.10' => 'ifHCOutOctets',
        '1.3.6.1.2.1.31.1.1.1.15' => 'ifHighSpeed',
        '1.3.6.1.2.1.31.1.1.1.18' => 'ifAlias',
        // IP-MIB
        '1.3.6.1.2.1.4.1'       => 'ipForwarding',
        '1.3.6.1.2.1.4.3'       => 'ipInReceives',
        '1.3.6.1.2.1.4.20.1.1'  => 'ipAdEntAddr',
        '1.3.6.1.2.1.4.20.1.3'  => 'ipAdEntNetMask',
        // HOST-RESOURCES-MIB (hrSystem, hrStorage, hrDevice)
        '1.3.6.1.2.1.25.1.1'    => 'hrSystemUptime',
        '1.3.6.1.2.1.25.1.6'    => 'hrSystemNumUsers',
        '1.3.6.1.2.1.25.1.7'    => 'hrSystemProcesses',
        '1.3.6.1.2.1.25.2.3.1.2'  => 'hrStorageDescr',
        '1.3.6.1.2.1.25.2.3.1.4'  => 'hrStorageAllocationUnits',
        '1.3.6.1.2.1.25.2.3.1.5'  => 'hrStorageSize',
        '1.3.6.1.2.1.25.2.3.1.6'  => 'hrStorageUsed',
        '1.3.6.1.2.1.25.3.2.1.2'  => 'hrDeviceDescr',
        '1.3.6.1.2.1.25.3.2.1.5'  => 'hrDeviceStatus',
        '1.3.6.1.2.1.25.3.3.1.2'  => 'hrProcessorLoad',
        // ENTITY-MIB
        '1.3.6.1.2.1.47.1.1.1.1.2'  => 'entPhysicalDescr',
        '1.3.6.1.2.1.47.1.1.1.1.5'  => 'entPhysicalClass',
        '1.3.6.1.2.1.47.1.1.1.1.7'  => 'entPhysicalName',
        '1.3.6.1.2.1.47.1.1.1.1.11' => 'entPhysicalSerialNum',
        '1.3.6.1.2.1.47.1.1.1.1.13' => 'entPhysicalModelName',
        '1.3.6.1.2.1.47.2.0.1'      => 'entConfigChange',
        // LLDP-MIB (IEEE 802.1AB — 1.0.8802.1.1.2)
        '1.0.8802.1.1.2.1.3.1'   => 'lldpLocChassisIdSubtype',
        '1.0.8802.1.1.2.1.3.2'   => 'lldpLocChassisId',
        '1.0.8802.1.1.2.1.3.3'   => 'lldpLocSysName',
        '1.0.8802.1.1.2.1.3.4'   => 'lldpLocSysDesc',
        '1.0.8802.1.1.2.1.4.1.1.4' => 'lldpRemChassisId',
        '1.0.8802.1.1.2.1.4.1.1.7' => 'lldpRemPortId',
        '1.0.8802.1.1.2.1.4.1.1.9' => 'lldpRemSysName',
        '1.0.8802.1.1.2.0.0.1'   => 'lldpRemTablesChange',
        // BGP4-MIB
        '1.3.6.1.2.1.15.3.1.2'  => 'bgpPeerState',
        '1.3.6.1.2.1.15.3.1.14' => 'bgpPeerLastError',
        '1.3.6.1.2.1.15.7'      => 'bgpEstablished',
        '1.3.6.1.2.1.15.8'      => 'bgpBackwardTransition',
        // OSPF-MIB
        '1.3.6.1.2.1.14.1.1'    => 'ospfRouterId',
        '1.3.6.1.2.1.14.16.2.1' => 'ospfIfStateChange',
        '1.3.6.1.2.1.14.16.2.2' => 'ospfVirtIfStateChange',
        '1.3.6.1.2.1.14.16.2.3' => 'ospfNbrStateChange',
        '1.3.6.1.2.1.14.16.2.8' => 'ospfIfAuthFailure',
        // NOTIFICATION-LOG-MIB
        '1.3.6.1.2.1.92.1.3.1.6' => 'nlmLogVariableOID',
        '1.3.6.1.2.1.92.1.3.1.7' => 'nlmLogVariableValueType',
        // UPS-MIB (RFC 1628)
        '1.3.6.1.2.1.33.1.6.3.1' => 'upsAlarmDescr',
        '1.3.6.1.2.1.33.2.1'     => 'upsBasicIdentModel',
        '1.3.6.1.2.1.33.2.2'     => 'upsBasicIdentAgentSoftwareVersion',
        // DISMAN-EVENT-MIB
        '1.3.6.1.2.1.88.2.0.1'  => 'mteTriggerFired',
        '1.3.6.1.2.1.88.2.0.2'  => 'mteTriggerRising',
        '1.3.6.1.2.1.88.2.0.3'  => 'mteTriggerFalling',
    ];

    public function replaceOidMapForMib(int $mibId, array $entries): void
    {
        $this->db->delete('snmptrap_oid_map', $this->db->quoteInto('mib_id = ?', $mibId));
        foreach ($entries as $e) {
            try {
                $this->db->insert('snmptrap_oid_map', [
                    'oid'    => $e['oid'],
                    'name'   => $e['name'],
                    'mib_id' => $mibId,
                ]);
            } catch (\Exception $ignored) {
                // Duplicate OID from another MIB — keep existing entry
            }
        }
    }

    public function updateMibOidCount(int $mibId, int $count): void
    {
        $this->db->update('snmptrap_mib', ['oid_count' => $count],
                          $this->db->quoteInto('id = ?', $mibId));
    }

    public function acknowledgeTrap(int $id, string $username): bool
    {
        $result = (bool) $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], $this->db->quoteInto('id = ?', $id));
        if ($result) {
            @touch('/tmp/snmptraps_daemon_reload');
        }
        return $result;
    }

    public function unacknowledgeTrap(int $id): bool
    {
        $result = (bool) $this->db->update('snmptrap', [
            'acknowledged'    => 0,
            'acknowledged_by' => null,
            'acknowledged_at' => null,
        ], $this->db->quoteInto('id = ?', $id));
        if ($result) {
            @touch('/tmp/snmptraps_daemon_reload');
        }
        return $result;
    }

    public function deleteTrap(int $id): bool
    {
        return (bool) $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $this->db->quoteInto('id = ?', $id));
    }

    public function deleteTraps(array $ids): int
    {
        if (empty($ids)) {
            return 0;
        }
        return $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $this->db->quoteInto('id IN (?)', $ids));
    }

    public function acknowledgeTraps(array $ids, string $username): int
    {
        if (empty($ids)) {
            return 0;
        }
        $n = $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], $this->db->quoteInto('id IN (?) AND acknowledged = 0', $ids));
        if ($n > 0) {
            @touch('/tmp/snmptraps_daemon_reload');
        }
        return $n;
    }

    public function acknowledgeAllTraps(array $filters, ?string $search, string $username): int
    {
        $where = ['acknowledged = 0'];
        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '' && $col !== 'acknowledged') {
                $where[] = $this->db->quoteInto("{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $where[] = '('
                . $this->db->quoteInto('host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('trap_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('trap_oid LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('message LIKE ?', $like)
                . ')';
        }
        $n = $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], implode(' AND ', $where));
        if ($n > 0) {
            @touch('/tmp/snmptraps_daemon_reload');
        }
        return $n;
    }

    /**
     * Merge multiple traps into the oldest one (lowest ID).
     * Accumulates event_count, sets last_seen_at to the most recent timestamp,
     * and removes the other traps.
     *
     * @param  int[] $ids
     * @return array{primary_id:int, merged_count:int}
     */
    public function mergeTraps(array $ids): array
    {
        if (count($ids) < 2) {
            return ['primary_id' => $ids[0] ?? 0, 'merged_count' => 0];
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
        sort($ids);

        $rows = $this->db->fetchAll(
            $this->db->select()
                ->from('snmptrap', ['id', 'received_at', 'last_seen_at', 'event_count'])
                ->where($this->db->quoteInto('id IN (?)', $ids))
        );
        if (empty($rows)) {
            return ['primary_id' => 0, 'merged_count' => 0];
        }

        $primaryId    = $ids[0];
        $totalCount   = 0;
        $latestTime   = null;
        foreach ($rows as $row) {
            $row        = (array) $row;
            $totalCount += max(1, (int)($row['event_count'] ?? 1));
            $t1 = $row['received_at']  ?? null;
            $t2 = $row['last_seen_at'] ?? null;
            foreach ([$t1, $t2] as $t) {
                if ($t && ($latestTime === null || $t > $latestTime)) {
                    $latestTime = $t;
                }
            }
        }

        $removeIds = array_values(array_filter($ids, fn($i) => $i !== $primaryId));

        $this->db->update('snmptrap', [
            'event_count'  => $totalCount,
            'last_seen_at' => $latestTime,
        ], $this->db->quoteInto('id = ?', $primaryId));

        if (!empty($removeIds)) {
            $this->db->delete('snmptrap', $this->db->quoteInto('id IN (?)', $removeIds));
        }

        return ['primary_id' => $primaryId, 'merged_count' => count($removeIds)];
    }

    public function deleteAllTraps(array $filters, ?string $search): int
    {
        $where = [];
        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $where[] = $this->db->quoteInto("{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $where[] = '('
                . $this->db->quoteInto('host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('trap_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('trap_oid LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('message LIKE ?', $like)
                . ')';
        }
        return $this->db->update('snmptrap', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $where ? implode(' AND ', $where) : '1 = 1');
    }

    public function selectTrapChart(array $filters = [], ?string $search = null): array
    {
        $select = $this->db->select()
            ->from('snmptrap', [
                'bucket'   => new \Zend_Db_Expr(
                    $this->isPgsql()
                        ? "TO_CHAR(received_at, 'YYYY-MM-DD HH24:00')"
                        : "DATE_FORMAT(received_at, '%Y-%m-%d %H:00')"
                ),
                'severity',
                'cnt'      => new \Zend_Db_Expr('COUNT(*)'),
            ])
            ->where('received_at >= ?', date('Y-m-d H:i:s', strtotime('-24 hours')))
            ->group(['bucket', 'severity'])
            ->order('bucket ASC');

        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $select->where("{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $select->where(
                $this->db->quoteInto('host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('trap_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('message LIKE ?', $like)
            );
        }
        return $this->db->fetchAll($select);
    }

    /** Summary counts for the dashboard. */
    public function getSummaryCounts(): array
    {
        $row = $this->db->fetchRow(
            'SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN severity = \'critical\' THEN 1 ELSE 0 END) AS critical,
                SUM(CASE WHEN severity = \'warning\'  THEN 1 ELSE 0 END) AS warning,
                SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END)         AS unacked
             FROM snmptrap'
        );
        return $row ? (array) $row : ['total' => 0, 'critical' => 0, 'warning' => 0, 'unacked' => 0];
    }

    // -------------------------------------------------------------------------
    // Filter rules
    // -------------------------------------------------------------------------

    public function fetchFilterRules(): array
    {
        return $this->db->fetchAll(
            $this->db->select()
                ->from('snmptrap_filter')
                ->order('priority ASC')
                ->order('id ASC')
        );
    }

    public function fetchFilterRule(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('snmptrap_filter')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function saveFilterRule(array $data, ?int $id = null): bool
    {
        $data['updated_at'] = date('Y-m-d H:i:s');
        if ($id === null) {
            $data['created_at'] = $data['updated_at'];
            return (bool) $this->db->insert('snmptrap_filter', $data);
        }
        return (bool) $this->db->update(
            'snmptrap_filter', $data, $this->db->quoteInto('id = ?', $id)
        );
    }

    public function deleteFilterRule(int $id): bool
    {
        return (bool) $this->db->delete('snmptrap_filter', $this->db->quoteInto('id = ?', $id));
    }

    public function toggleFilterRule(int $id, bool $enabled): bool
    {
        return (bool) $this->db->update(
            'snmptrap_filter',
            ['enabled' => (int) $enabled],
            $this->db->quoteInto('id = ?', $id)
        );
    }

    // -------------------------------------------------------------------------
    // OID overrides
    // -------------------------------------------------------------------------

    public function fetchOidOverrides(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('snmptrap_oid_override')->order('oid ASC')
        );
    }

    public function fetchOidOverride(string $oid): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('snmptrap_oid_override')->where('oid = ?', $oid)
        );
        return $row ? (array) $row : null;
    }

    public function saveOidOverride(array $data, bool $isNew = true): bool
    {
        $oid = $data['oid'];
        $now = date('Y-m-d H:i:s');
        if ($isNew) {
            $data['created_at'] = $now;
            $data['updated_at'] = $now;
            return (bool) $this->db->insert('snmptrap_oid_override', $data);
        }
        $data['updated_at'] = $now;
        return (bool) $this->db->update(
            'snmptrap_oid_override', $data, $this->db->quoteInto('oid = ?', $oid)
        );
    }

    public function deleteOidOverride(string $oid): bool
    {
        return (bool) $this->db->delete(
            'snmptrap_oid_override', $this->db->quoteInto('oid = ?', $oid)
        );
    }

    // -------------------------------------------------------------------------
    // MIB registry
    // -------------------------------------------------------------------------

    public function fetchMibs(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('snmptrap_mib')->order('filename ASC')
        );
    }

    public function fetchMib(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('snmptrap_mib')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function registerMib(array $data): bool
    {
        $data['uploaded_at'] = date('Y-m-d H:i:s');
        return (bool) $this->db->insert('snmptrap_mib', $data);
    }

    public function deleteMib(int $id): bool
    {
        return (bool) $this->db->delete('snmptrap_mib', $this->db->quoteInto('id = ?', $id));
    }

    // -------------------------------------------------------------------------
    // Monitor rules
    // -------------------------------------------------------------------------

    public function fetchMonitorRules(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('snmptrap_monitor')->order('name ASC')
        );
    }

    public function fetchMonitorRule(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('snmptrap_monitor')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function saveMonitorRule(array $data, ?int $id = null): bool
    {
        $now = date('Y-m-d H:i:s');
        if ($id === null) {
            $data['created_at'] = $now;
            $data['updated_at'] = $now;
            return (bool) $this->db->insert('snmptrap_monitor', $data);
        }
        $data['updated_at'] = $now;
        return (bool) $this->db->update(
            'snmptrap_monitor', $data, $this->db->quoteInto('id = ?', $id)
        );
    }

    public function deleteMonitorRule(int $id): bool
    {
        return (bool) $this->db->delete('snmptrap_monitor', $this->db->quoteInto('id = ?', $id));
    }

    // -------------------------------------------------------------------------
    // Retroactive OID resolution — back-fills trap_name and varbind oid_name
    // for historical rows using the current override/MIB map tables.
    // Called automatically after each MIB import.
    // -------------------------------------------------------------------------

    public function retroactiveOidResolution(): void
    {
        if ($this->isPgsql()) {
            $this->db->query(
                "UPDATE snmptrap SET trap_name = resolved.name
                 FROM (
                   SELECT t.id, COALESCE(NULLIF(oo.display_name, ''), om.name) AS name
                   FROM snmptrap t
                   LEFT JOIN snmptrap_oid_override oo ON oo.oid = t.trap_oid
                   LEFT JOIN snmptrap_oid_map om ON om.oid = t.trap_oid
                   WHERE (t.trap_name IS NULL OR t.trap_name = t.trap_oid)
                     AND (oo.oid IS NOT NULL OR om.oid IS NOT NULL)
                 ) resolved
                 WHERE snmptrap.id = resolved.id"
            );
            $this->db->query(
                "UPDATE snmptrap_varbind SET oid_name = m.name
                 FROM snmptrap_oid_map m
                 WHERE m.oid = snmptrap_varbind.oid
                   AND (snmptrap_varbind.oid_name IS NULL OR snmptrap_varbind.oid_name = snmptrap_varbind.oid)"
            );
        } else {
            $this->db->query(
                "UPDATE snmptrap t
                 LEFT JOIN snmptrap_oid_override oo ON oo.oid = t.trap_oid
                 LEFT JOIN snmptrap_oid_map om ON om.oid = t.trap_oid
                 SET t.trap_name = COALESCE(NULLIF(oo.display_name, ''), om.name)
                 WHERE (t.trap_name IS NULL OR t.trap_name = t.trap_oid)
                   AND (oo.oid IS NOT NULL OR om.oid IS NOT NULL)"
            );
            $this->db->query(
                "UPDATE snmptrap_varbind v
                 JOIN snmptrap_oid_map m ON m.oid = v.oid
                 SET v.oid_name = m.name
                 WHERE v.oid_name IS NULL OR v.oid_name = v.oid"
            );
        }
    }
}

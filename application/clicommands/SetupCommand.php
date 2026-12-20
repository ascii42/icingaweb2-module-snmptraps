<?php

namespace Icinga\Module\Snmptraps\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;

/**
 * Setup helpers for icingaweb2-module-snmptraps
 *
 * Usage:
 *   icingacli snmptraps setup db    [--apply]
 *   icingacli snmptraps setup redis [--apply] [--password PASS]
 */
class SetupCommand extends Command
{
    /**
     * Configure and start a dedicated Redis instance for SNMP trap spooling.
     *
     * USAGE
     *
     *   icingacli snmptraps setup redis [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply             Apply configuration changes (default: dry-run / status only)
     *   --config PATH       Target redis.conf path (default: /etc/redis/redis.conf)
     *   --port PORT         Redis port (default: 6381)
     *   --password PASS     Set requirepass in redis.conf (default: no password)
     *   --no-daemon-update  Skip updating daemon.conf spool/redis settings
     *   --log-file PATH     Redis log file path (default: /var/log/redis/snmptraps-redis.log)
     */
    public function redisAction(): void
    {
        $apply         = $this->params->get('apply') !== null;
        $redisConf     = $this->params->get('config',   '/etc/redis/redis.conf');
        $redisPort     = (int)$this->params->get('port', 6381);
        $redisPass     = (string)$this->params->get('password', '');
        $updateDaemon  = $this->params->get('no-daemon-update') === null;
        $redisLogFile  = $this->params->get('log-file', '/var/log/redis/snmptraps-redis.log');
        // config.ini overrides daemon.conf for spool/redis sections - update config.ini
        $moduleConfDir = '/etc/icingaweb2/modules/snmptraps';
        $modBase       = dirname(__DIR__, 2);
        $exampleConf   = $modBase . '/daemon/snmptraps-redis.conf.example';
        $tmpfilesCfg   = '/etc/tmpfiles.d/redis-snmptraps.conf';

        if ($apply && posix_geteuid() !== 0) {
            echo "ERROR: --apply requires root privileges (run with sudo)\n";
            exit(3);
        }

        $this->_line('=', 60);
        echo "  SNMP Trap Spool - Redis Setup\n";
        $this->_line('=', 60);
        echo "\n";

        // --- Step 1: Redis binary ---
        $redisBin = trim((string)shell_exec('which redis-server 2>/dev/null'));
        $this->_check('redis-server installed', $redisBin !== '', $redisBin ?: 'not found');

        if ($redisBin === '') {
            echo "\n  Install Redis first:\n";
            echo "    Debian/Ubuntu:  apt-get install redis-server\n";
            echo "    RHEL/Rocky:     dnf install redis\n";
            exit(3);
        }

        $redisVersion = trim((string)shell_exec('redis-server --version 2>/dev/null'));
        echo "    Version: {$redisVersion}\n";
        echo "\n";

        // --- Step 2: Config file ---
        $confExists   = file_exists($redisConf);
        $confOk       = $confExists && $this->_confHasSnmptraps($redisConf, $redisPort);
        $this->_check('Redis config present', $confOk, $redisConf);

        if ($apply && (!$confExists || !$confOk)) {
            if (!file_exists($exampleConf)) {
                echo "ERROR: Module example config not found at {$exampleConf}\n";
                exit(3);
            }
            $confContent = $this->_buildRedisConf($exampleConf, $redisPort, $redisPass, $redisLogFile);
            if (file_put_contents($redisConf, $confContent) === false) {
                echo "ERROR: Cannot write {$redisConf}\n";
                exit(3);
            }
            echo "    Written: {$redisConf}\n";
        } elseif (!$apply && !$confOk) {
            echo "    Would write: {$redisConf} (port {$redisPort})\n";
        }

        // --- Step 3: Log directory ---
        $logDir   = dirname($redisLogFile);
        $logDirOk = is_dir($logDir) && is_writable($logDir);
        $this->_check('Log directory writable', $logDirOk, $logDir);

        if ($apply && !$logDirOk) {
            @mkdir($logDir, 0755, true);
            $redisUid = (int)trim((string)shell_exec('id -u redis 2>/dev/null'));
            $redisGid = (int)trim((string)shell_exec('id -g redis 2>/dev/null'));
            @chown($logDir, $redisUid ?: 'redis');
            @chgrp($logDir, $redisGid ?: 'redis');
            if (!file_exists($redisLogFile)) {
                touch($redisLogFile);
                @chown($redisLogFile, $redisUid ?: 'redis');
                @chgrp($redisLogFile, $redisGid ?: 'redis');
            } else {
                @chown($redisLogFile, $redisUid ?: 'redis');
                @chgrp($redisLogFile, $redisGid ?: 'redis');
            }
            echo "    Created: {$logDir}\n";
        } elseif (!$apply && !$logDirOk) {
            echo "    Would create: {$logDir}\n";
        }

        // --- Step 4: tmpfiles.d (persist /run/redis across reboots) ---
        $tmpfilesOk = file_exists($tmpfilesCfg);
        $this->_check('tmpfiles.d entry for /run/redis', $tmpfilesOk, $tmpfilesCfg);
        if ($apply && !$tmpfilesOk) {
            file_put_contents($tmpfilesCfg, "d /run/redis 0755 redis redis -\n");
            shell_exec('systemd-tmpfiles --create ' . escapeshellarg($tmpfilesCfg) . ' 2>/dev/null');
            echo "    Written: {$tmpfilesCfg}\n";
        } elseif (!$apply && !$tmpfilesOk) {
            echo "    Would write: {$tmpfilesCfg}\n";
        }

        // --- Step 5: Service ---
        $serviceActive = $this->_serviceActive('redis-server');
        $this->_check('redis-server service active', $serviceActive, $serviceActive ? 'active' : 'inactive/failed');

        if ($apply && !$serviceActive) {
            echo "    Enabling and starting redis-server...\n";
            passthru('systemctl enable redis-server 2>&1');
            passthru('systemctl start redis-server 2>&1');
            sleep(2);
            $serviceActive = $this->_serviceActive('redis-server');
            if (!$serviceActive) {
                echo "\nERROR: redis-server failed to start. Check: journalctl -u redis-server\n";
                exit(2);
            }
            echo "    Service started OK\n";
        } elseif (!$apply && !$serviceActive) {
            echo "    Would run: systemctl enable --now redis-server\n";
        }

        // --- Step 6: Connection test ---
        echo "\n--- Connection test ---\n\n";
        $sock = @fsockopen('127.0.0.1', $redisPort, $errno, $errstr, 2.0);
        $connOk = $sock !== false;
        $this->_check("Redis responds on port {$redisPort}", $connOk, $connOk ? 'OK' : "failed: {$errstr}");
        if ($connOk) {
            stream_set_timeout($sock, 2);
            if ($redisPass !== '') {
                $this->_sockCmd($sock, ['AUTH', $redisPass]);
            }
            $pingResp = $this->_sockCmd($sock, ['PING']);
            $this->_check('PING response', $pingResp === 'PONG', (string)$pingResp);
            fclose($sock);
        }

        // --- Step 7: Update config.ini (web UI config overrides daemon.conf for spool/redis) ---
        $configIni = $moduleConfDir . '/config.ini';
        if ($apply && $updateDaemon) {
            echo "\n--- Updating config.ini ---\n\n";
            $this->_updateModuleConfig($configIni, $redisPort, $redisPass);
            echo "    Updated: {$configIni}\n";
            echo "    Restart the daemon to apply: systemctl restart snmptraps-daemon\n";
        } elseif (!$apply && $updateDaemon) {
            echo "\n--- config.ini (would update) ---\n";
            echo "    Would set: [spool] type = redis\n";
            echo "    Would set: [redis] host = 127.0.0.1, port = {$redisPort}\n";
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Setup complete. Test with:\n";
            echo "    icingacli snmptraps check redis\n";
        } else {
            echo "  Dry-run complete. Add --apply to make changes.\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    /**
     * Apply outstanding database schema migrations.
     *
     * USAGE
     *
     *   icingacli snmptraps setup db [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply    Execute pending migrations (default: dry-run / status only)
     */
    public function dbAction(): void
    {
        $apply = $this->params->get('apply') !== null;
        [$pdo, $dbType] = $this->_setupDbPdo();
        $isPg = ($dbType === 'pgsql');

        $this->_line('=', 60);
        echo "  SNMP Traps - Database Migration Check\n";
        $this->_line('=', 60);
        echo "  DB driver: {$dbType}\n\n";

        if (!$this->_tableExists($pdo, 'snmptrap', $isPg)) {
            echo "ERROR: Core table 'snmptrap' not found.\n";
            echo "       Run the schema SQL first:\n";
            if ($isPg) {
                echo "         psql -U icingaweb2 icingaweb2 < schema/pgsql.sql\n";
            } else {
                echo "         mysql -u icingaweb2 icingaweb2 < schema/mysql.sql\n";
            }
            exit(3);
        }

        $pending = 0;

        // ---- pgcrypto extension (PostgreSQL only - needed for fingerprint backfill) ----
        if ($isPg) {
            $hasCrypto = (bool)$pdo->query(
                "SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto'"
            )->fetchColumn();
            $this->_check('pgcrypto extension', $hasCrypto, $hasCrypto ? 'installed' : 'missing');
            if (!$hasCrypto) {
                $pending++;
                if ($apply) {
                    $pdo->exec("CREATE EXTENSION IF NOT EXISTS pgcrypto");
                    echo "    Applied: CREATE EXTENSION pgcrypto\n";
                } else {
                    echo "    Would run: CREATE EXTENSION pgcrypto\n";
                }
            }
        }

        // ---- Table: snmptrap_satellite ----
        $ok = $this->_tableExists($pdo, 'snmptrap_satellite', $isPg);
        $this->_check('Table snmptrap_satellite', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                $this->_createSatelliteTable($pdo, $isPg);
                echo "    Applied: CREATE TABLE snmptrap_satellite\n";
            } else {
                echo "    Would create: snmptrap_satellite\n";
            }
        } elseif ($isPg) {
            $hasPriv = (bool)$pdo->query(
                "SELECT has_table_privilege('snmptrap_satellite', 'SELECT')"
            )->fetchColumn();
            $this->_check('Privileges on snmptrap_satellite', $hasPriv, $hasPriv ? 'OK' : 'missing - run: GRANT ALL ON snmptrap_satellite TO <db_user>');
            if (!$hasPriv) {
                $pending++;
                if ($apply) {
                    $dbUser = Config::module('snmptraps')->getSection('database')->get('username', '');
                    if ($dbUser !== '') {
                        try {
                            $pdo->exec("GRANT ALL ON snmptrap_satellite TO " . $pdo->quote($dbUser));
                            $pdo->exec("GRANT USAGE, SELECT ON SEQUENCE snmptrap_satellite_id_seq TO " . $pdo->quote($dbUser));
                            echo "    Applied: GRANT ALL ON snmptrap_satellite TO {$dbUser}\n";
                        } catch (\PDOException $e) {
                            echo "    [!!] GRANT failed (not table owner): run manually as superuser:\n";
                            echo "         GRANT ALL ON snmptrap_satellite TO {$dbUser};\n";
                            echo "         GRANT USAGE, SELECT ON SEQUENCE snmptrap_satellite_id_seq TO {$dbUser};\n";
                        }
                    }
                } else {
                    $dbUser = Config::module('snmptraps')->getSection('database')->get('username', '<db_user>');
                    echo "    Would run: GRANT ALL ON snmptrap_satellite TO {$dbUser}\n";
                }
            }
        }

        // ---- Columns on snmptrap (dedup + satellite forwarding) ----
        $snmptrapCols = [
            'fingerprint'  => $isPg ? 'fingerprint  VARCHAR(40)  DEFAULT NULL'
                                    : '`fingerprint`  VARCHAR(40)     DEFAULT NULL',
            'event_count'  => $isPg ? 'event_count  INTEGER      NOT NULL DEFAULT 1'
                                    : '`event_count`  INT UNSIGNED    NOT NULL DEFAULT 1',
            'last_seen_at' => $isPg ? 'last_seen_at TIMESTAMP(3) DEFAULT NULL'
                                    : '`last_seen_at` DATETIME(3)     DEFAULT NULL',
            'satellite'    => $isPg ? 'satellite    VARCHAR(64)  DEFAULT NULL'
                                    : '`satellite`    VARCHAR(64)     DEFAULT NULL',
        ];
        $tbl = $isPg ? 'snmptrap' : '`snmptrap`';
        foreach ($snmptrapCols as $col => $colDef) {
            $ok = $this->_colExists($pdo, 'snmptrap', $col, $isPg);
            $this->_check("Column snmptrap.{$col}", $ok, $ok ? 'exists' : 'missing');
            if (!$ok) {
                $pending++;
                if ($apply) {
                    $ifne = $isPg ? 'IF NOT EXISTS ' : '';
                    $pdo->exec("ALTER TABLE {$tbl} ADD COLUMN {$ifne}{$colDef}");
                    echo "    Applied: snmptrap.{$col}\n";
                } else {
                    echo "    Would add: snmptrap.{$col}\n";
                }
            }
        }

        // ---- Index: idx_fingerprint / idx_snmptrap_fingerprint ----
        $idxName = $isPg ? 'idx_snmptrap_fingerprint' : 'idx_fingerprint';
        $ok = $this->_indexExists($pdo, 'snmptrap', $idxName, $isPg);
        $this->_check("Index {$idxName}", $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_snmptrap_fingerprint ON snmptrap (fingerprint, acknowledged)");
                } else {
                    try {
                        $pdo->exec("ALTER TABLE `snmptrap` ADD INDEX `idx_fingerprint` (`fingerprint`, `acknowledged`)");
                    } catch (\PDOException $e) {
                        if (strpos($e->getMessage(), 'Duplicate key name') === false) {
                            throw $e;
                        }
                    }
                }
                echo "    Applied: {$idxName} on snmptrap(fingerprint, acknowledged)\n";
            } else {
                echo "    Would create: {$idxName} on snmptrap\n";
            }
        }

        // ---- Column: snmptrap_monitor.auto_ok_after_hours ----
        $ok = $this->_colExists($pdo, 'snmptrap_monitor', 'auto_ok_after_hours', $isPg);
        $this->_check('Column snmptrap_monitor.auto_ok_after_hours', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    $pdo->exec("ALTER TABLE snmptrap_monitor ADD COLUMN IF NOT EXISTS auto_ok_after_hours SMALLINT NOT NULL DEFAULT 0");
                } else {
                    $pdo->exec("ALTER TABLE `snmptrap_monitor` ADD COLUMN `auto_ok_after_hours` SMALLINT UNSIGNED NOT NULL DEFAULT 0");
                }
                echo "    Applied: snmptrap_monitor.auto_ok_after_hours\n";
            } else {
                echo "    Would add: snmptrap_monitor.auto_ok_after_hours\n";
            }
        }

        // ---- Column: snmptrap_oid_override.severity_rules ----
        $ok = $this->_colExists($pdo, 'snmptrap_oid_override', 'severity_rules', $isPg);
        $this->_check('Column snmptrap_oid_override.severity_rules', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    $pdo->exec("ALTER TABLE snmptrap_oid_override ADD COLUMN IF NOT EXISTS severity_rules JSONB DEFAULT NULL");
                } else {
                    $pdo->exec("ALTER TABLE `snmptrap_oid_override` ADD COLUMN `severity_rules` JSON DEFAULT NULL");
                }
                echo "    Applied: snmptrap_oid_override.severity_rules\n";
            } else {
                echo "    Would add: snmptrap_oid_override.severity_rules\n";
            }
        }

        // ---- Severity: ensure extended levels (9) are present ----
        $sevOk = $this->_checkSeverityMigration($pdo, $isPg);
        $this->_check('Severity constraint (9 levels incl. notice)', $sevOk, $sevOk ? 'OK' : 'needs update');
        if (!$sevOk) {
            $pending++;
            if ($apply) {
                $this->_applySeverityMigration($pdo, $isPg);
                echo "    Applied: severity extended to debug,info,notice,warning,error,critical,alert,emergency,unknown\n";
            } else {
                echo "    Would extend severity to: debug,info,notice,warning,error,critical,alert,emergency,unknown\n";
            }
        }

        // ---- snmptrap_filter.action: ensure 'merge' is a valid value ----
        $actionOk = false;
        if ($isPg) {
            $row = $pdo->query(
                "SELECT consrc FROM pg_constraint WHERE conname LIKE '%snmptrap_filter%action%' LIMIT 1"
            )->fetch(\PDO::FETCH_ASSOC);
            if (!$row) {
                // Try pg_get_constraintdef path
                $row2 = $pdo->query(
                    "SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint"
                    . " WHERE conrelid = 'snmptrap_filter'::regclass AND contype = 'c'"
                    . " AND pg_get_constraintdef(oid) ILIKE '%action%'"
                )->fetch(\PDO::FETCH_ASSOC);
                $actionOk = $row2 && strpos((string)($row2['def'] ?? ''), 'merge') !== false;
            } else {
                $actionOk = strpos((string)($row['consrc'] ?? ''), 'merge') !== false;
            }
        } else {
            $col = $pdo->query("SHOW COLUMNS FROM `snmptrap_filter` LIKE 'action'")->fetch(\PDO::FETCH_ASSOC);
            $actionOk = $col && strpos((string)($col['Type'] ?? ''), 'merge') !== false;
        }
        $this->_check("Filter action supports 'merge'", $actionOk, $actionOk ? 'OK' : 'needs update');
        if (!$actionOk) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    try {
                        $pdo->exec(
                            "ALTER TABLE snmptrap_filter DROP CONSTRAINT IF EXISTS snmptrap_filter_action_check;"
                            . "ALTER TABLE snmptrap_filter ADD CONSTRAINT snmptrap_filter_action_check"
                            . " CHECK (action IN ('drop','accept','set_severity','add_tag','merge'))"
                        );
                    } catch (\Throwable $e) {
                        echo "    Warning: could not update action constraint: " . $e->getMessage() . "\n";
                    }
                } else {
                    $pdo->exec(
                        "ALTER TABLE `snmptrap_filter` MODIFY COLUMN `action`"
                        . " ENUM('drop','accept','set_severity','add_tag','merge') NOT NULL DEFAULT 'drop'"
                    );
                }
                echo "    Applied: snmptrap_filter.action extended with 'merge'\n";
            } else {
                echo "    Would extend snmptrap_filter.action ENUM to include 'merge'\n";
            }
        }

        // ---- Column: snmptrap_filter.match_mode ----
        $ok = $this->_colExists($pdo, 'snmptrap_filter', 'match_mode', $isPg);
        $this->_check('Column snmptrap_filter.match_mode', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    $pdo->exec("ALTER TABLE snmptrap_filter ADD COLUMN IF NOT EXISTS match_mode VARCHAR(3) NOT NULL DEFAULT 'all'");
                } else {
                    $pdo->exec("ALTER TABLE `snmptrap_filter` ADD COLUMN `match_mode` VARCHAR(3) NOT NULL DEFAULT 'all'");
                }
                echo "    Applied: snmptrap_filter.match_mode\n";
            } else {
                echo "    Would add: snmptrap_filter.match_mode (VARCHAR(3) DEFAULT 'all')\n";
            }
        }

        // ---- Fingerprint backfill ----
        $nullCount = (int)$pdo->query("SELECT COUNT(*) FROM snmptrap WHERE fingerprint IS NULL")->fetchColumn();
        $backfillOk = ($nullCount === 0);
        $this->_check(
            'Fingerprint backfill',
            $backfillOk,
            $backfillOk ? 'complete' : "{$nullCount} row(s) pending"
        );
        if (!$backfillOk) {
            $pending++;
            if ($apply) {
                if ($isPg) {
                    $pdo->exec(
                        "UPDATE snmptrap SET fingerprint = encode(digest(host_address || '|' || trap_oid, 'sha1'), 'hex') WHERE fingerprint IS NULL"
                    );
                } else {
                    $pdo->exec(
                        "UPDATE `snmptrap` SET `fingerprint` = SHA1(CONCAT(`host_address`, '|', `trap_oid`)) WHERE `fingerprint` IS NULL"
                    );
                }
                echo "    Applied: backfilled {$nullCount} fingerprint(s)\n";
            } else {
                echo "    Would backfill: {$nullCount} fingerprint(s)\n";
            }
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Migrations applied successfully.\n";
        } elseif ($pending === 0) {
            echo "  All migrations already applied. Database is up to date.\n";
        } else {
            echo "  {$pending} migration(s) pending. Add --apply to execute.\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    // -------------------------------------------------------------------------

    private function _setupDbPdo(): array
    {
        $cfg   = Config::module('snmptraps');
        $dbSec = $cfg->getSection('database');
        $type  = strtolower((string)$dbSec->get('type', 'mysql'));
        $host  = (string)$dbSec->get('host', 'localhost');
        $port  = (int)$dbSec->get('port', in_array($type, ['pgsql', 'postgresql'], true) ? 5432 : 3306);
        $name  = (string)$dbSec->get('dbname', '');
        $user  = (string)$dbSec->get('username', '');
        $pass  = (string)$dbSec->get('password', '');

        if (in_array($type, ['pgsql', 'postgresql'], true)) {
            $dsn    = "pgsql:host={$host};port={$port};dbname={$name}";
            $driver = 'pgsql';
        } else {
            $dsn    = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $driver = 'mysql';
        }

        try {
            $pdo = new \PDO($dsn, $user, $pass, [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
            return [$pdo, $driver];
        } catch (\PDOException $e) {
            echo "ERROR: DB connection failed: " . $e->getMessage() . "\n";
            exit(3);
        }
    }

    private function _tableExists(\PDO $pdo, string $table, bool $isPg = false): bool
    {
        try {
            if ($isPg) {
                // pg_tables is accessible regardless of table privileges (unlike information_schema.tables)
                $stmt = $pdo->prepare("SELECT 1 FROM pg_tables WHERE tablename = ? LIMIT 1");
            } else {
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ? LIMIT 1"
                );
            }
            $stmt->execute([$table]);
            return (bool)$stmt->fetchColumn();
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _colExists(\PDO $pdo, string $table, string $column, bool $isPg): bool
    {
        try {
            if ($isPg) {
                // pg_attribute is accessible regardless of table privileges
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM pg_attribute a
                     JOIN pg_class c ON c.oid = a.attrelid
                     WHERE c.relname = ? AND a.attname = ? AND a.attnum > 0 AND NOT a.attisdropped LIMIT 1"
                );
            } else {
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ? LIMIT 1"
                );
            }
            $stmt->execute([$table, $column]);
            return (bool)$stmt->fetchColumn();
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _indexExists(\PDO $pdo, string $table, string $indexName, bool $isPg): bool
    {
        try {
            if ($isPg) {
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM pg_indexes WHERE tablename = ? AND indexname = ? LIMIT 1"
                );
                $stmt->execute([$table, $indexName]);
            } else {
                $stmt = $pdo->query(
                    "SHOW INDEX FROM `{$table}` WHERE Key_name = " . $pdo->quote($indexName)
                );
            }
            return (bool)$stmt->fetchColumn();
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _checkSeverityMigration(\PDO $pdo, bool $isPg): bool
    {
        try {
            if ($isPg) {
                $row = $pdo->query(
                    "SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint
                     WHERE conrelid = 'snmptrap'::regclass AND conname = 'snmptrap_severity_check'"
                )->fetch();
                return $row !== false && strpos((string)$row['def'], 'notice') !== false;
            } else {
                $row = $pdo->query(
                    "SELECT COLUMN_TYPE FROM information_schema.COLUMNS
                     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'snmptrap' AND COLUMN_NAME = 'severity'"
                )->fetch();
                return $row !== false && strpos((string)$row['COLUMN_TYPE'], 'notice') !== false;
            }
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _applySeverityMigration(\PDO $pdo, bool $isPg): void
    {
        $allSev = "'debug','info','notice','warning','error','critical','alert','emergency','unknown'";
        if ($isPg) {
            $pdo->exec("ALTER TABLE snmptrap DROP CONSTRAINT IF EXISTS snmptrap_severity_check");
            $pdo->exec("ALTER TABLE snmptrap ADD CONSTRAINT snmptrap_severity_check CHECK (severity IN ({$allSev}))");
        } else {
            $enum = "ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown')";
            $pdo->exec("ALTER TABLE `snmptrap` MODIFY COLUMN `severity` {$enum} NOT NULL DEFAULT 'info'");
            $pdo->exec("ALTER TABLE `snmptrap_oid_override` MODIFY COLUMN `severity` {$enum} DEFAULT NULL");
            $pdo->exec("ALTER TABLE `snmptrap_monitor` MODIFY COLUMN `min_severity` {$enum} NOT NULL DEFAULT 'info'");
        }
    }

    private function _createSatelliteTable(\PDO $pdo, bool $isPg): void
    {
        if ($isPg) {
            $pdo->exec("CREATE TABLE IF NOT EXISTS snmptrap_satellite (
                id              BIGSERIAL    PRIMARY KEY,
                satellite_id    VARCHAR(64)  NOT NULL,
                display_name    VARCHAR(128) DEFAULT NULL,
                last_seen_at    TIMESTAMP(3) DEFAULT NULL,
                last_beacon_at  TIMESTAMP(3) DEFAULT NULL,
                last_ip         VARCHAR(45)  DEFAULT NULL,
                version         VARCHAR(32)  DEFAULT NULL,
                trap_count      BIGINT       NOT NULL DEFAULT 0,
                created_at      TIMESTAMP(3) NOT NULL DEFAULT NOW(),
                CONSTRAINT uk_satellite_id UNIQUE (satellite_id)
            )");
        } else {
            $pdo->exec("CREATE TABLE IF NOT EXISTS `snmptrap_satellite` (
                `id`             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `satellite_id`   VARCHAR(64)     NOT NULL,
                `display_name`   VARCHAR(128)    DEFAULT NULL,
                `last_seen_at`   DATETIME(3)     DEFAULT NULL,
                `last_beacon_at` DATETIME(3)     DEFAULT NULL,
                `last_ip`        VARCHAR(45)     DEFAULT NULL,
                `version`        VARCHAR(32)     DEFAULT NULL,
                `trap_count`     BIGINT UNSIGNED NOT NULL DEFAULT 0,
                `created_at`     DATETIME(3)     NOT NULL,
                PRIMARY KEY (`id`),
                UNIQUE KEY `uk_satellite_id` (`satellite_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
        }
    }

    // -------------------------------------------------------------------------

    private function _check(string $label, bool $ok, string $detail = ''): void
    {
        $status = $ok ? "\033[32m[OK]\033[0m  " : "\033[33m[!!]\033[0m ";
        $suffix = $detail !== '' ? "  ({$detail})" : '';
        echo "  {$status} {$label}{$suffix}\n";
    }

    private function _line(string $char, int $len): void
    {
        echo str_repeat($char, $len) . "\n";
    }

    private function _serviceActive(string $name): bool
    {
        exec('systemctl is-active ' . escapeshellarg($name) . ' 2>/dev/null', $out, $rc);
        return $rc === 0 && trim(implode('', $out)) === 'active';
    }

    private function _confHasSnmptraps(string $path, int $port): bool
    {
        $content = @file_get_contents($path);
        if ($content === false) {
            return false;
        }
        return strpos($content, 'locale-collate') !== false
            && strpos($content, "port {$port}") !== false;
    }

    private function _buildRedisConf(string $examplePath, int $port, string $pass, string $logFile): string
    {
        $content = file_get_contents($examplePath);

        // Replace port
        $content = preg_replace('/^port\s+\d+/m', "port {$port}", $content);

        // Replace log file
        $content = preg_replace('/^logfile\s+.*/m', "logfile {$logFile}", $content);

        // Set/uncomment requirepass
        if ($pass !== '') {
            $content = preg_replace('/^#\s*requirepass\s+.*/m', "requirepass {$pass}", $content);
        }

        return $content;
    }

    private function _updateModuleConfig(string $path, int $port, string $pass): void
    {
        // Read existing config to preserve other sections and current redis values
        $ini = @parse_ini_file($path, true) ?: [];

        $ini['spool']['type']     = 'redis';
        $ini['spool']['dir']      = $ini['spool']['dir']      ?? '/var/spool/icingatrap';
        $ini['spool']['fallback'] = $ini['spool']['fallback'] ?? 'none';

        $ini['redis']['host']     = '127.0.0.1';
        $ini['redis']['port']     = (string)$port;
        $ini['redis']['password'] = $pass;
        $ini['redis']['list_key'] = $ini['redis']['list_key'] ?? 'snmptraps:incoming';
        $ini['redis']['db']       = $ini['redis']['db']       ?? '0';

        // Write in IcingaWeb2 config.ini format (values quoted)
        $out = '';
        foreach ($ini as $section => $values) {
            $out .= "[{$section}]\n";
            if (is_array($values)) {
                foreach ($values as $k => $v) {
                    $out .= "{$k} = \"{$v}\"\n";
                }
            }
            $out .= "\n";
        }

        file_put_contents($path, $out);
    }

    private function _sockCmd($sock, array $args): mixed
    {
        $cmd = '*' . count($args) . "\r\n";
        foreach ($args as $a) {
            $cmd .= '$' . strlen((string)$a) . "\r\n" . $a . "\r\n";
        }
        fwrite($sock, $cmd);
        return $this->_sockRead($sock);
    }

    private function _sockRead($sock): mixed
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
                    $arr[] = $this->_sockRead($sock);
                }
                return $arr;
            default:
                throw new \RuntimeException("Unknown Redis reply type: {$line}");
        }
    }
}

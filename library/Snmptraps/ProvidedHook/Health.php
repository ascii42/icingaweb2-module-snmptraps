<?php

namespace Icinga\Module\Snmptraps\ProvidedHook;

use Exception;
use Icinga\Application\Config;
use Icinga\Application\Hook\HealthHook;
use ipl\Web\Url;

class Health extends HealthHook
{
    public function getName(): string
    {
        return 'SNMP Traps Daemon';
    }

    public function getUrl(): Url
    {
        return Url::fromPath('snmptraps/health');
    }

    public function checkHealth(): void
    {
        $daemonOk = $this->isDaemonRunning($daemonDetail);
        $dbOk     = $this->isDbReachable();

        $cfg      = Config::module('snmptraps');
        $spoolSec = $cfg->getSection('spool');
        $spoolType       = $spoolSec->get('type', 'none');
        $redisConfigured = ($spoolType === 'redis');
        $redisFallback   = ($spoolSec->get('fallback', 'none') === 'file');
        $redisOk         = true;
        $redisError      = null;

        if ($redisConfigured) {
            $redisOk = $this->isRedisReachable($redisError);
        }

        $metrics = [
            'daemon_running' => (int) $daemonOk,
            'db_reachable'   => (int) $dbOk,
        ];
        if ($redisConfigured) {
            $metrics['redis_reachable'] = (int) $redisOk;
        }
        $this->setMetrics($metrics);

        if (! $daemonOk) {
            $this->setState(self::STATE_CRITICAL);
            $this->setMessage('SNMP Traps daemon is not running');
            return;
        }
        if (! $dbOk) {
            $this->setState(self::STATE_CRITICAL);
            $this->setMessage('SNMP Traps daemon database is not reachable');
            return;
        }
        if ($redisConfigured && ! $redisOk) {
            if ($redisFallback) {
                $this->setState(self::STATE_WARNING);
                $this->setMessage('Redis spool unreachable - file fallback active: ' . ($redisError ?? 'unreachable'));
            } else {
                $this->setState(self::STATE_CRITICAL);
                $this->setMessage('SNMP Traps Redis spool is not reachable: ' . ($redisError ?? 'unreachable'));
            }
            return;
        }

        // Check satellite beacon freshness (WARNING only — satellites are external)
        $satWarning = $this->getSatelliteWarning();
        if ($satWarning !== null) {
            $this->setState(self::STATE_WARNING);
            $this->setMessage($satWarning);
            return;
        }

        $this->setState(self::STATE_OK);
        $this->setMessage('SNMP Traps daemon is running' . ($daemonDetail ? ' (' . $daemonDetail . ')' : ''));
    }

    private function getSatelliteWarning(): ?string
    {
        try {
            $cfg   = Config::module('snmptraps');
            $dbSec = $cfg->getSection('database');
            $type  = strtolower($dbSec->get('type', 'mysql'));
            $host  = $dbSec->get('host', 'localhost');
            $port  = (int) $dbSec->get('port', 3306);
            $name  = $dbSec->get('dbname', '');
            $user  = $dbSec->get('username', '');
            $pass  = $dbSec->get('password', '');

            $dsn  = in_array($type, ['mysql', 'mariadb'])
                ? "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4"
                : "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=3";
            $pdo  = new \PDO($dsn, $user, $pass, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
            $rows = $pdo->query(
                'SELECT satellite_id, last_beacon_at FROM snmptrap_satellite'
            )->fetchAll(\PDO::FETCH_ASSOC);

            if (empty($rows)) {
                return null;
            }

            $now   = time();
            $stale = [];
            foreach ($rows as $row) {
                if (empty($row['last_beacon_at'])) {
                    $stale[] = $row['satellite_id'] . ' (no beacon yet)';
                    continue;
                }
                $age = $now - (int) strtotime((string) $row['last_beacon_at']);
                if ($age > 600) {
                    $mins = round($age / 60);
                    $stale[] = $row['satellite_id'] . " ({$mins}min ago)";
                }
            }

            return empty($stale) ? null
                : 'Satellite(s) missed heartbeat: ' . implode(', ', $stale);
        } catch (Exception $e) {
            return null; // satellite table may not exist yet
        }
    }

    private function isDaemonRunning(?string &$detail): bool
    {
        exec('systemctl is-active snmptraps-daemon 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            $detail = trim($lines[0] ?? ($rc === 0 ? 'active' : 'inactive'));
            return $rc === 0;
        }

        exec('pgrep -f "snmptraps-daemon" 2>/dev/null', $pids, $rc2);
        if ($rc2 === 0) {
            $detail = 'pid ' . implode(', ', $pids);
            return true;
        }
        $detail = null;
        return false;
    }

    private function isDbReachable(): bool
    {
        try {
            $cfg   = Config::module('snmptraps');
            $dbSec = $cfg->getSection('database');
            $type  = strtolower($dbSec->get('type', 'mysql'));
            $host  = $dbSec->get('host', 'localhost');
            $port  = (int) $dbSec->get('port', 3306);
            $name  = $dbSec->get('dbname', '');
            $user  = $dbSec->get('username', '');
            $pass  = $dbSec->get('password', '');

            if (in_array($type, ['mysql', 'mariadb'])) {
                $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
                $pdo = new \PDO($dsn, $user, $pass, [
                    \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                    \PDO::ATTR_TIMEOUT => 3,
                ]);
            } else {
                $dsn = "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=3";
                $pdo = new \PDO($dsn, $user, $pass, [
                    \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                ]);
            }
            $pdo->query('SELECT 1');
            return true;
        } catch (Exception $e) {
            return false;
        }
    }

    private function isRedisReachable(?string &$error): bool
    {
        $cfg      = Config::module('snmptraps');
        $redisSec = $cfg->getSection('redis');
        $host     = $redisSec->get('host', '127.0.0.1');
        $port     = (int) $redisSec->get('port', 6381);
        $password = $redisSec->get('password', '');
        $db       = (int) $redisSec->get('db', 0);

        $errno = $errstr = null;
        $sock = @fsockopen($host, $port, $errno, $errstr, 2.0);
        if ($sock === false) {
            $error = "Connect to {$host}:{$port} failed: {$errstr}";
            return false;
        }

        try {
            if ($password !== '') {
                fwrite($sock, "AUTH {$password}\r\n");
                fgets($sock, 128);
            }
            if ($db !== 0) {
                fwrite($sock, "SELECT {$db}\r\n");
                fgets($sock, 128);
            }
            fwrite($sock, "PING\r\n");
            $resp = fgets($sock, 128);
            fclose($sock);

            if (strpos($resp ?? '', 'PONG') === false) {
                $error = 'No PONG response';
                return false;
            }
            $error = null;
            return true;
        } catch (Exception $e) {
            @fclose($sock);
            $error = $e->getMessage();
            return false;
        }
    }
}

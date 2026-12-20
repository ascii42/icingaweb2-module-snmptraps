<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class HealthController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
    }

    public function indexAction(): void
    {
        $this->view->tabs = $this->getTabs()
            ->add('health', [
                'label' => $this->translate('Health'),
                'url'   => Url::fromPath('snmptraps/health'),
            ])
            ->activate('health');

        $this->view->title = $this->translate('SNMP Traps Health');

        $this->view->daemonStatus = $this->getDaemonStatus();
        $this->view->dbStatus     = $this->getDbStatus();
        $this->view->redisStatus  = $this->getRedisStatus();
        $this->view->satellites   = $this->getSatellites();
        $this->view->now          = time();

        $cfg = Config::module('snmptraps');
        $spoolSec  = $cfg->getSection('spool');
        $spoolType = $spoolSec->get('type', 'none');
        $this->view->redisConfigured  = ($spoolType === 'redis');
        $this->view->redisFallback    = ($spoolSec->get('fallback', 'none') === 'file');
        $this->view->spoolType        = $spoolType;

        $this->setAutorefreshInterval(30);
    }

    private function getSatellites(): array
    {
        try {
            $backend = TrapBackend::fromConfig();
            $db      = $backend->getDb();
            return $db->fetchAll(
                'SELECT satellite_id, display_name, last_beacon_at, last_seen_at,
                        last_ip, version, trap_count
                   FROM snmptrap_satellite
                  ORDER BY last_beacon_at DESC, last_seen_at DESC'
            ) ?: [];
        } catch (\Exception $e) {
            return [];
        }
    }

    private function getDaemonStatus(): array
    {
        exec('systemctl is-active snmptraps-daemon 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            $running = ($rc === 0);
            $pid     = null;
            $uptime  = null;

            if ($running) {
                exec('systemctl show snmptraps-daemon --property=ExecMainPID 2>/dev/null', $pidOut);
                $pid = (int) str_replace('ExecMainPID=', '', $pidOut[0] ?? '');
                if (!$pid) $pid = null;

                exec('systemctl show snmptraps-daemon --property=ActiveEnterTimestamp 2>/dev/null', $tsOut);
                $tsStr = str_replace('ActiveEnterTimestamp=', '', $tsOut[0] ?? '');
                if ($tsStr !== '') {
                    $ts = strtotime($tsStr);
                    if ($ts !== false) {
                        $uptime = time() - $ts;
                    }
                }
            }

            return [
                'running' => $running,
                'method'  => 'systemd',
                'detail'  => $running ? 'active' : trim($lines[0] ?? 'inactive'),
                'pid'     => $pid,
                'uptime'  => $uptime,
            ];
        }

        exec('pgrep -f "snmptraps-daemon" 2>/dev/null', $pids, $rc2);
        $running = ($rc2 === 0);
        $pid     = $running ? (int)($pids[0] ?? 0) : null;
        $uptime  = null;
        if ($pid) {
            exec("ps -o etimes= -p {$pid} 2>/dev/null", $etOut, $etRc);
            $uptime = ($etRc === 0 && isset($etOut[0])) ? (int) trim($etOut[0]) : null;
        }
        return [
            'running' => $running,
            'method'  => 'pgrep',
            'detail'  => $running ? 'running' : 'not found',
            'pid'     => $pid ?: null,
            'uptime'  => $uptime,
        ];
    }

    private function getDbStatus(): array
    {
        try {
            $backend   = TrapBackend::fromConfig();
            $db        = $backend->getDb();
            $total     = (int) $db->fetchOne('SELECT COUNT(*) FROM snmptrap');
            $unacked   = (int) $db->fetchOne('SELECT COUNT(*) FROM snmptrap WHERE acknowledged = 0');
            $deduped   = (int) $db->fetchOne(
                'SELECT COALESCE(SUM(event_count - 1), 0) FROM snmptrap WHERE event_count > 1'
            );
            return [
                'ok'      => true,
                'total'   => $total,
                'unacked' => $unacked,
                'deduped' => $deduped,
                'error'   => null,
            ];
        } catch (\Exception $e) {
            return [
                'ok'      => false,
                'total'   => null,
                'unacked' => null,
                'deduped' => null,
                'error'   => $e->getMessage(),
            ];
        }
    }

    private function getRedisStatus(): array
    {
        $cfg      = Config::module('snmptraps');
        $redisSec = $cfg->getSection('redis');
        $host     = $redisSec->get('host', '127.0.0.1');
        $port     = (int) $redisSec->get('port', 6381);
        $password = $redisSec->get('password', '');
        $listKey  = $redisSec->get('list_key', 'snmptraps:incoming');
        $db       = (int) $redisSec->get('db', 0);

        $errno = $errstr = null;
        $sock = @fsockopen($host, $port, $errno, $errstr, 2.0);

        if ($sock === false) {
            return ['ok' => false, 'error' => "Connect failed: {$errstr}", 'queue' => null, 'host' => $host, 'port' => $port];
        }

        try {
            $send = function (string $cmd) use ($sock): string {
                fwrite($sock, $cmd);
                $line = fgets($sock, 512);
                return rtrim($line ?? '');
            };

            if ($password !== '') {
                $send("AUTH {$password}\r\n");
            }
            if ($db !== 0) {
                $send("SELECT {$db}\r\n");
            }

            $resp  = $send("LLEN {$listKey}\r\n");
            $queue = (int) ltrim($resp, ':');

            $resp2  = $send("PING\r\n");
            $pong   = (strpos($resp2, 'PONG') !== false || strpos($resp2, '+PONG') !== false);

            fclose($sock);

            return [
                'ok'    => $pong,
                'queue' => $queue,
                'host'  => $host,
                'port'  => $port,
                'error' => $pong ? null : 'No PONG response',
            ];
        } catch (\Exception $e) {
            @fclose($sock);
            return ['ok' => false, 'error' => $e->getMessage(), 'queue' => null, 'host' => $host, 'port' => $port];
        }
    }
}

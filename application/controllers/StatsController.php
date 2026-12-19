<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class StatsController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
    }

    public function indexAction(): void
    {
        $this->view->tabs = $this->getTabs()
            ->add('stats', [
                'label' => $this->translate('Statistics'),
                'url'   => Url::fromPath('snmptraps/stats'),
            ])
            ->activate('stats');

        $backend = TrapBackend::fromConfig();
        $db      = $backend->getDb();
        $isPg    = $backend->isPgsqlPublic();

        // ---- Summary counters ----
        $this->view->total     = (int) $db->fetchOne("SELECT COUNT(*) FROM snmptrap");
        $this->view->unacked   = (int) $db->fetchOne("SELECT COUNT(*) FROM snmptrap WHERE acknowledged = 0");
        $this->view->acked     = (int) $db->fetchOne("SELECT COUNT(*) FROM snmptrap WHERE acknowledged = 1");
        $this->view->deduped   = (int) $db->fetchOne(
            "SELECT COALESCE(SUM(event_count - 1), 0) FROM snmptrap WHERE event_count > 1"
        );

        // ---- Traps over time (last 24 h, hourly buckets) ----
        $truncExpr = $isPg
            ? "DATE_TRUNC('hour', received_at)"
            : "DATE_FORMAT(received_at, '%Y-%m-%d %H:00:00')";

        $timeRows = $db->fetchAll(
            "SELECT {$truncExpr} AS bucket, COUNT(*) AS cnt
               FROM snmptrap
              WHERE received_at >= " . ($isPg ? "NOW() - INTERVAL '24 hours'" : "DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)")
            . " GROUP BY bucket ORDER BY bucket ASC"
        );
        $this->view->timeData = array_values(array_map(
            fn($r) => ['bucket' => substr((string)$r['bucket'], 0, 16), 'cnt' => (int)$r['cnt']],
            (array)$timeRows
        ));

        // ---- Traps by severity ----
        $sevRows = $db->fetchAll(
            "SELECT severity, COUNT(*) AS cnt FROM snmptrap GROUP BY severity ORDER BY cnt DESC"
        );
        $this->view->sevData = array_values(array_map(
            fn($r) => ['severity' => $r['severity'], 'cnt' => (int)$r['cnt']],
            (array)$sevRows
        ));

        // ---- Top 10 senders ----
        $senderRows = $db->fetchAll(
            "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                    host_address, COUNT(*) AS cnt
               FROM snmptrap
              GROUP BY host_name, host_address
              ORDER BY cnt DESC
              LIMIT 10"
        );
        $this->view->topSenders = array_values(array_map(
            fn($r) => ['host' => $r['host'], 'ip' => $r['host_address'], 'cnt' => (int)$r['cnt']],
            (array)$senderRows
        ));

        // ---- Top 10 trap types ----
        $typeRows = $db->fetchAll(
            "SELECT COALESCE(NULLIF(oo.display_name,''), NULLIF(om.name,''), t.trap_name, t.trap_oid) AS name,
                    t.trap_oid, COUNT(*) AS cnt
               FROM snmptrap t
               LEFT JOIN snmptrap_oid_override oo ON oo.oid = t.trap_oid
               LEFT JOIN snmptrap_oid_map      om ON om.oid = t.trap_oid
              GROUP BY t.trap_oid, oo.display_name, om.name, t.trap_name
              ORDER BY cnt DESC
              LIMIT 10"
        );
        $this->view->topTypes = array_values(array_map(
            fn($r) => ['name' => $r['name'], 'oid' => $r['trap_oid'], 'cnt' => (int)$r['cnt']],
            (array)$typeRows
        ));

        // ---- Top 10 unacknowledged senders ----
        $unackedSenderRows = $db->fetchAll(
            "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                    host_address, COUNT(*) AS cnt
               FROM snmptrap
              WHERE acknowledged = 0
              GROUP BY host_name, host_address
              ORDER BY cnt DESC
              LIMIT 10"
        );
        $this->view->topUnackedSenders = array_values(array_map(
            fn($r) => ['host' => $r['host'], 'ip' => $r['host_address'], 'cnt' => (int)$r['cnt']],
            (array)$unackedSenderRows
        ));

        // ---- Traps per day (last 30 days) ----
        $truncDay = $isPg
            ? "DATE_TRUNC('day', received_at)"
            : "DATE_FORMAT(received_at, '%Y-%m-%d')";
        $dailyRows = $db->fetchAll(
            "SELECT {$truncDay} AS bucket, COUNT(*) AS cnt
               FROM snmptrap
              WHERE received_at >= " . ($isPg ? "NOW() - INTERVAL '30 days'" : "DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)")
            . " GROUP BY bucket ORDER BY bucket ASC"
        );
        $this->view->dailyData = array_values(array_map(
            fn($r) => ['bucket' => substr((string)$r['bucket'], 0, 10), 'cnt' => (int)$r['cnt']],
            (array)$dailyRows
        ));
    }
}

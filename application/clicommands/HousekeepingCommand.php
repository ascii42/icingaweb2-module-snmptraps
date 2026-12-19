<?php

namespace Icinga\Module\Snmptraps\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;
use Icinga\Module\Snmptraps\Backend\TrapBackend;

/**
 * SNMP Traps database housekeeping
 *
 * Usage:
 *   icingacli snmptraps housekeeping run [--dry-run]
 *
 * Recommended cron (daily at 02:30):
 *   30 2 * * * icinga icingacli snmptraps housekeeping run
 */
class HousekeepingCommand extends Command
{
    /**
     * Delete old traps and auto-acknowledge according to the configured settings.
     *
     * USAGE
     *
     *   icingacli snmptraps housekeeping run [--dry-run]
     *
     * OPTIONS
     *
     *   --dry-run   Print how many rows would be affected without making changes.
     */
    public function runAction(): void
    {
        $cfg = Config::module('snmptraps');
        $hk  = $cfg->getSection('housekeeping');

        $retDays   = (int)$hk->get('retention_days', 90);
        $ackDays   = (int)$hk->get('retention_acknowledged_days', 30);
        $autoAckH  = (int)$hk->get('auto_ack_hours', 0);
        $dryRun    = $this->params->shift('dry-run', false);

        $backend = TrapBackend::fromConfig();
        $db      = $backend->getDb();

        $deleted   = 0;
        $autoAcked = 0;

        // Auto-acknowledge old unacknowledged traps
        if ($autoAckH > 0) {
            $where = $db->quoteInto(
                "acknowledged = 0 AND received_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? HOUR)",
                $autoAckH
            );
            if ($dryRun) {
                $count = $db->fetchOne("SELECT COUNT(*) FROM snmptrap WHERE {$where}");
                printf("dry-run: %d trap(s) would be auto-acknowledged (auto_ack_hours=%d)\n",
                       (int)$count, $autoAckH);
            } else {
                $autoAcked = $db->update('snmptrap', [
                    'acknowledged'    => 1,
                    'acknowledged_by' => 'auto',
                    'acknowledged_at' => date('Y-m-d H:i:s'),
                ], $where);
            }
        }

        // Delete old traps beyond global retention
        if ($retDays > 0) {
            $where = $db->quoteInto(
                "received_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)",
                $retDays
            );
            if ($dryRun) {
                $count = $db->fetchOne("SELECT COUNT(*) FROM snmptrap WHERE {$where}");
                printf("dry-run: %d trap(s) would be deleted (retention_days=%d)\n", (int)$count, $retDays);
            } else {
                $deleted += $db->delete('snmptrap', $where);
            }
        }

        // Delete acknowledged traps beyond ack retention
        if ($ackDays > 0) {
            $where = $db->quoteInto(
                "acknowledged = 1 AND acknowledged_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ? DAY)",
                $ackDays
            );
            if ($dryRun) {
                $count = $db->fetchOne("SELECT COUNT(*) FROM snmptrap WHERE {$where}");
                printf("dry-run: %d acknowledged trap(s) would be deleted (retention_acknowledged_days=%d)\n",
                       (int)$count, $ackDays);
            } else {
                $deleted += $db->delete('snmptrap', $where);
            }
        }

        if (!$dryRun) {
            printf("Housekeeping complete: %d trap(s) deleted, %d auto-acknowledged.\n",
                   $deleted, $autoAcked);
        }
    }
}

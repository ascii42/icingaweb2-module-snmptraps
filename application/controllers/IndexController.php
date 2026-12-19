<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;

class IndexController extends Controller
{
    public function indexAction(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->getTabs()->add('overview', [
            'label' => $this->translate('Overview'),
            'url'   => \Icinga\Web\Url::fromPath('snmptraps'),
        ])->activate('overview');

        $this->view->title = $this->translate('SNMP Traps — Overview');

        try {
            $backend = TrapBackend::fromConfig();
            $this->view->counts = $backend->getSummaryCounts();

            // Last 5 unacknowledged traps
            $sel = $backend->selectTraps(['acknowledged' => 0]);
            $sel->limit(5);
            $this->view->recentTraps = $backend->getDb()->fetchAll($sel);
        } catch (\Exception $e) {
            $this->view->counts = ['total' => 0, 'critical' => 0, 'warning' => 0, 'unacked' => 0];
            $this->view->recentTraps = [];
            $this->view->backendError = $e->getMessage();
        }
    }
}

<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class EventController extends Controller
{
    /** @var TrapBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->backend = TrapBackend::fromConfig();
    }

    // -------------------------------------------------------------------------
    // Static asset: serve bundled Chart.js from module public/js/
    // -------------------------------------------------------------------------
    public function chartjsAction(): void
    {
        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $file = realpath(dirname(__DIR__, 2) . '/public/js/chart.umd.min.js');
        if ($file === false || !file_exists($file)) {
            $this->getResponse()->setHttpResponseCode(404);
            return;
        }
        $this->getResponse()
            ->setHeader('Content-Type', 'application/javascript', true)
            ->setHeader('Cache-Control', 'public, max-age=604800', true)
            ->setBody(file_get_contents($file));
    }

    // -------------------------------------------------------------------------
    // List of traps
    // -------------------------------------------------------------------------
    public function indexAction(): void
    {
        $this->getTabs()->add('events', [
            'label' => $this->translate('Events'),
            'url'   => Url::fromPath('snmptraps/event'),
        ])->activate('events');

        $this->view->title = $this->translate('SNMP Trap Events');

        // Collect filter parameters from request
        $params = $this->getRequest()->getParams();
        $filters = [];
        foreach (['host_address', 'host_name', 'severity', 'snmp_version',
                  'community', 'trap_oid', 'acknowledged'] as $col) {
            if (!empty($params[$col]) || ($col === 'acknowledged' && isset($params[$col]))) {
                $filters[$col] = $params[$col];
            }
        }
        $search  = $this->params->get('q', null);
        $page    = max(1, (int) $this->params->get('page', 1));
        $perPage = max(10, min(500, (int) $this->params->get('limit', 50)));

        $select = $this->backend->selectTraps($filters, $search);

        // Total count before pagination
        $countSelect = clone $select;
        $countSelect->reset(\Zend_Db_Select::COLUMNS)
                    ->reset(\Zend_Db_Select::ORDER)
                    ->columns(['cnt' => 'COUNT(*)']);
        $total = (int) $this->backend->getDb()->fetchOne($countSelect);

        $select->limit($perPage, ($page - 1) * $perPage);

        $this->view->traps       = $this->backend->getDb()->fetchAll($select);
        $this->view->total       = $total;
        $this->view->page        = $page;
        $this->view->perPage     = $perPage;
        $this->view->totalPages  = (int) ceil($total / $perPage);
        $this->view->filters     = $filters;
        $this->view->search      = $search;
        $this->view->canAck          = $this->hasPermission('snmptraps/acknowledge');
        $this->view->canDelete       = $this->hasPermission('snmptraps/delete');
        $this->view->canManageFilters = $this->hasPermission('snmptraps/manage-filters');
        $this->view->inSearch        = (bool) $this->params->get('_in_search', false);
        $this->view->chartData       = $this->view->inSearch ? [] : $this->backend->selectTrapChart($filters, $search);
    }

    // -------------------------------------------------------------------------
    // Single trap detail
    // -------------------------------------------------------------------------
    public function showAction(): void
    {
        $this->getTabs()->add('events', [
            'label' => $this->translate('Events'),
            'url'   => Url::fromPath('snmptraps/event'),
        ])->activate('events');

        $id = (int) $this->params->getRequired('id');
        $trap = $this->backend->fetchTrap($id);
        if ($trap === null) {
            $this->httpNotFound($this->translate('Trap not found'));
        }
        $this->view->title    = sprintf($this->translate('Trap #%d'), $id);
        $this->view->trap     = $trap;
        $this->view->varbinds = $this->backend->fetchVarbinds($id);
        $this->view->canAck          = $this->hasPermission('snmptraps/acknowledge');
        $this->view->canDelete       = $this->hasPermission('snmptraps/delete');
        $this->view->canManageFilters = $this->hasPermission('snmptraps/manage-filters');
        $this->view->canManageMibs   = $this->hasPermission('snmptraps/manage-mibs');
    }

    // -------------------------------------------------------------------------
    // Acknowledge / unacknowledge
    // -------------------------------------------------------------------------
    public function acknowledgeAction(): void
    {
        $this->assertPermission('snmptraps/acknowledge');
        $this->assertHttpMethod('POST');

        $id  = (int) $this->params->getRequired('id');
        $ack = (int) $this->params->get('ack', 1);

        if ($ack) {
            $this->backend->acknowledgeTrap($id, $this->Auth()->getUser()->getUsername());
        } else {
            $this->backend->unacknowledgeTrap($id);
        }

        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Delete single trap
    // -------------------------------------------------------------------------
    public function deleteAction(): void
    {
        $this->assertPermission('snmptraps/delete');
        $this->assertHttpMethod('POST');

        $id = (int) $this->params->getRequired('id');
        $this->backend->deleteTrap($id);
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Bulk delete (checked checkboxes)
    // -------------------------------------------------------------------------
    public function bulkdeleteAction(): void
    {
        $this->assertPermission('snmptraps/delete');
        $this->assertHttpMethod('POST');

        $raw = $this->getRequest()->getPost('ids');
        if (is_array($raw)) {
            $ids = array_filter(array_map('intval', $raw));
        } else {
            $ids = array_filter(array_map('intval', explode(',', (string)$raw)));
        }
        if (!empty($ids)) {
            $this->backend->deleteTraps($ids);
        }
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Bulk acknowledge (checked checkboxes)
    // -------------------------------------------------------------------------
    public function bulkacknowledgeAction(): void
    {
        $this->assertPermission('snmptraps/acknowledge');
        $this->assertHttpMethod('POST');

        $raw = $this->getRequest()->getPost('ids');
        if (is_array($raw)) {
            $ids = array_filter(array_map('intval', $raw));
        } else {
            $ids = array_filter(array_map('intval', explode(',', (string)$raw)));
        }
        if (!empty($ids)) {
            $this->backend->acknowledgeTraps($ids, $this->Auth()->getUser()->getUsername());
        }
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Acknowledge all (matching current filter)
    // -------------------------------------------------------------------------
    public function acknowledgeallAction(): void
    {
        $this->assertPermission('snmptraps/acknowledge');
        $this->assertHttpMethod('POST');

        $post    = $this->getRequest()->getPost();
        $filters = [];
        foreach (['host_address', 'host_name', 'severity', 'snmp_version',
                  'community', 'trap_oid'] as $col) {
            if (!empty($post[$col])) {
                $filters[$col] = $post[$col];
            }
        }
        $search = !empty($post['q']) ? $post['q'] : null;
        $this->backend->acknowledgeAllTraps($filters, $search, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Merge selected traps into the oldest one
    // -------------------------------------------------------------------------
    public function mergeAction(): void
    {
        $this->assertPermission('snmptraps/delete');
        $this->assertHttpMethod('POST');

        $raw = $this->getRequest()->getPost('ids');
        if (is_array($raw)) {
            $ids = array_filter(array_map('intval', $raw));
        } else {
            $ids = array_filter(array_map('intval', explode(',', (string)$raw)));
        }
        if (count($ids) >= 2) {
            $this->backend->mergeTraps(array_values($ids));
        }
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }

    // -------------------------------------------------------------------------
    // Delete all (matching current filter)
    // -------------------------------------------------------------------------
    public function deleteallAction(): void
    {
        $this->assertPermission('snmptraps/delete');
        $this->assertHttpMethod('POST');

        $post    = $this->getRequest()->getPost();
        $filters = [];
        foreach (['host_address', 'host_name', 'severity', 'snmp_version',
                  'community', 'trap_oid', 'acknowledged'] as $col) {
            if (isset($post[$col]) && $post[$col] !== '') {
                $filters[$col] = $post[$col];
            }
        }
        $search = !empty($post['q']) ? $post['q'] : null;
        $this->backend->deleteAllTraps($filters, $search);
        $this->redirectNow(Url::fromPath('snmptraps/event'));
    }
}

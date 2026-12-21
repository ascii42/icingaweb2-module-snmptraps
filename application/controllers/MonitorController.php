<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class MonitorController extends Controller
{
    /** @var TrapBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->backend = TrapBackend::fromConfig();
    }

    // -------------------------------------------------------------------------
    // Monitor rule list
    // -------------------------------------------------------------------------
    public function indexAction(): void
    {
        $this->getTabs()
            ->add('monitor', [
                'label' => $this->translate('Monitoring Rules'),
                'url'   => Url::fromPath('snmptraps/monitor'),
            ])
            ->add('director', [
                'label' => $this->translate('Director Integration'),
                'url'   => Url::fromPath('snmptraps/director'),
            ])
            ->activate('monitor');

        $this->view->title    = $this->translate('Monitoring Rules');
        $this->view->rules    = $this->backend->fetchMonitorRules();
        $this->view->canManage = $this->hasPermission('snmptraps/manage-filters');
    }

    // -------------------------------------------------------------------------
    // Add / edit a monitor rule
    // -------------------------------------------------------------------------
    public function editAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $id   = $this->params->get('id') !== null ? (int)$this->params->get('id') : null;
        $rule = $id !== null ? $this->backend->fetchMonitorRule($id) : null;

        $this->view->title = $id !== null
            ? $this->translate('Edit Monitor Rule')
            : $this->translate('Add Monitor Rule');
        $this->view->rule  = $rule;

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            // Validate and collect host patterns (one per line, non-empty)
            $rawPatterns = trim($post['host_patterns'] ?? '');
            $patterns    = array_values(array_filter(
                array_map('trim', explode("\n", $rawPatterns))
            ));

            $name = trim($post['name'] ?? '');

            if (empty($patterns) || $name === '') {
                Notification::error($this->translate(
                    'Rule name and at least one host pattern are required.'
                ));
                $this->redirectNow($id !== null
                    ? Url::fromPath('snmptraps/monitor/edit', ['id' => $id])
                    : Url::fromPath('snmptraps/monitor/edit')
                );
            }

            $data = [
                'name'                 => $name,
                'description'          => trim($post['description'] ?? ''),
                'host_patterns'        => json_encode($patterns, JSON_UNESCAPED_UNICODE),
                'trap_oid_filter'      => trim($post['trap_oid_filter'] ?? '') ?: null,
                'min_severity'         => in_array($post['min_severity'] ?? '', ['debug','info','notice','warning','error','critical','alert','emergency','unknown'], true)
                                          ? $post['min_severity']
                                          : 'info',
                'lookback_hours'       => max(1, (int)($post['lookback_hours'] ?? 24)),
                'only_unacked'         => empty($post['only_unacked']) ? 0 : 1,
                'auto_ok_after_hours'  => max(0, (int)($post['auto_ok_after_hours'] ?? 0)),
                'passive_enabled'      => empty($post['passive_enabled']) ? 0 : 1,
                'passive_service'      => trim($post['passive_service'] ?? ''),
                'passive_output_mode'  => in_array($post['passive_output_mode'] ?? '', ['summary','detailed','last'], true)
                                          ? $post['passive_output_mode'] : 'summary',
                'passive_max_lines'    => max(1, min(50, (int)($post['passive_max_lines'] ?? 10))),
                'notif_enabled'        => empty($post['notif_enabled']) ? 0 : 1,
                'enabled'              => empty($post['enabled'])      ? 0 : 1,
                'created_by'      => $this->Auth()->getUser()->getUsername(),
                'updated_by'      => $this->Auth()->getUser()->getUsername(),
            ];

            $this->backend->saveMonitorRule($data, $id);
            Notification::success($this->translate('Monitor rule saved.'));
            $this->redirectNow(Url::fromPath('snmptraps/monitor'));
        }
    }

    // -------------------------------------------------------------------------
    // Delete a monitor rule
    // -------------------------------------------------------------------------
    public function deleteAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->assertHttpMethod('POST');
        $id = (int) $this->params->getRequired('id');
        $this->backend->deleteMonitorRule($id);
        $this->redirectNow(Url::fromPath('snmptraps/monitor'));
    }
}

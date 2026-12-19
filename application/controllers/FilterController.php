<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class FilterController extends Controller
{
    /** @var TrapBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->backend = TrapBackend::fromConfig();
    }

    // -------------------------------------------------------------------------
    // List all filter rules
    // -------------------------------------------------------------------------
    public function indexAction(): void
    {
        $this->getTabs()->add('filter', [
            'label' => $this->translate('Filter Rules'),
            'url'   => Url::fromPath('snmptraps/filter'),
        ])->activate('filter');

        $this->view->title     = $this->translate('Filter Rules');
        $this->view->rules     = $this->backend->fetchFilterRules();
        $this->view->canManage = $this->hasPermission('snmptraps/manage-filters');
    }

    // -------------------------------------------------------------------------
    // Add a new rule
    // -------------------------------------------------------------------------
    public function addAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->view->title   = $this->translate('Add Filter Rule');
        $this->view->rule    = null;
        $this->view->error   = null;
        $this->view->v3users = $this->loadV3Usernames();
        $this->_handleRuleForm();
        $this->render('edit');
    }

    // -------------------------------------------------------------------------
    // Edit existing rule
    // -------------------------------------------------------------------------
    public function editAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $id   = (int) $this->params->getRequired('id');
        $rule = $this->backend->fetchFilterRule($id);
        if ($rule === null) {
            $this->httpNotFound($this->translate('Filter rule not found'));
        }
        // Decode conditions JSON for the form
        if (is_string($rule['conditions'])) {
            $rule['conditions'] = json_decode($rule['conditions'], true) ?? [];
        }
        $this->view->title   = $this->translate('Edit Filter Rule');
        $this->view->rule    = $rule;
        $this->view->error   = null;
        $this->view->v3users = $this->loadV3Usernames();
        $this->_handleRuleForm($id);
    }

    private function loadV3Usernames(): array
    {
        $cfg   = Config::module('snmptraps');
        $names = [];
        $section = $cfg->getSection('snmpv3_users');
        if ($section) {
            foreach ($section as $k => $v) {
                $names[] = (string)$k;
            }
        }
        return $names;
    }

    // -------------------------------------------------------------------------
    // Delete a rule
    // -------------------------------------------------------------------------
    public function deleteAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->assertHttpMethod('POST');
        $id = (int) $this->params->getRequired('id');
        $this->backend->deleteFilterRule($id);
        $this->redirectNow(Url::fromPath('snmptraps/filter'));
    }

    // -------------------------------------------------------------------------
    // Toggle enabled/disabled
    // -------------------------------------------------------------------------
    public function toggleAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->assertHttpMethod('POST');
        $id      = (int) $this->params->getRequired('id');
        $enabled = (bool) $this->params->get('enabled', 1);
        $this->backend->toggleFilterRule($id, $enabled);
        $this->redirectNow(Url::fromPath('snmptraps/filter'));
    }

    // -------------------------------------------------------------------------
    // Shared form-handling logic
    // -------------------------------------------------------------------------
    private function _handleRuleForm(?int $id = null): void
    {
        if (!$this->getRequest()->isPost()) {
            return;
        }
        $post = $this->getRequest()->getPost();

        // Rebuild conditions array from dynamic form rows
        $conditions = [];
        $fields    = $post['cond_field']    ?? [];
        $operators = $post['cond_operator'] ?? [];
        $values    = $post['cond_value']    ?? [];
        foreach ($fields as $i => $field) {
            if (!empty($field)) {
                $conditions[] = [
                    'field'    => $field,
                    'operator' => $operators[$i] ?? 'eq',
                    'value'    => $values[$i]    ?? '',
                ];
            }
        }

        if (empty($conditions)) {
            $this->view->error = $this->translate('At least one condition is required.');
            return;
        }

        $data = [
            'name'         => trim($post['name'] ?? ''),
            'description'  => trim($post['description'] ?? ''),
            'priority'     => (int) ($post['priority'] ?? 100),
            'enabled'      => isset($post['enabled']) ? 1 : 0,
            'action'       => $post['action'] ?? 'drop',
            'action_param' => trim($post['action_param'] ?? '') ?: null,
            'conditions'   => json_encode($conditions, JSON_UNESCAPED_UNICODE),
            'created_by'   => $this->Auth()->getUser()->getUsername(),
            'updated_by'   => $this->Auth()->getUser()->getUsername(),
        ];

        if (empty($data['name'])) {
            $this->view->error = $this->translate('Rule name is required.');
            return;
        }

        $this->backend->saveFilterRule($data, $id);
        $this->redirectNow(Url::fromPath('snmptraps/filter'));
    }
}

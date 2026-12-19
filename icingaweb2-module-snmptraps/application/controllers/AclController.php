<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

/**
 * Simplified ACL UI for IP addresses and SNMP communities.
 * Stored as filter rules: action=accept (allow, priority 5) or action=drop (block, priority 1).
 * Default with no rules = accept everything (daemon behaviour when no rule matches).
 */
class AclController extends Controller
{
    /** @var TrapBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->backend = TrapBackend::fromConfig();
    }

    // -------------------------------------------------------------------------
    // ACL overview
    // -------------------------------------------------------------------------
    public function indexAction(): void
    {
        $this->getTabs()->add('acl', [
            'label' => $this->translate('Access Control'),
            'url'   => Url::fromPath('snmptraps/acl'),
        ])->activate('acl');

        $this->view->title     = $this->translate('Access Control');
        $this->view->canManage = $this->hasPermission('snmptraps/manage-filters');

        if ($this->getRequest()->isPost() && $this->view->canManage) {
            $post = $this->getRequest()->getPost();
            $type = $post['rule_type'] ?? '';
            $val  = trim($post['rule_value'] ?? '');
            $pri  = (int)($post['rule_priority'] ?? 10);

            $typeMap = [
                'allow_ip'        => ['host_address', 'accept', null],
                'allow_community' => ['community',    'accept', null],
                'allow_v3user'    => ['community',    'accept', 'v3user'],
                'block_ip'        => ['host_address', 'drop',   null],
                'block_community' => ['community',    'drop',   null],
                'block_v3user'    => ['community',    'drop',   'v3user'],
            ];

            if ($val !== '' && isset($typeMap[$type])) {
                [$field, $action, $marker] = $typeMap[$type];
                $typeLabel = match($type) {
                    'allow_ip'        => 'Allow IP ',
                    'allow_community' => 'Allow community ',
                    'allow_v3user'    => 'Allow v3user ',
                    'block_ip'        => 'Block IP ',
                    'block_community' => 'Block community ',
                    'block_v3user'    => 'Block v3user ',
                    default           => 'ACL ',
                };
                $label = 'ACL: ' . $typeLabel . $val;
                $this->_createRule($field, $val, $action, $label, $pri, $marker);
            }

            $this->redirectNow(Url::fromPath('snmptraps/acl'));
        }

        // Split all drop/accept rules by field
        $allRules    = $this->backend->fetchFilterRules();
        $ipAllow     = [];
        $commAllow   = [];
        $v3Allow     = [];
        $ipBlock     = [];
        $commBlock   = [];
        $v3Block     = [];
        $otherRules  = [];

        foreach ($allRules as $rule) {
            if (!in_array($rule['action'], ['accept', 'drop'], true)) {
                continue;
            }
            $conditions = is_string($rule['conditions'])
                ? (json_decode($rule['conditions'], true) ?? [])
                : (array) $rule['conditions'];

            if (count($conditions) === 1) {
                $field    = $conditions[0]['field'] ?? '';
                $isV3user = ($rule['action_param'] ?? '') === 'v3user';

                if ($field === 'host_address') {
                    if ($rule['action'] === 'accept') {
                        $ipAllow[] = $rule;
                    } else {
                        $ipBlock[] = $rule;
                    }
                    continue;
                }
                if ($field === 'community') {
                    if ($isV3user) {
                        if ($rule['action'] === 'accept') {
                            $v3Allow[] = $rule;
                        } else {
                            $v3Block[] = $rule;
                        }
                    } else {
                        if ($rule['action'] === 'accept') {
                            $commAllow[] = $rule;
                        } else {
                            $commBlock[] = $rule;
                        }
                    }
                    continue;
                }
            }
            if (in_array($rule['action'], ['accept', 'drop'], true)) {
                $otherRules[] = $rule;
            }
        }

        $this->view->ipAllow    = $ipAllow;
        $this->view->commAllow  = $commAllow;
        $this->view->v3Allow    = $v3Allow;
        $this->view->ipBlock    = $ipBlock;
        $this->view->commBlock  = $commBlock;
        $this->view->v3Block    = $v3Block;
        $this->view->otherRules = $otherRules;
        $this->view->v3users    = $this->loadV3Usernames();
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
    // Remove a rule
    // -------------------------------------------------------------------------
    public function deleteAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->assertHttpMethod('POST');
        $id = (int) $this->params->getRequired('id');
        $this->backend->deleteFilterRule($id);
        $this->redirectNow(Url::fromPath('snmptraps/acl'));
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
        $this->redirectNow(Url::fromPath('snmptraps/acl'));
    }

    // -------------------------------------------------------------------------
    // Helper: create a filter rule from an IP/community string.
    // Handles wildcards and approximate CIDR notation.
    // -------------------------------------------------------------------------
    private function _createRule(string $field, string $value, string $action,
                                  string $name, int $priority, ?string $marker = null): void
    {
        // Wildcard / CIDR → operator mapping
        if ($value === '*' || $value === '0.0.0.0/0' || $value === '::/0') {
            $operator = 'regex';
            $value    = '.*';
        } elseif (substr($value, -2) === '.*') {
            $operator = 'startswith';
            $value    = substr($value, 0, -1);
        } elseif (preg_match('|^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/24$|', $value, $m)) {
            $operator = 'startswith';
            $value    = $m[1] . '.';
        } elseif (preg_match('|^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}/16$|', $value, $m)) {
            $operator = 'startswith';
            $value    = $m[1] . '.';
        } elseif (strpos($value, '*') !== false || strpos($value, '%') !== false) {
            $operator = 'regex';
            $value    = str_replace(['*', '%'], '.*', preg_quote($value, '/'));
        } else {
            $operator = 'eq';
        }

        $this->backend->saveFilterRule([
            'name'         => $name,
            'description'  => '',
            'priority'     => $priority,
            'enabled'      => 1,
            'action'       => $action,
            'action_param' => $marker,
            'conditions'   => json_encode([[
                'field'    => $field,
                'operator' => $operator,
                'value'    => $value,
            ]], JSON_UNESCAPED_UNICODE),
            'created_by'   => $this->Auth()->getUser()->getUsername(),
            'updated_by'   => $this->Auth()->getUser()->getUsername(),
        ], null);
    }
}

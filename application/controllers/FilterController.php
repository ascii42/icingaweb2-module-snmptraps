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

        $this->view->title          = $this->translate('Filter Rules');
        $this->view->rules          = $this->backend->fetchFilterRules();
        $this->view->canManage      = $this->hasPermission('snmptraps/manage-filters');
        $this->view->defaultsCreated = (int) $this->params->get('defaults_created', -1);
        $this->view->defaultsSkipped = (int) $this->params->get('defaults_skipped', 0);
    }

    // -------------------------------------------------------------------------
    // Add a new rule
    // -------------------------------------------------------------------------
    public function addAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->view->title   = $this->translate('Add Filter Rule');
        $this->view->error   = null;
        $this->view->v3users = $this->loadV3Usernames();

        // Pre-populate conditions when creating a filter from an existing trap
        $fromTrapId = (int) $this->params->get('from_trap', 0);
        if ($fromTrapId > 0 && !$this->getRequest()->isPost()) {
            $trap = $this->backend->fetchTrap($fromTrapId);
            if ($trap !== null) {
                $conditions = [
                    ['field' => 'trap_oid',    'operator' => 'eq', 'value' => $trap['trap_oid']],
                    ['field' => 'host_address', 'operator' => 'eq', 'value' => $trap['host_address']],
                ];
                $trapName = !empty($trap['trap_name']) ? $trap['trap_name'] : $trap['trap_oid'];
                $this->view->rule = [
                    'name'       => $trapName,
                    'description' => sprintf($this->translate('Auto-created from trap #%d'), $fromTrapId),
                    'priority'   => 100,
                    'enabled'    => 1,
                    'action'     => 'drop',
                    'action_param' => null,
                    'conditions' => $conditions,
                ];
            } else {
                $this->view->rule = null;
            }
        } else {
            $this->view->rule = null;
        }

        $this->_handleRuleForm();
        $this->render('edit');
    }

    // -------------------------------------------------------------------------
    // Pre-populate filter form from multiple selected trap IDs (OR match)
    // -------------------------------------------------------------------------
    public function createfromselectedAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');

        $raw = $this->getRequest()->getPost('ids');
        if (is_array($raw)) {
            $ids = array_values(array_filter(array_map('intval', $raw)));
        } else {
            $ids = array_values(array_filter(array_map('intval', explode(',', (string)$raw))));
        }

        $conditions = [];
        $seen = [];
        foreach ($ids as $trapId) {
            $trap = $this->backend->fetchTrap($trapId);
            if ($trap === null) continue;
            if (isset($seen[$trap['trap_oid']])) continue;
            $seen[$trap['trap_oid']] = true;
            $conditions[] = ['field' => 'trap_oid', 'operator' => 'eq', 'value' => $trap['trap_oid']];
        }
        if (empty($conditions)) {
            $this->redirectNow(Url::fromPath('snmptraps/filter/add'));
            return;
        }

        // For a single unique OID fall back to single-trap flow with host pre-fill
        if (count($conditions) === 1 && !empty($ids)) {
            $trap = $this->backend->fetchTrap($ids[0]);
            if ($trap !== null) {
                $conditions[] = ['field' => 'host_address', 'operator' => 'eq', 'value' => $trap['host_address']];
            }
        }

        $matchMode = count($conditions) > 2 || (count($conditions) >= 2 && count(array_unique(array_column($conditions, 'field'))) === 1)
            ? 'any' : 'all';

        // All trap_oid conditions → OR; mixed host+oid → AND
        $allOid = count(array_filter($conditions, fn($c) => $c['field'] === 'trap_oid')) === count($conditions);
        if ($allOid && count($conditions) > 1) {
            $matchMode = 'any';
        }

        $this->view->title   = $this->translate('Add Filter Rule');
        $this->view->error   = null;
        $this->view->v3users = $this->loadV3Usernames();
        $this->view->rule    = [
            'name'        => sprintf($this->translate('Filter for %d trap(s)'), count($ids)),
            'description' => sprintf($this->translate('Auto-created from trap IDs: %s'), implode(', ', $ids)),
            'priority'    => 100,
            'enabled'     => 1,
            'action'      => 'drop',
            'action_param'=> null,
            'match_mode'  => $matchMode,
            'conditions'  => $conditions,
        ];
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
        $this->signalDaemonReload();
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
        $this->signalDaemonReload();
        $this->redirectNow(Url::fromPath('snmptraps/filter'));
    }

    // -------------------------------------------------------------------------
    // Load built-in default severity rules
    // -------------------------------------------------------------------------
    public function loaddefaultsAction(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
        $this->assertHttpMethod('POST');

        $defaults  = $this->getDefaultSeverityRules();
        $existing  = $this->backend->fetchFilterRules();
        $existingNames = array_column($existing, 'name');
        $username  = $this->Auth()->getUser()->getUsername();

        $created = 0;
        $skipped = 0;
        foreach ($defaults as $rule) {
            if (in_array($rule['name'], $existingNames, true)) {
                $skipped++;
                continue;
            }
            $rule['created_by'] = $username;
            $rule['updated_by'] = $username;
            $this->backend->saveFilterRule($rule, null);
            $created++;
        }

        $this->signalDaemonReload();
        $this->redirectNow(Url::fromPath('snmptraps/filter', [
            'defaults_created' => $created,
            'defaults_skipped' => $skipped,
        ]));
    }

    private function getDefaultSeverityRules(): array
    {
        $kw = function (string $word): array {
            return ['field' => 'trap_name', 'operator' => 'contains', 'value' => $word];
        };

        return [
            // Priority 900: Recovery / OK events → info
            // First-match-wins means these run before all other defaults; a user rule at <900 overrides.
            [
                'name'        => 'Default: OK / Recovery',
                'description' => 'Link-up, VPN/tunnel up, HA member back, AP up, service restored',
                'priority'    => 900,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'info',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    // Generic up/restore keywords
                    $kw('linkup'), $kw('tunup'), $kw('vpnup'), $kw('portup'), $kw('ifup'),
                    $kw('tunnelup'),     // IPsec/SSL VPN: jnxIPsecVpnTunnelUp, sonicVpnTunnelUp, panGpTunnelUp
                    $kw('memberup'),     // Fortinet HA: fgTrapHaMemberUp
                    $kw('apup'),         // WiFi AP online: fgTrapWcApUp → "WcApUp"
                    $kw('slaveback'),    // Fortinet HA: fgTrapHaSlaveBack
                    $kw('phaseup'),      // Juniper IPsec: jnxIPsecVpnPhase1Up
                    $kw('recovered'), $kw('restored'), $kw('cleared'), $kw('resolved'),
                    $kw('online'), $kw('established'), $kw('connected'), $kw('recharged'),
                    $kw('powerrestored'), $kw('resumed'), $kw('normalized'),
                    $kw('joined'), $kw('synchronized'), $kw('activated'),
                    $kw('dosattackstop'), // FortiADC fadcTrapDosAttackStop — attack ended
                ]),
            ],
            // Priority 903: Config / notification events → notice
            [
                'name'        => 'Default: Notice / State Change',
                'description' => 'Config changes, firmware updates, IP changes, reboots — noteworthy but non-alarming',
                'priority'    => 903,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'notice',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    $kw('coldstart'), $kw('warmstart'), $kw('restart'), $kw('reboot'),
                    // Config events: Fortinet fgFmTrapConfChange/fnTrapIpChange, Cisco ciscoConfigManEvent
                    $kw('configchange'), $kw('configsave'), $kw('configload'), $kw('configmodif'),
                    $kw('confchange'), $kw('configman'), $kw('ipchange'),
                    // Package / firmware: Fortinet fgTrapIpsPkgUpdate
                    $kw('pkgupdate'), $kw('fwupdate'), $kw('firmwareupdate'),
                    // WiFi / WLAN station events (LANCOM)
                    $kw('deassoc'), $kw('bssjoin'), $kw('bssstart'),
                    $kw('registered'), $kw('deregistered'), $kw('initiated'),
                ]),
            ],
            // Priority 910: Degradation, failures, HA events, resource alerts → warning
            [
                'name'        => 'Default: Warning (Down / Fail / Alarm)',
                'description' => 'Link/port/tunnel down, failures, HA state, BGP/OSPF, CPU/mem, UPS on battery',
                'priority'    => 910,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'warning',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    // Generic failure/degradation
                    $kw('down'), $kw('fail'), $kw('error'), $kw('alarm'), $kw('loss'),
                    $kw('timeout'), $kw('warn'), $kw('flap'), $kw('degrad'), $kw('mismatch'),
                    $kw('expire'), $kw('denied'), $kw('deny'), $kw('rejected'), $kw('bypass'),
                    $kw('overload'), $kw('overheat'), $kw('overtemp'), $kw('undertemp'),
                    $kw('threshold'), $kw('exceed'), $kw('outage'), $kw('missing'),
                    $kw('removed'), $kw('lost'), $kw('dead'),
                    // Resource alerts: Fortinet fnTrap*/fgTrap*, FortiADC fadcTrap*, Cisco env
                    $kw('memory'), $kw('cpu'), $kw('temp'), $kw('voltage'), $kw('fan'),
                    $kw('powersupply'), $kw('conserve'), $kw('limit'), $kw('violate'),
                    // HA / routing: all firewall vendors
                    $kw('hastat'),     // fgTrapHaStateChange, panHaStatChange, sonicHaState, jnxHaState
                    $kw('hafailover'), // sonicHaFailover, panHaFailover
                    $kw('haswitch'),   // fgTrapHaSwitch
                    $kw('bgp'),        // bgpBackwardTransition (bgpEstablished caught earlier as info via 'established')
                    $kw('ospf'),       // OSPF neighbor state changes (all vendors)
                    $kw('hsrp'),       // Cisco HSRP: ciscoHsrpStateChange
                    $kw('vrrp'),       // Cisco/LANCOM VRRP: ciscoVrrpStateChange, lcsTrapsVrrp
                    $kw('bfd'),        // BFD session: Fortinet fgTrapBfd
                    // Connectivity / service
                    $kw('disconnect'), // fgTrapFazDisconnect, general disconnect
                    $kw('dlp'),        // Data loss prevention: fadcTrapDlpDetected
                    $kw('urlblock'),   // URL filter block: fgTrapUrlBlock
                    $kw('urlpattern'), // URL pattern violation: fadcTrapURLPattenViolate
                    $kw('reputation'), // IP reputation: fadcTrapReputationViolateDetected
                    // UPS: on battery (warning, not yet critical)
                    $kw('onbattery'), $kw('utilityfail'),
                    // Auth failure (not critical, but should be noticed)
                    $kw('loginfail'), $kw('errlogin'), $kw('authfail'),
                    // WiFi / WLAN
                    $kw('assrej'), $kw('scan'), $kw('probe'),
                ]),
            ],
            // Priority 920: Fatal failures, low battery, power loss → critical
            [
                'name'        => 'Default: Critical (Halt / Fatal / Low Battery)',
                'description' => 'System halts, crashes, UPS low/failed battery, power failure, corrupt data',
                'priority'    => 920,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'critical',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    $kw('halt'), $kw('crash'), $kw('fatal'), $kw('unreachable'), $kw('offline'),
                    $kw('shutdown'), $kw('panic'), $kw('corrupt'),
                    // UPS critical: APC (apcUPSOnBattery→warning, low=critical), Eaton, RFC 1628
                    $kw('lowbattery'), $kw('batterylow'), $kw('batterybad'),
                    $kw('batteryreplace'), $kw('batteryfail'), $kw('batteryneeds'),
                    // Power failure (complete loss, not just on battery)
                    $kw('powerout'), $kw('powerfail'), $kw('powerloss'), $kw('powerdown'),
                ]),
            ],
            // Priority 925: Security threats detected by IPS/IDS, AV, WAF, FW → alert
            [
                'name'        => 'Default: Alert / Security Threat',
                'description' => 'IPS/IDS/WAF detections, AV threats, DDoS/flood, brute-force, SQL injection, XSS',
                'priority'    => 925,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'alert',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    // IPS/IDS: Cisco ciscoIdsAlarm, Fortinet fgTrapIpsSignature/IpsAnomaly,
                    //          SonicWall sonicIpsDetect/sonicIpsBlock, Juniper jnxIpsAlarm
                    $kw('intrusion'), $kw('attack'), $kw('exploit'), $kw('shellcode'),
                    $kw('bruteforce'), $kw('idsalert'), $kw('idsalarm'), $kw('ipsalert'),
                    $kw('signature'), $kw('anomaly'), $kw('ipsdetect'), $kw('ipsblock'),
                    // Web attacks: FortiADC fadcTrapXSSAttack, fadcTrapSQLInjectionAttack
                    $kw('injection'), $kw('xss'), $kw('csrf'),
                    // DDoS / flood: FortiADC fadcTrapDdos*, fadcTrapDosAttackStart
                    $kw('ddos'), $kw('flood'), $kw('portscan'),
                    // PAN-OS panThreat; FortiADC reputation/threat detections
                    $kw('threat'),
                    // Bot / detection events: FortiADC fadcTrapBotDetected, SonicWall sonicBotAlert
                    $kw('botdetect'), $kw('bot'),
                    // AV: McAfee/Trellix, Symantec, ESET, Trend Micro, Kaspersky, Sophos
                    //     Fortinet fgTrapAvVirus; SonicWall sonicAvDetect
                    $kw('virus'), $kw('malware'), $kw('trojan'), $kw('worm'),
                    $kw('infected'), $kw('quarantine'), $kw('virusdetect'), $kw('avdetect'),
                    $kw('spyware'), $kw('adware'),
                    // PAN-OS / Fortinet sandbox: panWildfire, FortiSandbox
                    $kw('wildfire'),
                ]),
            ],
            // Priority 928: Ransomware / catastrophic → emergency
            [
                'name'        => 'Default: Emergency / Ransomware',
                'description' => 'Ransomware or catastrophic AV/security events requiring immediate action',
                'priority'    => 928,
                'enabled'     => 1,
                'action'      => 'set_severity',
                'action_param'=> 'emergency',
                'match_mode'  => 'any',
                'conditions'  => json_encode([
                    $kw('ransomware'), $kw('cryptolocker'), $kw('cryptovirus'),
                    $kw('catastrophic'), $kw('systemhalt'),
                ]),
            ],
        ];
    }

    // -------------------------------------------------------------------------
    // Shared form-handling logic
    // -------------------------------------------------------------------------
    private function signalDaemonReload(): void
    {
        @touch('/tmp/snmptraps_daemon_reload');
    }

    private function _handleRuleForm(?int $id = null): void
    {
        if (!$this->getRequest()->isPost()) {
            return;
        }
        $post = $this->getRequest()->getPost();

        // Build array-of-groups from POST: cond_field[gIdx][], cond_operator[gIdx][], cond_value[gIdx][]
        $groups     = [];
        $postFields = $post['cond_field']    ?? [];
        $postOps    = $post['cond_operator'] ?? [];
        $postValues = $post['cond_value']    ?? [];
        foreach ($postFields as $gIdx => $gFields) {
            $group = [];
            foreach ((array)$gFields as $i => $field) {
                if (!empty($field)) {
                    $group[] = [
                        'field'    => $field,
                        'operator' => $postOps[$gIdx][$i]    ?? 'eq',
                        'value'    => $postValues[$gIdx][$i] ?? '',
                    ];
                }
            }
            if (!empty($group)) $groups[] = $group;
        }

        if (empty($groups)) {
            $this->view->error = $this->translate('At least one condition is required.');
            return;
        }

        // Derive match_mode for daemon backward compat: 1 group = all, multiple = any
        $matchMode = count($groups) > 1 ? 'any' : 'all';

        $data = [
            'name'         => trim($post['name'] ?? ''),
            'description'  => trim($post['description'] ?? ''),
            'priority'     => (int) ($post['priority'] ?? 100),
            'enabled'      => isset($post['enabled']) ? 1 : 0,
            'action'       => $post['action'] ?? 'drop',
            'action_param' => trim($post['action_param'] ?? '') ?: null,
            'match_mode'   => $matchMode,
            'conditions'   => json_encode($groups, JSON_UNESCAPED_UNICODE),
            'created_by'   => $this->Auth()->getUser()->getUsername(),
            'updated_by'   => $this->Auth()->getUser()->getUsername(),
        ];

        if (empty($data['name'])) {
            $this->view->error = $this->translate('Rule name is required.');
            return;
        }

        $this->backend->saveFilterRule($data, $id);
        $this->signalDaemonReload();
        $this->redirectNow(Url::fromPath('snmptraps/filter'));
    }
}

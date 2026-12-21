<?php

/** @var \Icinga\Application\Modules\Module $this */

// -------------------------------------------------------------------------
// Module configuration tab (appears at Configuration -> Modules -> snmptraps)
// -------------------------------------------------------------------------
$this->provideConfigTab('config', [
    'title' => $this->translate('Configuration'),
    'url'   => 'config',
]);

// -------------------------------------------------------------------------
// Navigation
// -------------------------------------------------------------------------
$this->provideNavigationItem('snmptraps-event-list', $this->translate('SNMP Traps'));

$section = $this->menuSection('SNMP Traps', [
    'icon'     => 'bell',
    'priority' => 60,
]);
$section->add($this->translate('Events'), [
    'url'      => 'snmptraps/event',
    'priority' => 10,
]);
$section->add($this->translate('MIB Management'), [
    'url'      => 'snmptraps/mib',
    'priority' => 20,
]);
$section->add($this->translate('Filter Rules'), [
    'url'      => 'snmptraps/filter',
    'priority' => 30,
]);
$section->add($this->translate('Access Control'), [
    'url'      => 'snmptraps/acl',
    'priority' => 40,
]);
$section->add($this->translate('Monitoring Rules'), [
    'url'      => 'snmptraps/monitor',
    'priority' => 50,
]);
$section->add($this->translate('Statistics'), [
    'url'      => 'snmptraps/stats',
    'priority' => 60,
]);

// -------------------------------------------------------------------------
// Permissions
// -------------------------------------------------------------------------
$this->providePermission(
    'snmptraps/view',
    $this->translate('Allow viewing received SNMP traps')
);
$this->providePermission(
    'snmptraps/acknowledge',
    $this->translate('Allow acknowledging SNMP traps')
);
$this->providePermission(
    'snmptraps/delete',
    $this->translate('Allow deleting SNMP traps from the event list')
);
$this->providePermission(
    'snmptraps/manage-filters',
    $this->translate('Allow creating, editing, and deleting filter rules')
);
$this->providePermission(
    'snmptraps/manage-mibs',
    $this->translate('Allow uploading, deleting, and overriding MIBs')
);
$this->providePermission(
    'snmptraps/ingest',
    $this->translate('Allow posting traps via the HTTP ingest API (for satellite/agent forwarders)')
);

// -------------------------------------------------------------------------
// Restrictions
// -------------------------------------------------------------------------
$this->provideRestriction(
    'snmptraps/filter/host',
    $this->translate('Restrict the event list to traps from these hosts (comma-separated, wildcards allowed)')
);
$this->provideRestriction(
    'snmptraps/filter/severity',
    $this->translate('Restrict the event list to traps with these severity levels (comma-separated)')
);
$this->provideRestriction(
    'snmptraps/filter/community',
    $this->translate('Restrict the event list to traps received with these SNMP communities (comma-separated)')
);

// -------------------------------------------------------------------------
// Search
// -------------------------------------------------------------------------
$this->provideSearchUrl(
    $this->translate('SNMP Traps'),
    'snmptraps/event?q=%s&_in_search=1',
    60
);

// -------------------------------------------------------------------------
// Hooks (optional: dashboard summaries)
// -------------------------------------------------------------------------
// $this->provideHook('dashboard');

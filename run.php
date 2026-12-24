<?php

/** @var \Icinga\Application\Modules\Module $this */
// IcingaWeb2 automatically registers library/Snmptraps as Icinga\Module\Snmptraps
// via Module::register() -> ClassLoader::registerNamespace(). No manual setup needed.

$this->provideHook('health', 'Health');
$this->provideHook('Notifications/V2/SnmptrapsSource');

<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Module\Snmptraps\Backend\TrapBackend;
use Icinga\Application\Config;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class MibController extends Controller
{
    /** @var TrapBackend */
    protected $backend;

    /** @var string */
    protected $mibDir;

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
        $this->backend = TrapBackend::fromConfig();
        $cfg = Config::module('snmptraps');
        $this->mibDir = rtrim(
            $cfg->get('daemon', 'mib_dir', '/etc/icingaweb2/modules/snmptraps/mibs'),
            '/'
        );
    }

    // -------------------------------------------------------------------------
    // MIB list + OID override list
    // -------------------------------------------------------------------------
    private function signalDaemonReload(): void
    {
        @touch('/tmp/snmptraps_daemon_reload');
    }

    public function indexAction(): void
    {
        $this->getTabs()->add('mib', [
            'label' => $this->translate('MIB Management'),
            'url'   => Url::fromPath('snmptraps/mib'),
        ])->activate('mib');

        $this->view->title      = $this->translate('MIB Management');
        $this->view->mibs       = $this->backend->fetchMibs();
        $overrides              = $this->backend->fetchOidOverrides();
        $this->view->overrides  = $overrides;
        $this->view->canManage  = $this->hasPermission('snmptraps/manage-mibs');

        // Build reverse correlation map: oid/name -> [display_name, oid] of resolving overrides
        $resolvedBy = [];
        foreach ($overrides as $ov) {
            if (!empty($ov['resolves_oid'])) {
                $resolvedBy[(string)$ov['resolves_oid']][] = $ov;
            }
        }
        $this->view->resolvedBy = $resolvedBy;
    }

    // -------------------------------------------------------------------------
    // Upload a MIB file
    // -------------------------------------------------------------------------
    public function uploadAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->view->title = $this->translate('Upload MIB File');

        if ($this->getRequest()->isPost()) {
            $url = trim($this->getRequest()->getPost('mib_url', ''));
            if ($url !== '') {
                $this->handleMibDownload($url);
                return;
            }

            $file = $_FILES['mibfile'] ?? null;
            if (!$file || $file['error'] !== UPLOAD_ERR_OK) {
                $this->view->error = $this->translate('No file uploaded or upload error.');
                return;
            }

            if (!is_dir($this->mibDir)) {
                mkdir($this->mibDir, 0750, true);
            }

            $filename = basename($file['name']);
            $filename = preg_replace('/[^a-zA-Z0-9._-]/', '_', $filename);
            $dest = $this->mibDir . '/' . $filename;

            if (!move_uploaded_file($file['tmp_name'], $dest)) {
                $this->view->error = $this->translate('Failed to save MIB file.');
                return;
            }

            $this->finishMibImport($dest, $filename);
        }
    }

    private function handleMibDownload(string $url): void
    {
        // Only allow http(s)
        if (!preg_match('#^https?://#i', $url)) {
            $this->view->error = $this->translate('Only http:// and https:// URLs are supported.');
            return;
        }

        $ctx = stream_context_create(['http' => [
            'timeout'          => 30,
            'follow_location'  => 1,
            'max_redirects'    => 3,
            'user_agent'       => 'icingaweb2-snmptraps-module/1.0',
        ]]);

        $content = @file_get_contents($url, false, $ctx);
        if ($content === false || strlen($content) < 10) {
            $this->view->error = sprintf($this->translate('Failed to download MIB from: %s'), $url);
            return;
        }
        if (strlen($content) > 8 * 1024 * 1024) {
            $this->view->error = $this->translate('Downloaded file exceeds 8 MB limit.');
            return;
        }

        // Derive filename from URL path, fall back to sanitised host
        $filename = preg_replace('/[^a-zA-Z0-9._-]/', '_', basename(parse_url($url, PHP_URL_PATH) ?: 'downloaded.mib'));
        if ($filename === '' || $filename === '_') {
            $filename = 'downloaded.mib';
        }
        // Ensure it has a recognised extension
        if (!preg_match('/\.(mib|txt|my|conf)$/i', $filename)) {
            $filename .= '.mib';
        }

        if (!is_dir($this->mibDir)) {
            mkdir($this->mibDir, 0750, true);
        }

        $dest = $this->mibDir . '/' . $filename;
        if (file_put_contents($dest, $content) === false) {
            $this->view->error = $this->translate('Failed to save downloaded MIB file.');
            return;
        }

        $this->finishMibImport($dest, $filename);
    }

    private function finishMibImport(string $dest, string $filename): void
    {
        $this->backend->registerMib([
            'filename'    => $filename,
            'module_name' => $this->extractModuleName($dest),
            'oid_count'   => 0,
            'enabled'     => 1,
            'uploaded_by' => $this->Auth()->getUser()->getUsername(),
        ]);
        $newId = (int) $this->backend->getDb()->lastInsertId();

        try {
            $this->indexMibAllOids($newId, $dest);
        } catch (\Throwable $e) {
            // Non-fatal — user can re-index via the MIB list
        }

        try {
            $this->backend->retroactiveOidResolution();
        } catch (\Throwable $e) {
            // Non-fatal
        }

        Notification::success(sprintf(
            $this->translate('MIB "%s" imported. Review detected traps below and import as OID overrides.'),
            $filename
        ));
        $this->redirectNow(Url::fromPath('snmptraps/mib/convert', ['id' => $newId]));
    }

    // -------------------------------------------------------------------------
    // Delete a MIB
    // -------------------------------------------------------------------------
    public function deleteAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->assertHttpMethod('POST');

        $id  = (int) $this->params->getRequired('id');
        $mib = $this->backend->fetchMib($id);
        if ($mib) {
            $file = $this->mibDir . '/' . $mib['filename'];
            if (file_exists($file)) {
                @unlink($file);
            }
            $this->backend->deleteMib($id);
        }
        $this->redirectNow(Url::fromPath('snmptraps/mib'));
    }

    // -------------------------------------------------------------------------
    // Add / edit OID override
    // -------------------------------------------------------------------------
    public function overrideAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->view->title = $this->translate('OID Override');
        $oid = $this->params->get('oid');
        $existing = $oid ? $this->backend->fetchOidOverride($oid) : null;
        if ($existing) {
            if (is_string($existing['severity_rules'] ?? null)) {
                $existing['severity_rules'] = json_decode($existing['severity_rules'], true) ?? [];
            }
            // Normalize old single-condition format to new grouped format
            $existing['severity_rules'] = $this->normalizeToNewRuleFormat(
                (array)($existing['severity_rules'] ?? [])
            );
        }
        $this->view->existing = $existing;

        // Pre-fill from a trap detail page via "Create Override" button
        $fromTrapId = (int)$this->params->get('from_trap', 0);
        $this->view->prefill = [];
        if ($fromTrapId > 0 && $existing === null) {
            $trap = $this->backend->fetchTrap($fromTrapId);
            if ($trap) {
                $varbinds = $this->backend->fetchVarbinds($fromTrapId);
                $tplParts = [];
                foreach ($varbinds as $vb) {
                    $key = !empty($vb['oid_name']) ? $vb['oid_name'] : ($vb['oid'] ?? '');
                    if ($key !== '') {
                        $tplParts[] = $key . '={varbind[' . $key . ']}';
                    }
                }
                $tpl = '{trap_name} from {host_name}';
                if (!empty($tplParts)) {
                    $tpl .= ': ' . implode(', ', $tplParts);
                }
                $this->view->prefill = [
                    'oid'              => $trap['trap_oid']  ?? '',
                    'display_name'     => ($trap['trap_name'] !== $trap['trap_oid']) ? ($trap['trap_name'] ?? '') : '',
                    'severity'         => $trap['severity']  ?? '',
                    'message_template' => $tpl,
                ];
            }
        }

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $newOid = trim($post['oid'] ?? '');
            if (!preg_match('/^[\d.]+$/', ltrim($newOid, '.'))) {
                Notification::error($this->translate('Invalid OID format.'));
                $this->redirectNow(Url::fromPath('snmptraps/mib/override', $oid ? ['oid' => $oid] : []));
            }

            // Severity rules arrive as a single JSON payload serialized by JS on submit
            $sevRulesJson = trim($post['severity_rules_json'] ?? '');
            $sevRules = [];
            if ($sevRulesJson !== '') {
                $decoded = @json_decode($sevRulesJson, true);
                if (is_array($decoded)) {
                    foreach ($decoded as $rule) {
                        $sev = trim($rule['severity'] ?? '');
                        if ($sev === '') continue;
                        $sevRules[] = [
                            'severity'   => $sev,
                            'logic'      => in_array(strtoupper($rule['logic'] ?? 'AND'), ['AND','OR'])
                                            ? strtoupper($rule['logic'])
                                            : 'AND',
                            'conditions' => array_values(array_filter(
                                array_map(function ($c) {
                                    $f = trim($c['field'] ?? '');
                                    return $f !== '' ? [
                                        'field' => $f,
                                        'op'    => $c['op']    ?? 'eq',
                                        'value' => $c['value'] ?? '',
                                    ] : null;
                                }, (array)($rule['conditions'] ?? []))
                            )),
                        ];
                    }
                }
            }

            $resolvesOid    = trim($post['resolves_oid']    ?? '');
            $resolveVarbind = trim($post['resolve_varbind'] ?? '');

            $isNew = !$this->backend->fetchOidOverride($newOid);
            $this->backend->saveOidOverride([
                'oid'               => $newOid,
                'display_name'      => trim($post['display_name'] ?? $newOid),
                'description'       => trim($post['description'] ?? ''),
                'severity'          => $post['severity'] ?: null,
                'severity_rules'    => empty($sevRules) ? null
                                       : json_encode($sevRules, JSON_UNESCAPED_UNICODE),
                'message_template'  => trim($post['message_template'] ?? '') ?: null,
                'resolves_oid'      => $resolvesOid !== '' ? $resolvesOid : null,
                'resolve_varbind'   => ($resolvesOid !== '' && $resolveVarbind !== '') ? $resolveVarbind : null,
                'created_by'        => $this->Auth()->getUser()->getUsername(),
                'updated_by'        => $this->Auth()->getUser()->getUsername(),
            ], $isNew);
            Notification::success($this->translate('OID override saved.'));
            $this->signalDaemonReload();
            $this->redirectNow(Url::fromPath('snmptraps/mib'));
        }

        // For the edit form: find which other overrides resolve this OID
        $resolvedByOverrides = [];
        if ($oid) {
            foreach ($this->backend->fetchOidOverrides() as $ov) {
                $resOid = (string)($ov['resolves_oid'] ?? '');
                if ($resOid === '' || $ov['oid'] === $oid) {
                    continue;
                }
                if ($resOid === $oid || ($existing && $resOid === ($existing['display_name'] ?? ''))) {
                    $resolvedByOverrides[] = $ov;
                }
            }
        }
        $this->view->resolvedByOverrides = $resolvedByOverrides;
    }

    private function normalizeToNewRuleFormat(array $rules): array
    {
        $out = [];
        foreach ($rules as $rule) {
            if (array_key_exists('conditions', $rule)) {
                $out[] = $rule;
            } else {
                // Old flat format → wrap in conditions array
                $vbOid = trim($rule['varbind_oid'] ?? '');
                $out[] = [
                    'severity'   => $rule['severity'] ?? '',
                    'logic'      => 'AND',
                    'conditions' => $vbOid !== '' ? [[
                        'field' => $vbOid,
                        'op'    => $rule['op']    ?? 'eq',
                        'value' => $rule['value'] ?? '',
                    ]] : [],
                ];
            }
        }
        return $out;
    }

    // -------------------------------------------------------------------------
    // Export OID overrides as JSON
    // -------------------------------------------------------------------------
    public function exportAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');

        $overrides = $this->backend->fetchOidOverrides();
        foreach ($overrides as &$ov) {
            if (is_string($ov['severity_rules'] ?? null)) {
                $ov['severity_rules'] = json_decode($ov['severity_rules'], true);
            }
        }
        unset($ov);

        $export = [
            '_type'     => 'snmptraps-oid-overrides',
            '_version'  => 1,
            'exported'  => date('Y-m-d H:i:s'),
            'overrides' => $overrides,
        ];

        $json     = json_encode($export, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $filename = 'oid-overrides-' . date('Ymd-His') . '.json';

        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);

        $this->getResponse()
            ->setHeader('Content-Type', 'application/octet-stream', true)
            ->setHeader('Content-Disposition', 'attachment; filename="' . $filename . '"', true)
            ->setHeader('Content-Length', (string)strlen($json), true)
            ->setHeader('Cache-Control', 'no-cache', true)
            ->setBody($json);
    }

    // -------------------------------------------------------------------------
    // Export all MIB files as a ZIP archive
    // -------------------------------------------------------------------------
    public function exportmibsAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');

        if (!class_exists('ZipArchive')) {
            $this->_helper->layout()->disableLayout();
            $this->_helper->viewRenderer->setNoRender(true);
            $this->getResponse()->setBody('PHP ext-zip is not available.');
            return;
        }

        $mibs    = $this->backend->fetchMibs();
        $tmpFile = tempnam(sys_get_temp_dir(), 'snmptraps_mibs_');
        $zip     = new \ZipArchive();

        if ($zip->open($tmpFile, \ZipArchive::OVERWRITE) !== true) {
            $this->_helper->layout()->disableLayout();
            $this->_helper->viewRenderer->setNoRender(true);
            $this->getResponse()->setBody('Failed to create ZIP archive.');
            return;
        }

        $count = 0;
        foreach ($mibs as $mib) {
            $path = $this->mibDir . '/' . $mib['filename'];
            if (is_readable($path)) {
                $zip->addFile($path, $mib['filename']);
                $count++;
            }
        }
        $zip->close();

        $filename = 'mibs-' . date('Ymd-His') . '.zip';
        $data     = (string)@file_get_contents($tmpFile);
        @unlink($tmpFile);

        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);

        $this->getResponse()
            ->setHeader('Content-Type', 'application/zip', true)
            ->setHeader('Content-Disposition', 'attachment; filename="' . $filename . '"', true)
            ->setHeader('Content-Length', (string)strlen($data), true)
            ->setHeader('Cache-Control', 'no-cache', true)
            ->setBody($data);
    }

    // -------------------------------------------------------------------------
    // Import OID overrides from JSON
    // -------------------------------------------------------------------------
    public function importAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->view->title = $this->translate('Import OID Overrides');

        if ($this->getRequest()->isPost()) {
            $file = $_FILES['import_file'] ?? null;
            if (!$file || $file['error'] !== UPLOAD_ERR_OK) {
                Notification::error($this->translate('No file uploaded or upload error.'));
                $this->redirectNow(Url::fromPath('snmptraps/mib/import'));
                return;
            }

            $content = @file_get_contents($file['tmp_name']);
            $data    = $content ? @json_decode($content, true) : null;

            if (!is_array($data) || ($data['_type'] ?? '') !== 'snmptraps-oid-overrides') {
                Notification::error($this->translate('Invalid import file — expected snmptraps OID override JSON.'));
                $this->redirectNow(Url::fromPath('snmptraps/mib/import'));
                return;
            }

            $overrides = $data['overrides'] ?? [];
            $user      = $this->Auth()->getUser()->getUsername();
            $created   = 0;
            $updated   = 0;

            foreach ($overrides as $ov) {
                $newOid = trim($ov['oid'] ?? '');
                if ($newOid === '' || !preg_match('/^[\d.]+$/', ltrim($newOid, '.'))) {
                    continue;
                }
                $sevRules = $ov['severity_rules'] ?? null;
                if (is_array($sevRules)) {
                    $sevRules = json_encode($sevRules, JSON_UNESCAPED_UNICODE);
                }
                $isNew = !$this->backend->fetchOidOverride($newOid);
                $this->backend->saveOidOverride([
                    'oid'              => $newOid,
                    'display_name'     => trim($ov['display_name'] ?? $newOid),
                    'description'      => trim($ov['description']  ?? ''),
                    'severity'         => $ov['severity'] ?: null,
                    'severity_rules'   => $sevRules,
                    'message_template' => trim($ov['message_template'] ?? '') ?: null,
                    'resolves_oid'     => trim($ov['resolves_oid']    ?? '') ?: null,
                    'resolve_varbind'  => trim($ov['resolve_varbind'] ?? '') ?: null,
                    'created_by'       => $isNew ? $user : ($ov['created_by'] ?? $user),
                    'updated_by'       => $user,
                ], $isNew);
                $isNew ? $created++ : $updated++;
            }

            Notification::success(sprintf(
                $this->translate('%d override(s) created, %d updated.'),
                $created, $updated
            ));
            $this->redirectNow(Url::fromPath('snmptraps/mib'));
        }
    }

    // -------------------------------------------------------------------------
    // Delete OID override
    // -------------------------------------------------------------------------
    public function deleteoverrideAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->assertHttpMethod('POST');
        $oid = $this->getRequest()->getPost('oid') ?: $this->params->get('oid');
        if ($oid) {
            $this->backend->deleteOidOverride($oid);
            Notification::success($this->translate('OID override deleted.'));
        }
        $this->redirectNow(Url::fromPath('snmptraps/mib'));
    }

    // -------------------------------------------------------------------------
    // Edit MIB file content
    // -------------------------------------------------------------------------
    public function editAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $id  = (int) $this->params->getRequired('id');
        $mib = $this->backend->fetchMib($id);
        if ($mib === null) {
            $this->httpNotFound($this->translate('MIB not found'));
        }
        $filePath = $this->mibDir . '/' . $mib['filename'];

        if ($this->getRequest()->isPost()) {
            $content = $this->getRequest()->getPost('content', '');
            if (@file_put_contents($filePath, $content) === false) {
                Notification::error($this->translate(
                    'Failed to save file — check that the MIB directory is writable by the web server.'
                ));
            } else {
                Notification::success($this->translate('MIB file saved.'));
            }
            $this->redirectNow(Url::fromPath('snmptraps/mib/edit', ['id' => $id]));
        }

        $this->view->mib      = $mib;
        $this->view->filePath = $filePath;
        $this->view->content  = is_readable($filePath) ? file_get_contents($filePath) : '';
    }

    // -------------------------------------------------------------------------
    // Convert MIB notifications → OID overrides (like snmptt)
    // -------------------------------------------------------------------------
    public function convertAction(): void
    {
        @set_time_limit(120);  // large MIBs can take a while to parse
        $this->assertPermission('snmptraps/manage-mibs');
        $id  = (int) $this->params->getRequired('id');
        $mib = $this->backend->fetchMib($id);
        if ($mib === null) {
            $this->httpNotFound($this->translate('MIB not found'));
        }
        $filePath = $this->mibDir . '/' . $mib['filename'];

        if (!is_readable($filePath)) {
            $this->view->error = sprintf(
                $this->translate('MIB file not found: %s'), $filePath
            );
            $this->view->mib           = $mib;
            $this->view->notifications = [];
            return;
        }

        $isSnmptt      = $this->isSnmpttConf($filePath);
        $notifications = $isSnmptt
            ? $this->parseSnmpttConf($filePath)
            : $this->parseMibNotifications($filePath);

        if ($this->getRequest()->isPost()) {
            $post     = $this->getRequest()->getPost();
            $created  = 0;
            $skipped  = 0;
            $user     = $this->Auth()->getUser()->getUsername();

            // JSON payload path: single field avoids PHP max_input_vars limit on large MIBs
            $jsonPayload = trim($post['convert_payload'] ?? '');
            if ($jsonPayload !== '') {
                $rows = json_decode($jsonPayload, true) ?? [];
                foreach ($rows as $row) {
                    $n   = $notifications[(int)($row['i'] ?? -1)] ?? null;
                    if ($n === null) { $skipped++; continue; }

                    $oid = $n['oid'] ?? '';
                    if ($oid === '' && !empty($row['oid'])) {
                        $oid = trim($row['oid']);
                    }
                    if ($oid === '' || !preg_match('/^[\d.]+$/', ltrim($oid, '.'))) {
                        $skipped++;
                        continue;
                    }

                    $sev = ($row['sev'] ?? '') ?: ($n['severity'] ?: null);
                    $isNew = !$this->backend->fetchOidOverride($oid);
                    $this->backend->saveOidOverride([
                        'oid'              => $oid,
                        'display_name'     => $n['name'],
                        'description'      => $n['description'],
                        'severity'         => $sev,
                        'message_template' => trim($row['fmt'] ?? '') ?: null,
                        'created_by'       => $user,
                        'updated_by'       => $user,
                    ], $isNew);
                    $created++;
                }
            }

            Notification::success(sprintf(
                $this->translate('%d override(s) created/updated, %d skipped (no OID).'),
                $created, $skipped
            ));
            $this->redirectNow(Url::fromPath('snmptraps/mib'));
        }

        $this->view->mib           = $mib;
        $this->view->notifications = $notifications;
        $this->view->isSnmptt      = $isSnmptt;
    }

    // -------------------------------------------------------------------------
    // Helper: try to extract MIB module name from first line
    // -------------------------------------------------------------------------
    private function extractModuleName(string $path): ?string
    {
        $fh = @fopen($path, 'r');
        if (!$fh) return null;
        for ($i = 0; $i < 20; $i++) {
            $line = fgets($fh);
            if ($line === false) break;
            if (preg_match('/^([A-Z][A-Z0-9-]+)\s+DEFINITIONS\s*::=\s*BEGIN/', $line, $m)) {
                fclose($fh);
                return $m[1];
            }
        }
        fclose($fh);
        return null;
    }

    // -------------------------------------------------------------------------
    // Detect if file is a snmptt.conf (vs a MIB file)
    // -------------------------------------------------------------------------
    private function isSnmpttConf(string $path): bool
    {
        $fh = @fopen($path, 'r');
        if (!$fh) return false;
        for ($i = 0; $i < 60; $i++) {
            $line = fgets($fh);
            if ($line === false) break;
            if (preg_match('/^EVENT\s+\S+\s+[\d.*]+\s+/i', $line)) {
                fclose($fh);
                return true;
            }
        }
        fclose($fh);
        return false;
    }

    // -------------------------------------------------------------------------
    // Parse a snmptt.conf file into the same notification structure as parseMibNotifications.
    // Handles: EVENT, FORMAT, SDESC/EDESC, EXEC, REGEX lines.
    // Severity map: Normal→info, Warning→warning, Minor→warning, Major→error,
    //               Critical→critical, Fatal→emergency
    // -------------------------------------------------------------------------
    private function parseSnmpttConf(string $path): array
    {
        $sevMap = [
            'normal'   => 'info',
            'warning'  => 'warning',
            'minor'    => 'warning',
            'major'    => 'error',
            'critical' => 'critical',
            'fatal'    => 'emergency',
        ];

        $notifications = [];
        $current       = null;
        $inSdesc       = false;
        $descLines     = [];

        $lines = file($path, FILE_IGNORE_NEW_LINES);
        foreach ($lines as $line) {
            // Skip comment lines
            if (preg_match('/^#/', $line) || trim($line) === '') {
                if ($inSdesc) $descLines[] = $line;
                continue;
            }

            // EVENT name oid "category" severity
            if (preg_match('/^EVENT\s+(\S+)\s+([\d.*]+)\s+"([^"]*)"\s+(\S+)/i', $line, $m)) {
                if ($current !== null) {
                    $current['description'] = trim(implode("\n", $descLines));
                    $notifications[]        = $current;
                }
                $oid = rtrim($m[2], '.*');
                $oid = ltrim($oid, '.');
                $rawSev  = strtolower($m[4]);
                $current = [
                    'name'         => $m[1],
                    'oid'          => preg_match('/^[\d.]+$/', $oid) ? $oid : null,
                    'oid_symbolic' => $m[2],
                    'type'         => 'SNMPTT',
                    'format'       => '',
                    'severity'     => $sevMap[$rawSev] ?? 'info',
                    'description'  => '',
                ];
                $descLines = [];
                $inSdesc   = false;
                continue;
            }

            if ($current === null) continue;

            if (preg_match('/^FORMAT\s+(.*)/i', $line, $m)) {
                $current['format'] = trim($m[1]);
            } elseif (preg_match('/^SDESC/i', $line)) {
                $inSdesc   = true;
                $descLines = [];
            } elseif (preg_match('/^EDESC/i', $line)) {
                $inSdesc = false;
            } elseif ($inSdesc) {
                $descLines[] = $line;
            }
            // EXEC, REGEX, MATCH etc. are ignored — not needed for OID overrides
        }

        if ($current !== null) {
            $current['description'] = trim(implode("\n", $descLines));
            $notifications[]        = $current;
        }

        return $notifications;
    }

    // -------------------------------------------------------------------------
    // Standard SNMP OID root arcs used as resolution anchors.
    // -------------------------------------------------------------------------
    private function getOidRoots(): array
    {
        return [
            'iso'          => '1',
            'org'          => '1.3',
            'dod'          => '1.3.6',
            'internet'     => '1.3.6.1',
            'mgmt'         => '1.3.6.1.2',
            'mib-2'        => '1.3.6.1.2.1',
            'private'      => '1.3.6.1.4',
            'enterprises'  => '1.3.6.1.4.1',
            'experimental' => '1.3.6.1.3',
            'snmpV2'       => '1.3.6.1.6',
            'snmpModules'  => '1.3.6.1.6.3',
        ];
    }

    // -------------------------------------------------------------------------
    // Extract OID assignments from MIB source text into $rawMap.
    // Handles OBJECT IDENTIFIER, MODULE-IDENTITY, OBJECT-TYPE, NOTIFICATION-TYPE.
    // -------------------------------------------------------------------------
    private function extractOidDefsFromSrc(string $src, array &$rawMap): void
    {
        // Priority order: OBJECT IDENTIFIER (highest) > MODULE-IDENTITY > OBJECT-TYPE > NOTIFICATION-TYPE

        // OBJECT IDENTIFIER ::= { parent sub }  (multi-line safe — \s* covers newlines)
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+OBJECT\s+IDENTIFIER\s*::=\s*\{\s*([A-Za-z][A-Za-z0-9-]*)\s+(\d+)\s*\}/',
            $src, $defs, PREG_SET_ORDER
        );
        foreach ($defs as $d) {
            $rawMap[$d[1]] = ['parent' => $d[2], 'sub' => $d[3]];
        }

        // MODULE-IDENTITY ... ::= { parent sub }
        // (?!\s*,) excludes IMPORTS lines where MODULE-IDENTITY appears as an imported symbol
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+MODULE-IDENTITY\b(?!\s*,).*?::=\s*\{\s*([A-Za-z][A-Za-z0-9-]*)\s+(\d+)\s*\}/s',
            $src, $defs, PREG_SET_ORDER
        );
        foreach ($defs as $d) {
            if (!isset($rawMap[$d[1]])) {
                $rawMap[$d[1]] = ['parent' => $d[2], 'sub' => $d[3]];
            }
        }

        // OBJECT-TYPE ... ::= { parent sub }
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+OBJECT-TYPE\b(?!\s*,).*?::=\s*\{\s*([A-Za-z][A-Za-z0-9-]*)\s+(\d+)\s*\}/s',
            $src, $defs, PREG_SET_ORDER
        );
        foreach ($defs as $d) {
            if (!isset($rawMap[$d[1]])) {
                $rawMap[$d[1]] = ['parent' => $d[2], 'sub' => $d[3]];
            }
        }

        // NOTIFICATION-TYPE ... ::= { parent sub }
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+NOTIFICATION-TYPE\b(?!\s*,).*?::=\s*\{\s*([A-Za-z][A-Za-z0-9-]*)\s+(\d+)\s*\}/s',
            $src, $defs, PREG_SET_ORDER
        );
        foreach ($defs as $d) {
            if (!isset($rawMap[$d[1]])) {
                $rawMap[$d[1]] = ['parent' => $d[2], 'sub' => $d[3]];
            }
        }
    }

    // -------------------------------------------------------------------------
    // Parse all named OID arcs from a MIB and populate snmptrap_oid_map.
    // Uses cross-MIB resolution (all MIBs in mibDir) so dependency chains resolve.
    // Returns the number of OIDs indexed.
    // -------------------------------------------------------------------------
    private function indexMibAllOids(int $mibId, string $path): int
    {
        @set_time_limit(120);
        $raw = @file_get_contents($path, false, null, 0, 4 * 1024 * 1024);
        if ($raw === false) return 0;
        $src = preg_replace('/--[^\n]*/', '', $raw);

        // Build full cross-MIB symMap for resolution
        $fullMap = [];
        if (is_dir($this->mibDir)) {
            foreach (glob($this->mibDir . '/*.{mib,my,txt}', GLOB_BRACE) ?: [] as $f) {
                $fSrc = @file_get_contents($f, false, null, 0, 1 * 1024 * 1024);
                if ($fSrc === false) continue;
                $this->extractOidDefsFromSrc(preg_replace('/--[^\n]*/', '', $fSrc), $fullMap);
            }
        }
        $this->extractOidDefsFromSrc($src, $fullMap);

        // Names defined only in THIS file (extracted independently before cross-MIB pollutes the map)
        $thisFileMap = [];
        $this->extractOidDefsFromSrc($src, $thisFileMap);

        $roots   = $this->getOidRoots();
        $resolve = function (string $name, int $depth = 0) use (&$resolve, $fullMap, $roots): ?string {
            if ($depth > 20) return null;
            if (preg_match('/^\d[\d.]*$/', $name)) return $name;
            if (isset($roots[$name]))               return $roots[$name];
            if (!isset($fullMap[$name]))            return null;
            $parent = $resolve($fullMap[$name]['parent'], $depth + 1);
            return $parent !== null ? $parent . '.' . $fullMap[$name]['sub'] : null;
        };

        $entries = [];
        foreach (array_keys($thisFileMap) as $name) {
            $oid = $resolve($name);
            if ($oid !== null) {
                $entries[] = ['oid' => $oid, 'name' => $name];
            }
        }

        $this->backend->replaceOidMapForMib($mibId, $entries);
        $this->backend->updateMibOidCount($mibId, count($entries));
        return count($entries);
    }

    // -------------------------------------------------------------------------
    // Re-index a single MIB's OIDs into snmptrap_oid_map (triggered by button)
    // -------------------------------------------------------------------------
    public function reindexAction(): void
    {
        $this->assertPermission('snmptraps/manage-mibs');
        $this->assertHttpMethod('POST');

        $id  = (int) $this->params->getRequired('id');
        $mib = $this->backend->fetchMib($id);
        if ($mib === null) {
            $this->httpNotFound($this->translate('MIB not found'));
        }
        $filePath = $this->mibDir . '/' . $mib['filename'];
        if (!is_readable($filePath)) {
            Notification::error(sprintf($this->translate('MIB file not readable: %s'), $filePath));
            $this->redirectNow(Url::fromPath('snmptraps/mib'));
        }
        $count = $this->indexMibAllOids($id, $filePath);
        Notification::success(sprintf(
            $this->translate('Re-indexed "%s": %d OID name(s) stored.'),
            $mib['filename'], $count
        ));
        $this->redirectNow(Url::fromPath('snmptraps/mib'));
    }

    // -------------------------------------------------------------------------
    // Parse NOTIFICATION-TYPE / TRAP-TYPE blocks from a MIB file.
    // Returns entries with 'format' template generated from OBJECTS clause (like snmpttconvertmib).
    // -------------------------------------------------------------------------
    private function parseMibNotifications(string $path): array
    {
        $raw = file_get_contents($path, false, null, 0, 2 * 1024 * 1024);
        // Strip line comments (-- …)
        $src = preg_replace('/--[^\n]*/', '', $raw);

        // ---- Build symbolic OID map (cross-MIB aware) ----
        $roots  = $this->getOidRoots();
        $rawMap = [];

        // Load all other MIBs in the directory first so cross-MIB deps resolve
        if (is_dir($this->mibDir)) {
            foreach (glob($this->mibDir . '/*.{mib,my,txt}', GLOB_BRACE) ?: [] as $other) {
                if (realpath($other) === realpath($path)) continue;
                $otherSrc = @file_get_contents($other, false, null, 0, 1 * 1024 * 1024);
                if ($otherSrc === false) continue;
                $this->extractOidDefsFromSrc(preg_replace('/--[^\n]*/', '', $otherSrc), $rawMap);
            }
        }
        // Current file (overrides dep map so its own symbols take precedence)
        $this->extractOidDefsFromSrc($src, $rawMap);

        $resolve = function (string $name, int $depth = 0) use (&$resolve, &$rawMap, $roots): ?string {
            if ($depth > 20) return null;   // cycle / infinite-chain guard
            if (preg_match('/^\d[\d.]*$/', $name)) return $name;
            if (isset($roots[$name]))               return $roots[$name];
            if (!isset($rawMap[$name]))             return null;
            $parent = $resolve($rawMap[$name]['parent'], $depth + 1);
            return $parent !== null ? $parent . '.' . $rawMap[$name]['sub'] : null;
        };

        $notifications = [];

        // SNMPv2 NOTIFICATION-TYPE
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+NOTIFICATION-TYPE\b(.*?)::=\s*\{([^}]+)\}/s',
            $src, $v2, PREG_SET_ORDER
        );
        foreach ($v2 as $m) {
            $name   = $m[1];
            $block  = $m[2];
            $oidRef = trim($m[3]);

            $desc = '';
            if (preg_match('/DESCRIPTION\s+"((?:[^"\\\\]|\\\\.)*)"/s', $block, $dm)) {
                $desc = trim(preg_replace('/\s+/', ' ', $dm[1]));
            }

            // Extract OBJECTS clause → build FORMAT template ($1=obj1 $2=obj2 …)
            $format = '';
            if (preg_match('/OBJECTS\s*\{([^}]+)\}/s', $block, $om)) {
                $objs = array_map('trim', preg_split('/,/', $om[1]));
                $objs = array_values(array_filter($objs));
                $parts = [];
                foreach ($objs as $idx => $obj) {
                    $parts[] = $obj . '=$' . ($idx + 1);
                }
                if ($parts) $format = implode(' ', $parts);
            }

            $parts   = preg_split('/\s+/', $oidRef);
            $parentN = $parts[0] ?? '';
            $subId   = $parts[count($parts) - 1] ?? '';
            $numeric = null;
            if ($parentN !== '' && is_numeric($subId)) {
                $parentOid = $resolve($parentN);
                if ($parentOid !== null) $numeric = $parentOid . '.' . $subId;
            }
            $notifications[] = [
                'name'         => $name,
                'oid'          => $numeric,
                'oid_symbolic' => $oidRef,
                'description'  => $desc,
                'type'         => 'NOTIFICATION-TYPE',
                'format'       => $format,
                'severity'     => '',
            ];
        }

        // SNMPv1 TRAP-TYPE
        preg_match_all(
            '/([A-Za-z][A-Za-z0-9-]*)\s+TRAP-TYPE\b(.*?)::=\s*(\d+)/s',
            $src, $v1, PREG_SET_ORDER
        );
        foreach ($v1 as $m) {
            $name  = $m[1];
            $block = $m[2];
            $spec  = trim($m[3]);

            $desc = '';
            if (preg_match('/DESCRIPTION\s+"((?:[^"\\\\]|\\\\.)*)"/s', $block, $dm)) {
                $desc = trim(preg_replace('/\s+/', ' ', $dm[1]));
            }

            // Extract VARIABLES clause → build FORMAT template
            $format = '';
            if (preg_match('/VARIABLES\s*\{([^}]+)\}/s', $block, $vm)) {
                $vars  = array_map('trim', preg_split('/,/', $vm[1]));
                $vars  = array_values(array_filter($vars));
                $parts = [];
                foreach ($vars as $idx => $var) {
                    $parts[] = $var . '=$' . ($idx + 1);
                }
                if ($parts) $format = implode(' ', $parts);
            }

            $enterprise = null;
            if (preg_match('/ENTERPRISE\s+([A-Za-z][A-Za-z0-9-]*)/', $block, $em)) {
                $enterprise = $resolve($em[1]);
            }
            $numeric = $enterprise !== null ? $enterprise . '.0.' . $spec : null;
            $notifications[] = [
                'name'         => $name,
                'oid'          => $numeric,
                'oid_symbolic' => ($enterprise ?? '?') . '.0.' . $spec,
                'description'  => $desc,
                'type'         => 'TRAP-TYPE',
                'format'       => $format,
                'severity'     => '',
            ];
        }

        return $notifications;
    }
}

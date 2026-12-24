<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class ConfigController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('config/modules');
    }

    public function indexAction(): void
    {
        $this->redirectNow(Url::fromPath('snmptraps/config/database'));
    }

    // -------------------------------------------------------------------------
    // Tab: Database Connection
    // -------------------------------------------------------------------------
    public function databaseAction(): void
    {
        $this->_initTabs('database');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $cfg->setSection('database', [
                'type'     => trim($post['db_type']     ?? 'mysql'),
                'host'     => trim($post['db_host']     ?? 'localhost'),
                'port'     => (int)($post['db_port']    ?? 3306),
                'dbname'   => trim($post['db_name']     ?? 'icingaweb2'),
                'username' => trim($post['db_user']     ?? ''),
                'password' => $post['db_pass']          ?? '',
            ]);
            $cfg->saveIni();
            $cfg = Config::module('snmptraps');

            if (!empty($post['test_connection'])) {
                try {
                    $this->buildPdo($cfg->getSection('database'));
                    Notification::success($this->translate(
                        'Configuration saved. Database connection successful.'
                    ) . $this->tryRestartDaemon());
                } catch (\Exception $e) {
                    Notification::error(
                        $this->translate('Configuration saved. Connection failed: ') . $e->getMessage()
                    );
                }
            } elseif (!empty($post['init_schema'])) {
                try {
                    $pdo    = $this->buildPdo($cfg->getSection('database'));
                    $result = $this->initSchema($pdo, $cfg->get('database', 'type', 'mysql'));
                    Notification::success($this->translate('Configuration saved. ') . $result . $this->tryRestartDaemon());
                } catch (\Exception $e) {
                    Notification::error(
                        $this->translate('Configuration saved. Schema error: ') . $e->getMessage()
                    );
                }
            } else {
                Notification::success($this->translate('Database configuration saved.') . $this->tryRestartDaemon());
            }

            $this->redirectNow(Url::fromPath('snmptraps/config/database'));
        }

        $this->view->config = $cfg;

        try {
            $dbSec = $cfg->getSection('database');
            if ($dbSec->get('host')) {
                $pdo = $this->buildPdo($dbSec);
                $this->view->schemaStatus = $this->checkSchema($pdo);
            }
        } catch (\Throwable $e) {
            $this->view->schemaStatus = null;
        }
    }

    // -------------------------------------------------------------------------
    // Tab: Daemon Settings
    // -------------------------------------------------------------------------
    public function daemonAction(): void
    {
        $this->_initTabs('daemon');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            if (!empty($post['daemon_start'])) {
                $out = []; $rc = 0;
                exec('/usr/bin/sudo -n /bin/systemctl start snmptraps-daemon 2>&1', $out, $rc);
                Notification::{$rc === 0 ? 'success' : 'error'}(
                    $rc === 0 ? $this->translate('Daemon started.')
                              : $this->translate('Start failed: ') . implode(' ', $out)
                );
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));

            } elseif (!empty($post['daemon_stop'])) {
                $out = []; $rc = 0;
                exec('/usr/bin/sudo -n /bin/systemctl stop snmptraps-daemon 2>&1', $out, $rc);
                Notification::{$rc === 0 ? 'success' : 'error'}(
                    $rc === 0 ? $this->translate('Daemon stopped.')
                              : $this->translate('Stop failed: ') . implode(' ', $out)
                );
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));

            } elseif (!empty($post['daemon_restart'])) {
                $out = []; $rc = 0;
                exec('/usr/bin/sudo -n /bin/systemctl restart snmptraps-daemon 2>&1', $out, $rc);
                Notification::{$rc === 0 ? 'success' : 'error'}(
                    $rc === 0 ? $this->translate('Daemon restarted.')
                              : $this->translate('Restart failed: ') . implode(' ', $out)
                );
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));

            } elseif (!empty($post['v3_add'])) {
                $username  = trim($post['v3_username']  ?? '');
                $authProto = strtolower(trim($post['v3_auth_proto'] ?? ''));
                $authPass  = trim($post['v3_auth_pass']  ?? '');
                $privProto = strtolower(trim($post['v3_priv_proto'] ?? ''));
                $privPass  = trim($post['v3_priv_pass']  ?? '');

                if ($username === '') {
                    Notification::error($this->translate('Username is required.'));
                } elseif ($authProto !== '' && $authProto !== 'noauth' && $authPass === '') {
                    Notification::error($this->translate('Authentication password is required when an auth protocol is selected.'));
                } else {
                    if ($authProto === '' || $authProto === 'noauth') {
                        $spec = 'noauth';
                    } elseif ($privProto !== '' && $privPass !== '') {
                        $spec = "{$authProto}:{$authPass}:{$privProto}:{$privPass}";
                    } else {
                        $spec = "{$authProto}:{$authPass}";
                    }
                    $users = $this->loadV3Users($cfg);
                    $users[$username] = $spec;
                    $cfg->setSection('snmpv3_users', $users);
                    $cfg->saveIni();
                    Notification::success(sprintf($this->translate("SNMPv3 user '%s' saved."), $username));
                }
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));

            } elseif (!empty($post['v3_delete'])) {
                $username = trim($post['v3_delete_user'] ?? '');
                if ($username !== '') {
                    $users = $this->loadV3Users($cfg);
                    unset($users[$username]);
                    $cfg->setSection('snmpv3_users', $users);
                    $cfg->saveIni();
                    Notification::success(sprintf($this->translate("SNMPv3 user '%s' deleted."), $username));
                }
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));

            } else {
                // General settings
                $cfg->setSection('daemon', [
                    'listen_address'         => trim($post['listen_address']         ?? '0.0.0.0'),
                    'listen_port'            => max(1, min(65535, (int)($post['listen_port'] ?? 162))),
                    'user'                   => trim($post['daemon_user']             ?? 'icinga'),
                    'group'                  => trim($post['daemon_group']            ?? 'icinga'),
                    'log_level'              => trim($post['log_level']               ?? 'INFO'),
                    'mib_dir'                => trim($post['mib_dir']                ?? '/etc/icingaweb2/modules/snmptraps/mibs'),
                    'resolve_hostnames'      => empty($post['resolve_hostnames'])     ? '0' : '1',
                    'filter_reload_interval' => max(5, (int)($post['filter_reload_interval'] ?? 60)),
                    'accept_v1'              => empty($post['accept_v1'])             ? '0' : '1',
                    'accept_v2c'             => empty($post['accept_v2c'])            ? '0' : '1',
                    'accept_v3'              => empty($post['accept_v3'])             ? '0' : '1',
                    'dedup_enabled'          => empty($post['dedup_enabled'])         ? '0' : '1',
                    'auto_merge_window'      => empty($post['auto_merge_enabled'])
                                                   ? 0
                                                   : max(1, (int)($post['auto_merge_window'] ?? 5)),
                ]);
                $cfg->setSection('snmpv3', [
                    'accept_any' => empty($post['v3_accept_any']) ? '0' : '1',
                ]);
                $cfg->setSection('spool', [
                    'type'     => in_array($post['spool_type'] ?? '', ['none', 'file', 'redis'], true)
                                  ? $post['spool_type'] : 'none',
                    'dir'      => trim($post['spool_dir'] ?? '/var/spool/icingatrap') ?: '/var/spool/icingatrap',
                    'fallback' => ($post['spool_fallback'] ?? '') === 'file' ? 'file' : 'none',
                ]);
                $cfg->setSection('redis', [
                    'host'     => trim($post['redis_host'] ?? '127.0.0.1') ?: '127.0.0.1',
                    'port'     => max(1, min(65535, (int)($post['redis_port'] ?? 6381))),
                    'password' => $post['redis_password'] ?? '',
                    'list_key' => trim($post['redis_list_key'] ?? 'snmptraps:incoming') ?: 'snmptraps:incoming',
                    'db'       => max(0, min(15, (int)($post['redis_db'] ?? 0))),
                ]);
                $cfg->saveIni();

                // Auto-create spool directory when file spool or file fallback is configured
                $needsSpoolDir = ($post['spool_type'] ?? '') === 'file'
                    || ($post['spool_fallback'] ?? '') === 'file';
                $spoolNote = '';
                if ($needsSpoolDir) {
                    $spoolNote = $this->ensureSpoolDir(
                        trim($post['spool_dir'] ?? '/var/spool/icingatrap') ?: '/var/spool/icingatrap',
                        trim($post['daemon_user']  ?? 'icinga'),
                        trim($post['daemon_group'] ?? 'icinga')
                    );
                }

                $wantAutostart = !empty($post['autostart']);
                exec('/usr/bin/sudo -n /bin/systemctl ' . ($wantAutostart ? 'enable' : 'disable')
                     . ' snmptraps-daemon 2>&1');

                if (!empty($post['save_restart'])) {
                    exec('/usr/bin/sudo -n /bin/systemctl restart snmptraps-daemon 2>&1', $out, $rc);
                    if ($rc === 0) {
                        Notification::success($this->translate('Daemon configuration saved and daemon restarted.') . $spoolNote);
                    } else {
                        Notification::warning($this->translate('Configuration saved, but restart failed: ') . implode(' ', $out) . $spoolNote);
                    }
                } else {
                    Notification::success($this->translate('Daemon configuration saved. Restart the daemon to apply changes.') . $spoolNote);
                }
                $this->redirectNow(Url::fromPath('snmptraps/config/daemon'));
            }
        }

        $this->view->config      = $cfg;
        $this->view->daemonStatus = $this->checkDaemonStatus();
        $this->view->v3acceptAny  = (bool)(int)$cfg->get('snmpv3', 'accept_any', '0');
        $this->view->v3users      = $this->buildV3UserDisplay($cfg);
    }

    private function loadV3Users(Config $cfg): array
    {
        $users = [];
        $section = $cfg->getSection('snmpv3_users');
        if ($section) {
            foreach ($section as $k => $v) {
                $users[(string)$k] = (string)$v;
            }
        }
        return $users;
    }

    private function buildV3UserDisplay(Config $cfg): array
    {
        $display = [];
        foreach ($this->loadV3Users($cfg) as $username => $spec) {
            $spec  = trim($spec);
            $lower = strtolower($spec);
            if ($lower === 'noauth' || $lower === '') {
                $display[$username] = ['auth_proto' => '', 'priv_proto' => '', 'mode' => 'noAuthNoPriv'];
            } else {
                $parts      = array_map('trim', explode(':', $spec, 4));
                $authProto  = strtoupper($parts[0] ?? '');
                $privProto  = !empty($parts[2]) ? strtoupper($parts[2]) : '';
                $display[$username] = [
                    'auth_proto' => $authProto,
                    'priv_proto' => $privProto,
                    'mode'       => $privProto !== '' ? 'authPriv' : 'authNoPriv',
                ];
            }
        }
        return $display;
    }

    // -------------------------------------------------------------------------
    // Tab: Housekeeping
    // -------------------------------------------------------------------------
    public function housekeepingAction(): void
    {
        $this->_initTabs('housekeeping');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $cfg->setSection('housekeeping', [
                'retention_days'              => max(0, (int)($post['retention_days']              ?? 90)),
                'retention_acknowledged_days' => max(0, (int)($post['retention_acknowledged_days'] ?? 30)),
                'auto_ack_hours'              => max(0, (int)($post['auto_ack_hours']              ?? 0)),
            ]);
            $cfg->saveIni();

            if (!empty($post['run_housekeeping'])) {
                try {
                    $pdo     = $this->buildPdo($cfg->getSection('database'));
                    $result  = $this->runHousekeeping($pdo, $cfg->getSection('housekeeping'));
                    Notification::success(sprintf(
                        $this->translate('Configuration saved. Deleted %d trap(s), auto-acknowledged %d.'),
                        $result['deleted'], $result['auto_acked']
                    ));
                } catch (\Exception $e) {
                    Notification::error(
                        $this->translate('Configuration saved. Housekeeping failed: ') . $e->getMessage()
                    );
                }
            } else {
                Notification::success($this->translate('Housekeeping configuration saved.'));
            }

            $this->redirectNow(Url::fromPath('snmptraps/config/housekeeping'));
        }

        $this->view->config = $cfg;
    }

    // -------------------------------------------------------------------------
    // Tab: Satellites
    // -------------------------------------------------------------------------
    public function satelliteAction(): void
    {
        $this->_initTabs('satellite');
        $cfg = Config::module('snmptraps');

        $satellites = [];
        try {
            $pdo = $this->buildPdo($cfg->getSection('database'));
            $satellites = $pdo->query(
                "SELECT satellite_id, display_name, last_seen_at, last_beacon_at,
                        last_ip, version, trap_count, created_at
                   FROM snmptrap_satellite
                  ORDER BY last_beacon_at DESC, last_seen_at DESC"
            )->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            $this->view->dbError = $e->getMessage();
        }

        $this->view->satellites = $satellites;
        $this->view->now        = time();
    }

    // -------------------------------------------------------------------------
    // Delete satellite entry
    // -------------------------------------------------------------------------
    public function deletesatelliteAction(): void
    {
        $this->assertPermission('config/modules');
        $this->assertHttpMethod('POST');
        $id = trim($this->params->get('id', ''));
        if ($id !== '') {
            try {
                $pdo = $this->buildPdo(Config::module('snmptraps')->getSection('database'));
                $pdo->prepare('DELETE FROM snmptrap_satellite WHERE satellite_id = ?')
                    ->execute([$id]);
            } catch (\Throwable $e) {
                // ignore — redirect regardless
            }
        }
        $this->redirectNow(Url::fromPath('snmptraps/config/satellite'));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function ensureSpoolDir(string $dir, string $user, string $group): string
    {
        $incoming = $dir . '/incoming';

        // Already exists — nothing to do
        if (is_dir($incoming)) {
            return '';
        }

        // mkdir -p covers both $dir and $dir/incoming in one shot
        $out = []; $rc = 0;
        exec('/usr/bin/sudo /bin/mkdir -p ' . escapeshellarg($incoming) . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            return ' ' . sprintf(
                $this->translate('Warning: could not create spool directory %s: %s'),
                $dir, implode(' ', $out)
            );
        }

        // Set ownership so the daemon user can write
        exec('/usr/bin/sudo /bin/chown -R '
            . escapeshellarg($user . ':' . $group) . ' '
            . escapeshellarg($dir) . ' 2>&1');
        exec('/usr/bin/sudo /bin/chmod 750 ' . escapeshellarg($incoming) . ' 2>&1');

        return ' ' . sprintf($this->translate('Spool directory %s created.'), $dir);
    }

    private function tryRestartDaemon(): string
    {
        exec('/usr/bin/sudo -n /bin/systemctl is-active snmptraps-daemon 2>/dev/null', $lines, $rc);
        if ($rc !== 0) {
            return '';
        }
        exec('/usr/bin/sudo -n /bin/systemctl restart snmptraps-daemon 2>&1', $out, $rc);
        return $rc === 0
            ? ' ' . $this->translate('Daemon restarted automatically.')
            : ' ' . $this->translate('Daemon restart failed: ') . implode(' ', $out);
    }

    // -------------------------------------------------------------------------
    // Tab: Icinga Director
    // -------------------------------------------------------------------------
    public function directorAction(): void
    {
        $this->_initTabs('director');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            $url      = rtrim(trim($post['director_url'] ?? ''), '/');
            $username = trim($post['director_username'] ?? '');
            $password = $post['director_password'] ?? '';
            $ssl      = !empty($post['verify_ssl']) ? '1' : '0';

            $cfg->setSection('director', [
                'url'        => $url,
                'username'   => $username,
                'password'   => $password,
                'verify_ssl' => $ssl,
            ]);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '' && $username !== '') {
                $headers = [
                    'Authorization: Basic ' . base64_encode($username . ':' . $password),
                    'Accept: application/json',
                ];
                $ctx = stream_context_create([
                    'http' => [
                        'method'        => 'GET',
                        'header'        => implode("\r\n", $headers),
                        'ignore_errors' => true,
                        'timeout'       => 5,
                    ],
                    'ssl'  => [
                        'verify_peer'      => (bool)(int)$ssl,
                        'verify_peer_name' => (bool)(int)$ssl,
                    ],
                ]);
                // hostalive is a standard command present in every Director installation;
                // a JSON 200 or 404 both prove Director is reachable and credentials are accepted
                $result = @file_get_contents($url . '/command?name=hostalive', false, $ctx);
                $code   = 0;
                foreach ($http_response_header ?? [] as $h) {
                    if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) {
                        $code = (int)$m[1];
                        break;
                    }
                }
                if ($code === 200 || $code === 404) {
                    Notification::success($this->translate(
                        'Configuration saved. Director connection OK.'
                    ));
                } elseif ($code === 401 || $code === 403) {
                    Notification::error($this->translate(
                        'Configuration saved. Authentication failed — check username and password.'
                    ));
                } elseif ($code === 0) {
                    Notification::error($this->translate(
                        'Configuration saved. Could not connect to Director — check the URL and SSL setting.'
                    ));
                } else {
                    Notification::error(sprintf(
                        $this->translate('Configuration saved. Director returned HTTP %d.'),
                        $code
                    ));
                }
            } else {
                Notification::success($this->translate('Director configuration saved.'));
            }

            $this->redirectNow(Url::fromPath('snmptraps/config/director'));
        }

        $this->view->config = $cfg;
    }

    // -------------------------------------------------------------------------
    // Tab: Icinga2 API (passive check submission)
    // -------------------------------------------------------------------------
    public function icinga2apiAction(): void
    {
        $this->_initTabs('icinga2api');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            $url      = rtrim(trim($post['icinga2_url'] ?? ''), '/');
            $username = trim($post['icinga2_username'] ?? '');
            $password = $post['icinga2_password'] ?? '';
            $ssl      = !empty($post['verify_ssl']) ? '1' : '0';

            $cfg->setSection('icinga2api', [
                'url'        => $url,
                'username'   => $username,
                'password'   => $password,
                'verify_ssl' => $ssl,
            ]);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '' && $username !== '') {
                $headers = [
                    'Authorization: Basic ' . base64_encode($username . ':' . $password),
                    'Accept: application/json',
                ];
                $ctx = stream_context_create([
                    'http' => [
                        'method'        => 'GET',
                        'header'        => implode("\r\n", $headers),
                        'ignore_errors' => true,
                        'timeout'       => 5,
                    ],
                    'ssl'  => [
                        'verify_peer'      => (bool)(int)$ssl,
                        'verify_peer_name' => (bool)(int)$ssl,
                    ],
                ]);
                $result = @file_get_contents($url . '/v1', false, $ctx);
                $code   = 0;
                foreach ($http_response_header ?? [] as $h) {
                    if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) {
                        $code = (int)$m[1];
                        break;
                    }
                }
                if ($code === 200 || $code === 404) {
                    $data = @json_decode((string)$result, true);
                    $ver  = $data['results'][0]['version'] ?? null;
                    Notification::success($ver
                        ? sprintf($this->translate('Configuration saved. Icinga2 connection OK (version %s).'), $ver)
                        : $this->translate('Configuration saved. Icinga2 API connection OK.')
                    );
                } elseif ($code === 401 || $code === 403) {
                    Notification::error($this->translate(
                        'Configuration saved. Authentication failed — check username and password.'
                    ));
                } elseif ($code === 0) {
                    Notification::error($this->translate(
                        'Configuration saved. Could not connect to Icinga2 API — check URL and SSL setting.'
                    ));
                } else {
                    Notification::error(sprintf(
                        $this->translate('Configuration saved. Icinga2 API returned HTTP %d.'),
                        $code
                    ));
                }
            } else {
                Notification::success($this->translate('Icinga2 API configuration saved.'));
            }

            $this->redirectNow(Url::fromPath('snmptraps/config/icinga2api'));
        }

        $this->view->config = $cfg;
    }

    public function notificationsAction(): void
    {
        $this->_initTabs('notifications');
        $cfg = Config::module('snmptraps');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            $url      = rtrim(trim($post['notif_url'] ?? ''), '/');
            $isUnix   = str_starts_with($url, 'unix://');
            $username = $isUnix ? '' : trim($post['notif_username'] ?? '');
            $password = $isUnix ? '' : ($post['notif_password'] ?? '');
            $ssl      = $isUnix ? '0' : (!empty($post['verify_ssl']) ? '1' : '0');

            $section = ['url' => $url];
            if (!$isUnix) {
                $section['username']   = $username;
                $section['password']   = $password;
                $section['verify_ssl'] = $ssl;
            }
            $cfg->setSection('notifications', $section);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '') {
                $body = json_encode([
                    'name'     => 'snmptraps-test',
                    'tags'     => ['snmptrap_rule_id' => 'test'],
                    'severity' => 'ok',
                    'summary'  => 'Connection test from SNMP Traps module',
                    'incident' => true,
                    'close'    => true,
                ]);

                if ($isUnix) {
                    $socketPath = substr($url, 7); // strip "unix://"
                    if (file_exists($socketPath) && filetype($socketPath) === 'socket') {
                        Notification::success($this->translate(
                            'Configuration saved. Socket file found. '
                            . 'Live HTTP test is not possible from the web process (different OS user); '
                            . 'the daemon will use the socket directly.'
                        ));
                    } else {
                        Notification::error($this->translate(
                            'Configuration saved. Socket file not found — '
                            . 'check the path and ensure icinga-notifications is running.'
                        ));
                    }
                    $this->redirectNow(Url::fromPath('snmptraps/config/notifications'));
                    return;
                } else {
                    $ctx = stream_context_create([
                        'http' => [
                            'method'        => 'POST',
                            'header'        => implode("\r\n", [
                                'Authorization: Basic ' . base64_encode($username . ':' . $password),
                                'Content-Type: application/json',
                                'Content-Length: ' . strlen($body),
                            ]),
                            'content'       => $body,
                            'ignore_errors' => true,
                            'timeout'       => 5,
                        ],
                        'ssl'  => [
                            'verify_peer'      => (bool)(int)$ssl,
                            'verify_peer_name' => (bool)(int)$ssl,
                        ],
                    ]);
                    @file_get_contents($url . '/v1/process-event', false, $ctx);
                    $code = 0;
                    foreach ($http_response_header ?? [] as $h) {
                        if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) {
                            $code = (int)$m[1];
                            break;
                        }
                    }
                }

                if ($code === 204) {
                    Notification::success($this->translate(
                        'Configuration saved. Connected to Icinga Notifications successfully.'
                    ));
                } elseif ($code === 401 || $code === 403) {
                    Notification::error($this->translate(
                        'Configuration saved. Authentication failed — check username and password.'
                    ));
                } elseif ($code === 0) {
                    Notification::error($this->translate(
                        'Configuration saved. Could not connect — check URL or socket path.'
                    ));
                } else {
                    Notification::error(sprintf(
                        $this->translate('Configuration saved. Icinga Notifications returned HTTP %d.'),
                        $code
                    ));
                }
            } else {
                Notification::success($this->translate('Icinga Notifications configuration saved.'));
            }

            $this->redirectNow(Url::fromPath('snmptraps/config/notifications'));
        }

        $this->view->config = $cfg;
    }

    private function _initTabs(string $active): void
    {
        $this->view->tabs = $this->getTabs()
            ->add('database', [
                'label' => $this->translate('Database'),
                'url'   => Url::fromPath('snmptraps/config/database'),
            ])
            ->add('daemon', [
                'label' => $this->translate('Daemon'),
                'url'   => Url::fromPath('snmptraps/config/daemon'),
            ])
            ->add('housekeeping', [
                'label' => $this->translate('Housekeeping'),
                'url'   => Url::fromPath('snmptraps/config/housekeeping'),
            ])
            ->add('satellite', [
                'label' => $this->translate('Satellites'),
                'url'   => Url::fromPath('snmptraps/config/satellite'),
            ])
            ->add('icinga2api', [
                'label' => $this->translate('Icinga2 API'),
                'url'   => Url::fromPath('snmptraps/config/icinga2api'),
            ])
            ->add('director', [
                'label' => $this->translate('Director'),
                'url'   => Url::fromPath('snmptraps/config/director'),
            ])
            ->add('notifications', [
                'label' => $this->translate('Notifications'),
                'url'   => Url::fromPath('snmptraps/config/notifications'),
            ])
            ->activate($active);
    }

    private function checkDaemonStatus(): array
    {
        // Check autostart (enabled) status
        $autostart = false;
        exec('systemctl is-enabled snmptraps-daemon 2>/dev/null', $enLines, $enRc);
        if ($enRc !== 127) {
            $autostart = (trim($enLines[0] ?? '') === 'enabled');
        }

        // Try systemd first
        exec('systemctl is-active snmptraps-daemon 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            $running = ($rc === 0);
            return [
                'running'   => $running,
                'autostart' => $autostart,
                'method'    => 'systemd',
                'detail'    => $running ? 'active (running)' : trim($lines[0] ?? 'inactive'),
            ];
        }
        // systemctl not found — fall back to pgrep
        exec('pgrep -f "snmptraps-daemon" 2>/dev/null', $pids, $rc2);
        return [
            'running'   => ($rc2 === 0),
            'autostart' => $autostart,
            'method'    => 'pgrep',
            'detail'    => ($rc2 === 0) ? 'running (pid ' . implode(', ', $pids) . ')' : 'not running',
        ];
    }

    private function buildPdo($dbSec): \PDO
    {
        $type = strtolower($dbSec->get('type', 'mysql'));
        $host = $dbSec->get('host', 'localhost');
        $port = (int)$dbSec->get('port', 3306);
        $name = $dbSec->get('dbname', '');
        $user = $dbSec->get('username', '');
        $pass = $dbSec->get('password', '');

        if (in_array($type, ['mysql', 'mariadb'])) {
            $dsn  = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $mysqlTimeout = defined('PDO::MYSQL_ATTR_CONNECT_TIMEOUT')
                ? \PDO::MYSQL_ATTR_CONNECT_TIMEOUT
                : 2007;
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
                $mysqlTimeout                 => 5,
            ];
        } else {
            $dsn  = "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=5";
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ];
        }

        return new \PDO($dsn, $user, $pass, $opts);
    }

    private function checkSchema(\PDO $pdo): array
    {
        $tables = ['snmptrap', 'snmptrap_varbind', 'snmptrap_oid_override',
                   'snmptrap_filter', 'snmptrap_mib', 'snmptrap_oid_map', 'snmptrap_monitor'];
        $existing = [];
        foreach ($tables as $t) {
            try {
                $pdo->query("SELECT 1 FROM {$t} LIMIT 0");
                $existing[] = $t;
            } catch (\PDOException $e) {
                // table missing
            }
        }
        return ['found' => $existing, 'expected' => $tables];
    }

    private function initSchema(\PDO $pdo, string $type): string
    {
        $type    = strtolower($type);
        $sqlFile = in_array($type, ['mysql', 'mariadb'])
            ? dirname(__DIR__, 2) . '/schema/mysql.sql'
            : dirname(__DIR__, 2) . '/schema/pgsql.sql';

        if (!is_readable($sqlFile)) {
            throw new \RuntimeException("Schema file not found: {$sqlFile}");
        }

        // For PostgreSQL: set explicit search path and verify CREATE privilege
        if (!in_array($type, ['mysql', 'mariadb'])) {
            $pdo->exec("SET search_path TO public");

            $row = $pdo->query(
                "SELECT current_user AS u, current_database() AS db, "
                . "has_schema_privilege(current_user, 'public', 'CREATE') AS can_create, "
                . "(SELECT nspacl::text FROM pg_namespace WHERE nspname = 'public') AS nspacl"
            )->fetch();

            $canCreate = in_array(strtolower((string)($row['can_create'] ?? '')), ['t', 'true', '1', 'on', 'yes'], true);
            if (!$canCreate) {
                throw new \RuntimeException(sprintf(
                    'User "%s" lacks CREATE on schema public in database "%s" (ACL: %s). '
                    . 'Connect as a PostgreSQL superuser to that database and run: '
                    . '\c %s  —  GRANT CREATE ON SCHEMA public TO "%s";',
                    $row['u'], $row['db'], $row['nspacl'] ?? 'null',
                    $row['db'], $row['u']
                ));
            }
        }

        $sql = file_get_contents($sqlFile);
        // Strip -- line comments before splitting
        $sql = preg_replace('/--[^\n]*\n/', "\n", $sql);

        $count = 0;
        foreach ($this->splitSqlStatements($sql) as $stmt) {
            try {
                $pdo->exec($stmt);
                $count++;
            } catch (\PDOException $e) {
                // Skip failed SET statements (e.g. SET time_zone requires SUPER privilege)
                if (!preg_match('/^\s*SET\s+/i', $stmt)) {
                    throw new \RuntimeException(
                        substr($stmt, 0, 120) . ' — ' . $e->getMessage(),
                        0, $e
                    );
                }
            }
        }
        return sprintf('Schema applied: %d statement(s) executed successfully.', $count);
    }

    /**
     * Split SQL into individual statements, respecting quoted strings.
     * Prevents semicolons inside COMMENT '...' from breaking the split.
     */
    private function splitSqlStatements(string $sql): array
    {
        $statements = [];
        $current    = '';
        $inString   = false;
        $stringChar = '';
        $len        = strlen($sql);

        for ($i = 0; $i < $len; $i++) {
            $ch = $sql[$i];

            if ($inString) {
                $current .= $ch;
                if ($ch === $stringChar) {
                    // Handle escaped quote: '' or ""
                    if ($i + 1 < $len && $sql[$i + 1] === $stringChar) {
                        $current .= $sql[++$i];
                    } else {
                        $inString = false;
                    }
                }
            } elseif ($ch === "'" || $ch === '"' || $ch === '`') {
                $inString   = true;
                $stringChar = $ch;
                $current   .= $ch;
            } elseif ($ch === ';') {
                $stmt = trim($current);
                if ($stmt !== '') {
                    $statements[] = $stmt;
                }
                $current = '';
            } else {
                $current .= $ch;
            }
        }

        $stmt = trim($current);
        if ($stmt !== '') {
            $statements[] = $stmt;
        }

        return $statements;
    }

    private function runHousekeeping(\PDO $pdo, $hkCfg): array
    {
        $deleted   = 0;
        $autoAcked = 0;
        $retDays   = (int)$hkCfg->get('retention_days', 90);
        $ackDays   = (int)$hkCfg->get('retention_acknowledged_days', 30);
        $autoAckH  = (int)$hkCfg->get('auto_ack_hours', 0);

        if ($autoAckH > 0) {
            $since = date('Y-m-d H:i:s', time() - $autoAckH * 3600);
            $stmt  = $pdo->prepare(
                "UPDATE snmptrap SET acknowledged=1, acknowledged_by='auto', acknowledged_at=NOW()
                 WHERE acknowledged=0 AND received_at < ?"
            );
            $stmt->execute([$since]);
            $autoAcked = $stmt->rowCount();
        }

        if ($retDays > 0) {
            $since = date('Y-m-d H:i:s', time() - $retDays * 86400);
            $stmt  = $pdo->prepare("DELETE FROM snmptrap WHERE received_at < ?");
            $stmt->execute([$since]);
            $deleted += $stmt->rowCount();
        }

        if ($ackDays > 0) {
            $since = date('Y-m-d H:i:s', time() - $ackDays * 86400);
            $stmt  = $pdo->prepare(
                "DELETE FROM snmptrap WHERE acknowledged=1 AND acknowledged_at < ?"
            );
            $stmt->execute([$since]);
            $deleted += $stmt->rowCount();
        }

        return ['deleted' => $deleted, 'auto_acked' => $autoAcked];
    }
}

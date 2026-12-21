<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Application\Config;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class DirectorController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('snmptraps/manage-filters');
    }

    // -------------------------------------------------------------------------
    // List CheckCommands + their Director status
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
            ->activate('director');

        $this->view->title = $this->translate('Icinga Director Integration');

        $cfg    = Config::module('snmptraps')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        $this->view->dirUrl    = $dirUrl;
        $this->view->hasConfig = $dirUrl !== '' && $user !== '';
        $this->view->commands  = $this->getCheckCommands();
        $this->view->statuses  = [];
        $this->view->connError = null;

        if ($this->view->hasConfig) {
            $statuses = [];
            foreach ($this->view->commands as $cmd) {
                $name = $cmd['name'];
                [$httpCode,] = $this->callDirector('GET', $dirUrl, $token, $ssl,
                    '/command?name=' . urlencode($name), null);
                if ($httpCode === 200) {
                    $statuses[$name] = 'exists';
                } elseif ($httpCode === 404) {
                    $statuses[$name] = 'missing';
                } elseif ($httpCode === 401 || $httpCode === 403) {
                    $this->view->connError = $this->translate(
                        'Authentication failed — check your API token.'
                    );
                    break;
                } elseif ($httpCode === 0) {
                    $this->view->connError = sprintf(
                        $this->translate('Could not reach Director at %s — check the URL and SSL setting.'),
                        $dirUrl
                    );
                    break;
                } else {
                    $statuses[$name] = 'error';
                }
            }
            $this->view->statuses = $statuses;
        }
    }

    // -------------------------------------------------------------------------
    // Push (create or update) a CheckCommand to Director
    // -------------------------------------------------------------------------
    public function pushAction(): void
    {
        $this->assertHttpMethod('POST');

        $name = (string)($this->getRequest()->getPost('name') ?? '');
        $cfg    = Config::module('snmptraps')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        if ($dirUrl === '' || $user === '') {
            Notification::error($this->translate(
                'Icinga Director is not configured. Set URL and credentials first.'
            ));
            $this->redirectNow(Url::fromPath('snmptraps/config/director'));
        }

        $commands = $this->getCheckCommands();
        $cmd = null;
        foreach ($commands as $c) {
            if ($c['name'] === $name) {
                $cmd = $c;
                break;
            }
        }
        if ($cmd === null) {
            Notification::error(sprintf(
                $this->translate('Unknown check command: %s'),
                $name
            ));
            $this->redirectNow(Url::fromPath('snmptraps/director'));
        }

        // Check existence
        [$getCode,] = $this->callDirector('GET', $dirUrl, $token, $ssl,
            '/command?name=' . urlencode($name), null);

        $method = $getCode === 200 ? 'PUT' : 'POST';
        $path   = $getCode === 200
            ? '/command?name=' . urlencode($name)
            : '/command';

        [$httpCode, $body] = $this->callDirector($method, $dirUrl, $token, $ssl, $path, $cmd['body']);

        if ($httpCode >= 200 && $httpCode < 300) {
            Notification::success(sprintf(
                $this->translate("CheckCommand '%s' %s in Icinga Director."),
                $name,
                $getCode === 200
                    ? $this->translate('updated')
                    : $this->translate('created')
            ));
        } else {
            $decoded = @json_decode($body, true);
            $msg = (is_array($decoded) && isset($decoded['message']))
                ? $decoded['message']
                : substr($body, 0, 200);
            Notification::error(sprintf(
                $this->translate('Director API error (HTTP %d): %s'),
                $httpCode,
                $msg
            ));
        }

        $this->redirectNow(Url::fromPath('snmptraps/director'));
    }

    // -------------------------------------------------------------------------
    // Trigger a Director deploy
    // -------------------------------------------------------------------------
    public function deployAction(): void
    {
        $this->assertHttpMethod('POST');

        $cfg    = Config::module('snmptraps')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        if ($dirUrl === '' || $user === '') {
            Notification::error($this->translate(
                'Icinga Director is not configured.'
            ));
            $this->redirectNow(Url::fromPath('snmptraps/director'));
        }

        [$httpCode, $body] = $this->callDirector('POST', $dirUrl, $token, $ssl,
            '/config/deploy', []);

        if ($httpCode >= 200 && $httpCode < 300) {
            Notification::success($this->translate(
                'Icinga Director deployment triggered.'
            ));
        } else {
            $decoded = @json_decode($body, true);
            $msg = (is_array($decoded) && isset($decoded['message']))
                ? $decoded['message']
                : substr($body, 0, 200);
            Notification::error(sprintf(
                $this->translate('Deploy failed (HTTP %d): %s'),
                $httpCode,
                $msg
            ));
        }

        $this->redirectNow(Url::fromPath('snmptraps/director'));
    }

    // -------------------------------------------------------------------------
    // CheckCommand definitions
    // -------------------------------------------------------------------------
    private function getCheckCommands(): array
    {
        return [
            [
                'name'        => 'snmptrap_monitor',
                'passive'     => false,
                'description' => $this->translate(
                    'Check monitor rules by rule ID. Assign via host variable snmptrap_monitor_id.'
                ),
                'body'        => [
                    'object_name' => 'snmptrap_monitor',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli snmptraps check rule',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--id' => [
                            'value'       => '$snmptrap_monitor_id$',
                            'required'    => 'y',
                            'description' => 'Monitor rule ID from snmptrap_monitor table',
                        ],
                    ],
                ],
            ],
            [
                'name'        => 'snmptrap_host',
                'passive'     => false,
                'description' => $this->translate(
                    'Check all traps from a specific host by address or FQDN. Defaults to host.address.'
                ),
                'body'        => [
                    'object_name' => 'snmptrap_host',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli snmptraps check host',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host' => [
                            'value'    => '$snmptrap_host$',
                            'required' => 'y',
                        ],
                        '--hours' => [
                            'value' => '$snmptrap_hours$',
                        ],
                        '--severity' => [
                            'value' => '$snmptrap_severity$',
                        ],
                        '--last-trap-only' => [
                            'set_if' => '$snmptrap_last_only$',
                        ],
                        '--reset-on-ok' => [
                            'set_if' => '$snmptrap_reset_on_ok$',
                        ],
                    ],
                    'vars' => [
                        'snmptrap_host'        => '$host.address$',
                        'snmptrap_hours'       => '2',
                        'snmptrap_severity'    => 'warning',
                        'snmptrap_last_only'   => false,
                        'snmptrap_reset_on_ok' => false,
                    ],
                ],
            ],
            [
                'name'        => 'snmptrap_monitor_passive',
                'passive'     => true,
                'description' => $this->translate(
                    'Passive variant: submits result to Icinga2 API instead of returning exit code. Run from cron or Icinga scheduler. Requires Icinga2 API config.'
                ),
                'body'        => [
                    'object_name' => 'snmptrap_monitor_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli snmptraps check rule --passive-only',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--id' => [
                            'value'    => '$snmptrap_monitor_id$',
                            'required' => 'y',
                        ],
                        '--passive-host' => [
                            'value' => '$snmptrap_passive_host$',
                        ],
                        '--passive-service' => [
                            'value' => '$snmptrap_passive_service$',
                        ],
                    ],
                    'vars' => [
                        'snmptrap_passive_host'    => '$host.name$',
                        'snmptrap_passive_service' => '$service.name$',
                    ],
                ],
            ],
            [
                'name'        => 'snmptrap_host_passive',
                'passive'     => true,
                'description' => $this->translate(
                    'Passive variant: submits result to Icinga2 API instead of returning exit code. Run from cron or Icinga scheduler. Requires Icinga2 API config.'
                ),
                'body'        => [
                    'object_name' => 'snmptrap_host_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli snmptraps check host --passive-only',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host' => [
                            'value'    => '$snmptrap_host$',
                            'required' => 'y',
                        ],
                        '--hours' => [
                            'value' => '$snmptrap_hours$',
                        ],
                        '--severity' => [
                            'value' => '$snmptrap_severity$',
                        ],
                        '--last-trap-only' => [
                            'set_if' => '$snmptrap_last_only$',
                        ],
                        '--reset-on-ok' => [
                            'set_if' => '$snmptrap_reset_on_ok$',
                        ],
                        '--passive-host' => [
                            'value' => '$snmptrap_passive_host$',
                        ],
                        '--passive-service' => [
                            'value' => '$snmptrap_passive_service$',
                        ],
                    ],
                    'vars' => [
                        'snmptrap_host'            => '$host.address$',
                        'snmptrap_hours'           => '2',
                        'snmptrap_severity'        => 'warning',
                        'snmptrap_last_only'       => false,
                        'snmptrap_reset_on_ok'     => false,
                        'snmptrap_passive_host'    => '$host.name$',
                        'snmptrap_passive_service' => '$service.name$',
                    ],
                ],
            ],
            [
                'name'        => 'snmptrap_satellite',
                'passive'     => false,
                'description' => $this->translate(
                    'Check satellite forwarder heartbeat beacon. Requires snmptrap_satellite_id host variable.'
                ),
                'body' => [
                    'object_name' => 'snmptrap_satellite',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli snmptraps check satellite',
                    'timeout'     => 30,
                    'arguments'   => [
                        '--satellite' => [
                            'value'    => '$snmptrap_satellite_id$',
                            'required' => 'y',
                        ],
                        '--warn-minutes' => [
                            'value' => '$snmptrap_sat_warn$',
                        ],
                        '--crit-minutes' => [
                            'value' => '$snmptrap_sat_crit$',
                        ],
                    ],
                    'vars' => [
                        'snmptrap_satellite_id' => null,
                        'snmptrap_sat_warn'     => '10',
                        'snmptrap_sat_crit'     => '60',
                    ],
                ],
            ],
        ];
    }

    // -------------------------------------------------------------------------
    // Director API helper
    // -------------------------------------------------------------------------
    private function callDirector(
        string  $method,
        string  $baseUrl,
        string  $token,
        bool    $ssl,
        string  $path,
        ?array  $body
    ): array {
        $url      = $baseUrl . $path;
        $jsonBody = $body !== null ? json_encode($body, JSON_UNESCAPED_UNICODE) : null;

        $headers = [
            'Authorization: Basic ' . $token,
            'Accept: application/json',
        ];
        if ($jsonBody !== null) {
            $headers[] = 'Content-Type: application/json';
            $headers[] = 'Content-Length: ' . strlen($jsonBody);
        }

        $ctx = stream_context_create([
            'http' => [
                'method'        => $method,
                'header'        => implode("\r\n", $headers),
                'content'       => $jsonBody,
                'ignore_errors' => true,
                'timeout'       => 10,
            ],
            'ssl'  => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        $result   = @file_get_contents($url, false, $ctx);
        $httpCode = 0;

        // $http_response_header is set by file_get_contents in function scope
        $responseHeaders = $http_response_header ?? [];
        foreach ($responseHeaders as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) {
                $httpCode = (int)$m[1];
                break;
            }
        }

        return [$httpCode, $result !== false ? (string)$result : ''];
    }
}

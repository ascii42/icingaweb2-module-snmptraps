<?php

namespace Icinga\Module\Snmptraps\Controllers;

use Icinga\Web\Controller;

class DownloadController extends Controller
{
    private static $ALLOWED = [
        'snmptraps-satellite-setup.sh',
        'snmptrapd-http-handler.py',
        'snmptrapd-beacon.py',
        'snmptrapd-beacon.service',
        'snmptrapd-beacon.timer',
        'snmptrapd-http.conf.example',
        'snmptrapd-forward.conf.example',
    ];

    public function init(): void
    {
        $this->assertPermission('snmptraps/view');
    }

    /**
     * Serve a file from the module's daemon/ directory.
     *
     * GET snmptraps/download/daemon-file?file=filename
     */
    public function daemonFileAction(): void
    {
        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);

        $file = $this->params->get('file', '');

        if (!in_array($file, self::$ALLOWED, true)) {
            $this->getResponse()->setHttpResponseCode(404);
            $this->getResponse()->setBody("Not found\n");
            return;
        }

        $path = realpath(dirname(__DIR__, 2) . '/daemon/' . $file);

        if ($path === false || !file_exists($path)) {
            $this->getResponse()->setHttpResponseCode(404);
            $this->getResponse()->setBody("Not found\n");
            return;
        }

        $ext = pathinfo($file, PATHINFO_EXTENSION);
        $contentType = match ($ext) {
            'py'   => 'text/x-python',
            'sh'   => 'text/x-sh',
            default => 'text/plain',
        };

        $this->getResponse()
            ->setHeader('Content-Type', $contentType . '; charset=utf-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="' . $file . '"', true)
            ->setBody(file_get_contents($path));
    }
}

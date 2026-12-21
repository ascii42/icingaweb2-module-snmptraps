<?php

class Zend_View_Helper_FormatTs extends Zend_View_Helper_Abstract
{
    private static ?DateTimeZone $localTz = null;

    private static function localTz(): DateTimeZone
    {
        if (self::$localTz === null) {
            $name = trim((string)@file_get_contents('/etc/timezone'));
            if ($name === '') {
                // fallback: parse /etc/localtime symlink
                $link = @readlink('/etc/localtime');
                if ($link !== false && preg_match('#zoneinfo/(.+)$#', $link, $m)) {
                    $name = $m[1];
                }
            }
            try {
                self::$localTz = new DateTimeZone($name ?: 'UTC');
            } catch (\Exception $e) {
                self::$localTz = new DateTimeZone('UTC');
            }
        }
        return self::$localTz;
    }

    /**
     * Convert a UTC timestamp string from the DB to the system local timezone.
     * Input format: 'Y-m-d H:i:s' or 'Y-m-d H:i:s.u'  (as stored by daemon via gmdate/snprintf)
     */
    public function formatTs(?string $ts, string $format = 'Y-m-d H:i:s'): string
    {
        if ($ts === null || $ts === '') {
            return '—';
        }
        $bare = substr($ts, 0, 19);
        $dt = DateTime::createFromFormat('Y-m-d H:i:s', $bare, new DateTimeZone('UTC'));
        if ($dt === false) {
            return htmlspecialchars($bare);
        }
        $dt->setTimezone(self::localTz());
        return $dt->format($format);
    }
}

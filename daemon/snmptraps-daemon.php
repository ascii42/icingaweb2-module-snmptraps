#!/usr/bin/env php
<?php
declare(strict_types=1);
/**
 * snmptraps-daemon.php
 * Pure-PHP SNMP trap receiver for icingaweb2-module-snmptraps.
 *
 * Replaces the Python daemon with zero external dependencies.
 * Supports SNMPv1, SNMPv2c, and SNMPv3 (USM: noAuthNoPriv, authNoPriv, authPriv).
 * SNMPv3 auth: MD5, SHA-1/224/256/384/512.  Privacy: DES-CBC, AES-128/192/256-CFB.
 *
 * Requirements:
 *   PHP 7.4+  CLI
 *   Extensions: sockets, posix, pcntl, pdo, pdo_mysql (or pdo_pgsql), openssl
 *
 * Usage:
 *   sudo php snmptraps-daemon.php [--config /path/to/daemon.conf] [--foreground]
 */

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------
set_time_limit(0);
ini_set('memory_limit', '64M');

// Use system local timezone for log timestamps (not UTC from php.ini).
// DB timestamps still use gmdate() / UTC SQL functions internally.
(static function(): void {
    $tz = trim((string)@file_get_contents('/etc/timezone'));
    if ($tz === '') {
        $link = @readlink('/etc/localtime');
        if ($link !== false && preg_match('#zoneinfo/(.+)$#', $link, $m)) {
            $tz = $m[1];
        }
    }
    if ($tz !== '') {
        try { date_default_timezone_set($tz); } catch (\Throwable $e) {}
    }
})();

foreach (['sockets', 'pdo'] as $ext) {
    if (!extension_loaded($ext)) {
        fwrite(STDERR, "Required PHP extension not loaded: ext-{$ext}\n");
        exit(1);
    }
}

// ---------------------------------------------------------------------------
// BER / ASN.1 primitives
// ---------------------------------------------------------------------------
define('ASN_INTEGER',   0x02);
define('ASN_OCTETSTR',  0x04);
define('ASN_NULL',      0x05);
define('ASN_OID',       0x06);
define('ASN_SEQUENCE',  0x30);
define('ASN_IPADDR',    0x40);  // APPLICATION 0
define('ASN_COUNTER32', 0x41);  // APPLICATION 1
define('ASN_GAUGE32',   0x42);  // APPLICATION 2
define('ASN_TIMETICKS', 0x43);  // APPLICATION 3
define('ASN_OPAQUE',    0x44);  // APPLICATION 4
define('ASN_COUNTER64', 0x46);  // APPLICATION 6
define('PDU_TRAP_V1',   0xA4);  // CONTEXT CONSTRUCTED 4  (SNMPv1 Trap-PDU)
define('PDU_TRAP_V2',   0xA7);  // CONTEXT CONSTRUCTED 7  (SNMPv2c Inform/Trap)

function ber_read_len(string $data, int &$pos): int
{
    if ($pos >= strlen($data)) {
        return 0;
    }
    $b = ord($data[$pos++]);
    if (!($b & 0x80)) {
        return $b;
    }
    $numBytes = $b & 0x7F;
    if ($numBytes === 0) {
        return 0;  // indefinite length - not used in SNMP
    }
    $len = 0;
    for ($i = 0; $i < $numBytes; $i++) {
        if ($pos >= strlen($data)) {
            return 0;
        }
        $len = ($len << 8) | ord($data[$pos++]);
    }
    return $len;
}

function ber_read_tlv(string $data, int &$pos): ?array
{
    $dataLen = strlen($data);
    if ($pos >= $dataLen) {
        return null;
    }
    $tag = ord($data[$pos++]);
    // Handle long-form tag (rare in SNMP, but handle gracefully)
    if (($tag & 0x1F) === 0x1F) {
        $tag = 0;
        do {
            if ($pos >= $dataLen) {
                return null;
            }
            $b    = ord($data[$pos++]);
            $tag  = ($tag << 7) | ($b & 0x7F);
        } while ($b & 0x80);
    }
    $len   = ber_read_len($data, $pos);
    if ($pos + $len > $dataLen) {
        return null;  // truncated packet
    }
    $value = (string) substr($data, $pos, $len);
    $pos  += $len;
    return ['tag' => $tag, 'len' => $len, 'value' => $value];
}

function ber_children(string $data): array
{
    $children = [];
    $pos      = 0;
    $dataLen  = strlen($data);
    while ($pos < $dataLen) {
        $tlv = ber_read_tlv($data, $pos);
        if ($tlv === null) {
            break;
        }
        $children[] = $tlv;
    }
    return $children;
}

function decode_integer(string $data): int
{
    if ($data === '') {
        return 0;
    }
    $n      = strlen($data);
    $signed = ord($data[0]) & 0x80;
    $val    = 0;
    for ($i = 0; $i < $n; $i++) {
        $val = ($val << 8) | ord($data[$i]);
    }
    if ($signed && $n <= 7) {
        $val -= (1 << (8 * $n));
    }
    return $val;
}

function decode_unsigned(string $data): int
{
    $val = 0;
    for ($i = 0, $n = strlen($data); $i < $n; $i++) {
        $val = ($val * 256) + ord($data[$i]);
    }
    return $val;
}

function decode_oid(string $data): string
{
    if ($data === '') {
        return '';
    }
    $n    = strlen($data);
    $oids = [];
    $b0   = ord($data[0]);
    $oids[] = intdiv($b0, 40);
    $oids[] = $b0 % 40;
    $val  = 0;
    for ($i = 1; $i < $n; $i++) {
        $b   = ord($data[$i]);
        $val = ($val << 7) | ($b & 0x7F);
        if (!($b & 0x80)) {
            $oids[] = $val;
            $val    = 0;
        }
    }
    return implode('.', $oids);
}

function decode_ipv4(string $data): string
{
    if (strlen($data) !== 4) {
        return '0.0.0.0';
    }
    return sprintf('%d.%d.%d.%d',
        ord($data[0]), ord($data[1]), ord($data[2]), ord($data[3]));
}

function decode_varbind_value(int $tag, string $data): array
{
    switch ($tag) {
        case ASN_INTEGER:
            return ['value' => (string) decode_integer($data), 'value_type' => 'INTEGER'];
        case ASN_OCTETSTR:
        case ASN_OPAQUE:
            $str = $data;
            if ($str !== '' && !mb_check_encoding($str, 'UTF-8')) {
                $str = '0x' . bin2hex($data);
            }
            return ['value' => $str, 'value_type' => 'OctetString'];
        case ASN_NULL:
            return ['value' => '', 'value_type' => 'NULL'];
        case ASN_OID:
            return ['value' => decode_oid($data), 'value_type' => 'OID'];
        case ASN_IPADDR:
            return ['value' => decode_ipv4($data), 'value_type' => 'IpAddress'];
        case ASN_COUNTER32:
            return ['value' => (string) decode_unsigned($data), 'value_type' => 'Counter32'];
        case ASN_GAUGE32:
            return ['value' => (string) decode_unsigned($data), 'value_type' => 'Gauge32'];
        case ASN_TIMETICKS:
            return ['value' => (string) decode_unsigned($data), 'value_type' => 'TimeTicks'];
        case ASN_COUNTER64:
            return ['value' => (string) decode_unsigned($data), 'value_type' => 'Counter64'];
        default:
            return ['value' => '0x' . bin2hex($data), 'value_type' => sprintf('0x%02X', $tag)];
    }
}

function parse_varbinds(string $data): array
{
    $varbinds = [];
    foreach (ber_children($data) as $seq) {
        if ($seq['tag'] !== ASN_SEQUENCE) {
            continue;
        }
        $fields = ber_children($seq['value']);
        if (count($fields) < 2 || $fields[0]['tag'] !== ASN_OID) {
            continue;
        }
        $oid     = decode_oid($fields[0]['value']);
        $decoded = decode_varbind_value($fields[1]['tag'], $fields[1]['value']);
        $varbinds[] = [
            'oid'        => $oid,
            'value'      => $decoded['value'],
            'value_type' => $decoded['value_type'],
            'oid_name'   => null,
        ];
    }
    return $varbinds;
}

// ---------------------------------------------------------------------------
// SNMPv3 / USM support - RFC 3414 (USM), RFC 3826 (AES)
// ---------------------------------------------------------------------------

/** Map protocol name to PHP hash algorithm. */
function snmpv3_hash_algo(string $proto): string
{
    switch (strtolower($proto)) {
        case 'md5':                       return 'md5';
        case 'sha': case 'sha1':          return 'sha1';
        case 'sha224': case 'sha-224':    return 'sha224';
        case 'sha256': case 'sha-256':    return 'sha256';
        case 'sha384': case 'sha-384':    return 'sha384';
        case 'sha512': case 'sha-512':    return 'sha512';
        default:                          return 'sha1';
    }
}

/** HMAC truncation length in bytes per RFC 3414/7860. */
function snmpv3_hmac_trunclen(string $proto): int
{
    switch (strtolower($proto)) {
        case 'md5':                       return 12;
        case 'sha': case 'sha1':          return 12;
        case 'sha224': case 'sha-224':    return 16;
        case 'sha256': case 'sha-256':    return 24;
        case 'sha384': case 'sha-384':    return 32;
        case 'sha512': case 'sha-512':    return 48;
        default:                          return 12;
    }
}

/**
 * RFC 3414 §A.2.1 - Password-to-Key with engine-ID localisation.
 * Hashes exactly 1,048,576 bytes of cycling password, then localises
 * the result against the engine ID. Results are cached by (algo, engineID, password).
 */
function snmpv3_password_to_key(string $password, string $engineIdBin, string $hashAlgo): string
{
    static $cache = [];
    $ck = $hashAlgo . ':' . base64_encode($engineIdBin) . ':' . $password;
    if (isset($cache[$ck])) {
        return $cache[$ck];
    }
    if ($password === '') {
        $password = "\x00";
    }
    $plen = strlen($password);
    $ppos = 0;
    $ctx  = hash_init($hashAlgo);
    $done = 0;
    while ($done < 1048576) {
        $chunk = '';
        $need  = min(64, 1048576 - $done);
        while (strlen($chunk) < $need) {
            $avail = $plen - $ppos;
            $take  = min($avail, $need - strlen($chunk));
            $chunk .= substr($password, $ppos, $take);
            $ppos  = ($ppos + $take) % $plen;
        }
        hash_update($ctx, $chunk);
        $done += $need;
    }
    $Ku  = hash_final($ctx, true);
    $Kul = hash($hashAlgo, $Ku . $engineIdBin . $Ku, true);
    if (count($cache) > 512) {
        $cache = [];
    }
    return $cache[$ck] = $Kul;
}

/**
 * RFC 3414 §3.3.3 - Verify USM authentication.
 * Zeros the authParameters TLV in the raw packet, recomputes HMAC,
 * and compares the truncated result with the value from the message.
 */
function snmpv3_verify_auth(
    string $packet,
    string $authParamsBin,
    string $authPass,
    string $engineIdBin,
    string $authProto
): bool {
    $hashAlgo = snmpv3_hash_algo($authProto);
    $truncLen = snmpv3_hmac_trunclen($authProto);
    $authKey  = snmpv3_password_to_key($authPass, $engineIdBin, $hashAlgo);

    $pLen     = strlen($authParamsBin);
    $lenEnc   = $pLen < 128 ? chr($pLen) : ("\x81" . chr($pLen));
    $needle   = "\x04" . $lenEnc . $authParamsBin;
    $zeroed   = "\x04" . $lenEnc . str_repeat("\x00", $pLen);

    $off = strpos($packet, $needle);
    if ($off === false) {
        daemon_log('DEBUG', 'SNMPv3: authParams TLV not found in packet (cannot authenticate)');
        return false;
    }
    $modified = substr_replace($packet, $zeroed, $off, strlen($needle));
    $hmac     = hash_hmac($hashAlgo, $modified, $authKey, true);

    return hash_equals(substr($hmac, 0, $truncLen), $authParamsBin);
}

/**
 * Decrypt SNMPv3 USM scoped PDU ciphertext.
 * Supported ciphers: DES-CBC (RFC 3414), AES-128/192/256-CFB (RFC 3826 / draft-reeder).
 * Note: DES requires OpenSSL legacy provider on OpenSSL 3.0+.
 */
function snmpv3_decrypt_pdu(
    string $privProto,
    string $privPass,
    string $authProto,
    string $engineIdBin,
    int    $engineBoots,
    int    $engineTime,
    string $privParamsBin,
    string $ciphertext
): ?string {
    $hashAlgo = snmpv3_hash_algo($authProto);
    $privKey  = snmpv3_password_to_key($privPass, $engineIdBin, $hashAlgo);

    switch (strtolower($privProto)) {
        case 'des':
        case 'des-cbc':
            if (strlen($privKey) < 16 || strlen($privParamsBin) < 8) {
                return null;
            }
            $desKey = substr($privKey, 0, 8);
            $preIV  = substr($privKey, 8, 8);
            $iv     = $preIV ^ substr($privParamsBin, 0, 8);
            $plain  = @openssl_decrypt($ciphertext, 'des-cbc', $desKey,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING, $iv);
            return $plain !== false ? $plain : null;

        case 'aes':
        case 'aes128':
        case 'aes-128':
            if (strlen($privKey) < 16 || strlen($privParamsBin) < 8) {
                return null;
            }
            $aesKey = substr($privKey, 0, 16);
            // IV = engineBoots(4B BE) || engineTime(4B BE) || privParams(8B)
            $iv    = pack('NN', $engineBoots, $engineTime) . substr($privParamsBin, 0, 8);
            $plain = @openssl_decrypt($ciphertext, 'aes-128-cfb', $aesKey,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING, $iv);
            return $plain !== false ? $plain : null;

        case 'aes192':
        case 'aes-192':
            if (strlen($privKey) < 24 || strlen($privParamsBin) < 8) {
                return null;
            }
            $aesKey = substr($privKey, 0, 24);
            $iv    = pack('NN', $engineBoots, $engineTime) . substr($privParamsBin, 0, 8);
            $plain = @openssl_decrypt($ciphertext, 'aes-192-cfb', $aesKey,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING, $iv);
            return $plain !== false ? $plain : null;

        case 'aes256':
        case 'aes-256':
            if (strlen($privKey) < 32 || strlen($privParamsBin) < 8) {
                return null;
            }
            $aesKey = substr($privKey, 0, 32);
            $iv    = pack('NN', $engineBoots, $engineTime) . substr($privParamsBin, 0, 8);
            $plain = @openssl_decrypt($ciphertext, 'aes-256-cfb', $aesKey,
                OPENSSL_RAW_DATA | OPENSSL_NO_PADDING, $iv);
            return $plain !== false ? $plain : null;

        default:
            daemon_log('WARNING', 'SNMPv3: unsupported privacy protocol: ' . $privProto);
            return null;
    }
}

/**
 * Parse a raw SNMPv3 message, perform USM auth/decrypt, and return
 * a normalised trap array (same shape as parse_snmp_trap).
 */
function parse_snmpv3_message(string $packet, string $sourceIp, array $v3users): ?array
{
    try {
        $pos   = 0;
        $outer = ber_read_tlv($packet, $pos);
        if (!$outer || $outer['tag'] !== ASN_SEQUENCE) {
            return null;
        }
        $ch = ber_children($outer['value']);
        if (count($ch) < 4) {
            return null;
        }

        // version = 3
        if ($ch[0]['tag'] !== ASN_INTEGER || decode_integer($ch[0]['value']) !== 3) {
            return null;
        }

        // msgGlobalData
        if ($ch[1]['tag'] !== ASN_SEQUENCE) {
            return null;
        }
        $gf = ber_children($ch[1]['value']);
        if (count($gf) < 4) {
            return null;
        }
        $flagByte = strlen($gf[2]['value']) > 0 ? ord($gf[2]['value'][0]) : 0;
        $authFlag = ($flagByte & 0x01) !== 0;
        $privFlag = ($flagByte & 0x02) !== 0;
        // Only USM (msgSecurityModel = 3) is supported
        if (decode_integer($gf[3]['value']) !== 3) {
            daemon_log('DEBUG', 'SNMPv3: non-USM security model from ' . $sourceIp . ' - skipped');
            return null;
        }

        // msgSecurityParameters - OCTET STRING wrapping BER-encoded USMSecurityParameters
        if ($ch[2]['tag'] !== ASN_OCTETSTR) {
            return null;
        }
        $spPos = 0;
        $spSeq = ber_read_tlv($ch[2]['value'], $spPos);
        if (!$spSeq || $spSeq['tag'] !== ASN_SEQUENCE) {
            return null;
        }
        $sf = ber_children($spSeq['value']);
        if (count($sf) < 6) {
            return null;
        }
        $engineIdBin   = $sf[0]['value'];
        $engineBoots   = decode_integer($sf[1]['value']);
        $engineTime    = decode_integer($sf[2]['value']);
        $userName      = $sf[3]['value'];
        $authParamsBin = $sf[4]['value'];
        $privParamsBin = $sf[5]['value'];

        // Find user; fall back to accept-any mode for unknown users if configured
        if (!isset($v3users[$userName])) {
            if (isset($v3users["\0accept_any"])) {
                if ($privFlag) {
                    // Cannot decrypt without credentials - drop encrypted traps from unknown users
                    daemon_log('DEBUG', "SNMPv3: dropping encrypted trap from unknown user '{$userName}' (accept_any cannot decrypt)");
                    return null;
                }
                daemon_log('DEBUG', "SNMPv3: accepting unknown user '{$userName}' from {$sourceIp} (accept_any mode)");
                $user     = ['auth_proto' => '', 'auth_pass' => '', 'priv_proto' => '', 'priv_pass' => ''];
                $authFlag = false; // cannot verify without credentials
            } else {
                daemon_log('DEBUG', "SNMPv3: unknown user '{$userName}' from {$sourceIp}");
                return null;
            }
        } else {
            $user = $v3users[$userName];
        }

        // Authenticate
        if ($authFlag) {
            if (empty($user['auth_proto']) || empty($user['auth_pass'])) {
                daemon_log('DEBUG', "SNMPv3: auth required but no credentials configured for '{$userName}'");
                return null;
            }
            if (!snmpv3_verify_auth($packet, $authParamsBin,
                                     $user['auth_pass'], $engineIdBin, $user['auth_proto'])) {
                daemon_log('WARNING', "SNMPv3: authentication failed for user '{$userName}' from {$sourceIp}");
                return null;
            }
        }

        // Decrypt scoped PDU (or use as-is for noPriv)
        if ($privFlag) {
            if ($ch[3]['tag'] !== ASN_OCTETSTR) {
                return null;
            }
            if (empty($user['priv_proto']) || empty($user['priv_pass'])) {
                daemon_log('DEBUG', "SNMPv3: privacy required but not configured for '{$userName}'");
                return null;
            }
            $plain = snmpv3_decrypt_pdu(
                $user['priv_proto'], $user['priv_pass'],
                $user['auth_proto'] ?: 'sha', $engineIdBin,
                $engineBoots, $engineTime,
                $privParamsBin, $ch[3]['value']
            );
            if ($plain === null) {
                daemon_log('WARNING', "SNMPv3: decryption failed for user '{$userName}' from {$sourceIp}");
                return null;
            }
            $pduPos   = 0;
            $scopeSeq = ber_read_tlv($plain, $pduPos);
        } else {
            if ($ch[3]['tag'] !== ASN_SEQUENCE) {
                return null;
            }
            $scopeSeq = $ch[3];
        }

        if (!$scopeSeq || $scopeSeq['tag'] !== ASN_SEQUENCE) {
            return null;
        }

        // ScopedPdu: contextEngineID (0), contextName (1), PDU (2)
        $sf2 = ber_children($scopeSeq['value']);
        if (count($sf2) < 3) {
            return null;
        }
        $pduTlv = $sf2[2];

        $now = gmdate('Y-m-d H:i:s.') . sprintf('%03d', (int)(microtime(true) * 1000) % 1000);

        // SNMPv2-style Trap-PDU (0xA7) or InformRequest (0xA6)
        if ($pduTlv['tag'] === PDU_TRAP_V2 || $pduTlv['tag'] === 0xA6) {
            $pduFields = ber_children($pduTlv['value']);
            if (count($pduFields) < 4) {
                return null;
            }
            $varbinds         = parse_varbinds($pduFields[3]['value']);
            $trapOid          = '';
            $filteredVarbinds = [];
            foreach ($varbinds as $vb) {
                if ($vb['oid'] === '1.3.6.1.2.1.1.3.0') {
                    continue; // sysUpTime
                }
                if ($vb['oid'] === '1.3.6.1.6.3.1.1.4.1.0') {
                    $trapOid = $vb['value'];
                    continue;
                }
                $filteredVarbinds[] = $vb;
            }
            return [
                'received_at'    => $now,
                'host_address'   => $sourceIp,
                'community'      => $userName,   // no community in SNMPv3; use username
                'snmp_version'   => 3,
                'trap_oid'       => $trapOid ?: 'unknown',
                'enterprise_oid' => null,
                'generic_trap'   => null,
                'specific_trap'  => null,
                'severity'       => 'info',
                'varbinds'       => $filteredVarbinds,
            ];
        }

        daemon_log('DEBUG', 'SNMPv3: unexpected PDU type 0x' . dechex($pduTlv['tag']) . ' from ' . $sourceIp);
        return null;

    } catch (\Throwable $e) {
        daemon_log('DEBUG', 'SNMPv3 parse error from ' . $sourceIp . ': ' . $e->getMessage());
        return null;
    }
}

/**
 * Parse a raw UDP payload as an SNMP trap packet.
 * Returns a normalised trap array or null if the packet is not a recognisable trap.
 */
function parse_snmp_trap(string $packet, string $sourceIp, array $v3users = []): ?array
{
    if (strlen($packet) < 4) {
        return null;
    }
    try {
        $pos   = 0;
        $outer = ber_read_tlv($packet, $pos);
        if ($outer === null || $outer['tag'] !== ASN_SEQUENCE) {
            return null;
        }

        $children = ber_children($outer['value']);
        if (count($children) < 3) {
            return null;
        }

        // version: INTEGER  (0=v1, 1=v2c, 3=v3)
        if ($children[0]['tag'] !== ASN_INTEGER) {
            return null;
        }
        $version = decode_integer($children[0]['value']);

        // Route SNMPv3 to the USM parser
        if ($version === 3) {
            if (!empty($v3users)) {
                return parse_snmpv3_message($packet, $sourceIp, $v3users);
            }
            daemon_log('DEBUG', "SNMPv3 trap from {$sourceIp} ignored (no [snmpv3] users configured)");
            return null;
        }

        // community: OctetString
        if ($children[1]['tag'] !== ASN_OCTETSTR) {
            return null;
        }
        $community = $children[1]['value'];

        $pdu = $children[2];
        $now = gmdate('Y-m-d H:i:s.') . sprintf('%03d', (int)(microtime(true) * 1000) % 1000);

        // ---- SNMPv1 Trap-PDU ------------------------------------------------
        if ($version === 0 && $pdu['tag'] === PDU_TRAP_V1) {
            $pduFields = ber_children($pdu['value']);
            if (count($pduFields) < 6) {
                return null;
            }
            $enterprise   = decode_oid($pduFields[0]['value']);
            $genericTrap  = decode_integer($pduFields[2]['value']);
            $specificTrap = decode_integer($pduFields[3]['value']);
            $varbinds     = parse_varbinds($pduFields[5]['value']);

            // Build trap OID: enterprise-specific (generic=6) → enterprise.0.specific
            if ($genericTrap === 6) {
                $trapOid = $enterprise . '.0.' . $specificTrap;
            } else {
                $genericMap = [
                    0 => '1.3.6.1.6.3.1.1.5.1',  // coldStart
                    1 => '1.3.6.1.6.3.1.1.5.2',  // warmStart
                    2 => '1.3.6.1.6.3.1.1.5.3',  // linkDown
                    3 => '1.3.6.1.6.3.1.1.5.4',  // linkUp
                    4 => '1.3.6.1.6.3.1.1.5.5',  // authenticationFailure
                    5 => '1.3.6.1.6.3.1.1.5.6',  // egpNeighborLoss
                ];
                $trapOid = $genericMap[$genericTrap] ?? ($enterprise . '.0.' . $genericTrap);
            }

            return [
                'received_at'    => $now,
                'host_address'   => $sourceIp,
                'community'      => $community,
                'snmp_version'   => 1,
                'trap_oid'       => $trapOid,
                'enterprise_oid' => $enterprise,
                'generic_trap'   => $genericTrap,
                'specific_trap'  => $specificTrap,
                'severity'       => 'info',
                'varbinds'       => $varbinds,
            ];
        }

        // ---- SNMPv2c Trap-PDU -----------------------------------------------
        if ($version === 1 && $pdu['tag'] === PDU_TRAP_V2) {
            $pduFields = ber_children($pdu['value']);
            // pduFields[0]=requestId, [1]=errorStatus, [2]=errorIndex, [3]=varbindList
            if (count($pduFields) < 4) {
                return null;
            }
            $varbinds = parse_varbinds($pduFields[3]['value']);

            $trapOid          = '';
            $filteredVarbinds = [];
            foreach ($varbinds as $vb) {
                if ($vb['oid'] === '1.3.6.1.2.1.1.3.0') {
                    continue;  // sysUpTime.0 - skip
                }
                if ($vb['oid'] === '1.3.6.1.6.3.1.1.4.1.0') {
                    $trapOid = $vb['value'];  // snmpTrapOID.0 value = the trap OID
                    continue;
                }
                $filteredVarbinds[] = $vb;
            }

            return [
                'received_at'    => $now,
                'host_address'   => $sourceIp,
                'community'      => $community,
                'snmp_version'   => 2,
                'trap_oid'       => $trapOid ?: 'unknown',
                'enterprise_oid' => null,
                'generic_trap'   => null,
                'specific_trap'  => null,
                'severity'       => 'info',
                'varbinds'       => $filteredVarbinds,
            ];
        }

        return null;  // Not a trap PDU we handle

    } catch (\Throwable $e) {
        return null;
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
$DEFAULTS = [
    'daemon' => [
        'listen_address'        => '0.0.0.0',
        'listen_port'           => '162',
        'pid_file'              => '/var/run/snmptraps-daemon.pid',
        'log_file'              => '/var/log/icingaweb2/snmptraps-daemon.log',
        'log_level'             => 'INFO',
        'user'                  => 'icinga',
        'group'                 => 'icinga',
        'filter_reload_interval'=> '10',
        'resolve_hostnames'     => '0',
        'dedup_enabled'         => '1',
    ],
    'database' => [
        'type'     => 'mysql',
        'host'     => 'localhost',
        'port'     => '3306',
        'dbname'   => 'icingaweb2',
        'username' => 'icingaweb2',
        'password' => '',
        'socket'   => '',
        'charset'  => 'utf8mb4',
    ],
    // SNMPv3 users - format:  username = authproto:authpassword:privproto:privpassword
    //                      or: username = authproto:authpassword   (authNoPriv)
    //                      or: username = noauth                   (noAuthNoPriv)
    // Auth protocols:  md5, sha (sha1), sha256, sha384, sha512
    // Priv protocols:  des, aes (aes128), aes192, aes256
    'snmpv3' => [],
    'housekeeping' => [
        'retention_days'              => '90',
        'retention_acknowledged_days' => '30',
        'auto_ack_hours'              => '0',
    ],
    // Trap spool: decouples UDP receive from DB writes for high-volume environments.
    // type = none  - direct write (default)
    // type = file  - atomic JSON files under <dir>/incoming/
    // type = redis - LPUSH/RPOP via a dedicated Redis instance
    // fallback = file - when type=redis, write to file spool if Redis is unreachable
    'spool' => [
        'type'     => 'none',
        'dir'      => '/var/spool/icingatrap',
        'fallback' => 'none',
    ],
    // Redis connection (used when spool.type = redis)
    'redis' => [
        'host'     => '127.0.0.1',
        'port'     => '6381',
        'password' => '',
        'list_key' => 'snmptraps:incoming',
        'db'       => '0',
    ],
];

function load_config(string $path): array
{
    global $DEFAULTS;
    $cfg = $DEFAULTS;
    if (!is_readable($path)) {
        return $cfg;
    }
    $ini = parse_ini_file($path, true, INI_SCANNER_RAW);
    if ($ini === false) {
        return $cfg;
    }
    foreach ($ini as $section => $values) {
        foreach ($values as $k => $v) {
            $cfg[$section][$k] = $v;
        }
    }

    // Also merge settings from the web-UI-managed config.ini (same directory).
    // config.ini values override daemon.conf so the UI always wins.
    $moduleConfig = $path !== '' ? dirname($path) . '/config.ini' : '';
    if ($moduleConfig !== '' && is_readable($moduleConfig)) {
        $modIni = parse_ini_file($moduleConfig, true, INI_SCANNER_RAW);
        if ($modIni !== false) {
            // Daemon, database, and housekeeping settings managed via the web UI
            foreach ($modIni['database'] ?? [] as $k => $v) {
                $cfg['database'][(string)$k] = (string)$v;
            }
            foreach ($modIni['daemon'] ?? [] as $k => $v) {
                $cfg['daemon'][(string)$k] = (string)$v;
            }
            foreach ($modIni['housekeeping'] ?? [] as $k => $v) {
                $cfg['housekeeping'][(string)$k] = (string)$v;
            }
            foreach ($modIni['spool'] ?? [] as $k => $v) {
                $cfg['spool'][(string)$k] = (string)$v;
            }
            foreach ($modIni['redis'] ?? [] as $k => $v) {
                $cfg['redis'][(string)$k] = (string)$v;
            }
            foreach ($modIni['icinga2api'] ?? [] as $k => $v) {
                $cfg['icinga2api'][(string)$k] = (string)$v;
            }
            foreach ($modIni['notifications'] ?? [] as $k => $v) {
                $cfg['notifications'][(string)$k] = (string)$v;
            }
            // SNMPv3 users
            foreach ($modIni['snmpv3_users'] ?? [] as $username => $spec) {
                $cfg['snmpv3'][(string)$username] = (string)$spec;
            }
            if (!empty($modIni['snmpv3']['accept_any']) && $modIni['snmpv3']['accept_any'] !== '0') {
                $cfg['snmpv3']["\0accept_any"] = '1';
            }
        }
    }

    return $cfg;
}

/**
 * Parse [snmpv3] config section into a username-keyed array.
 * Each entry: ['auth_proto'=>..., 'auth_pass'=>..., 'priv_proto'=>..., 'priv_pass'=>...]
 */
function parse_v3users(array $cfg): array
{
    $users = [];
    foreach ($cfg['snmpv3'] ?? [] as $username => $spec) {
        $username = (string)$username;
        // Reserved internal marker set by load_config when accept_any is enabled
        if ($username === "\0accept_any") {
            $users["\0accept_any"] = true;
            continue;
        }
        $spec = trim((string)$spec);
        if (strtolower($spec) === 'noauth') {
            $users[$username] = ['auth_proto' => '', 'auth_pass' => '', 'priv_proto' => '', 'priv_pass' => ''];
            continue;
        }
        $parts = array_map('trim', explode(':', $spec, 4));
        $users[$username] = [
            'auth_proto' => strtolower($parts[0] ?? ''),
            'auth_pass'  => $parts[1] ?? '',
            'priv_proto' => strtolower($parts[2] ?? ''),
            'priv_pass'  => $parts[3] ?? '',
        ];
    }
    return $users;
}

// ---------------------------------------------------------------------------
// Host pattern matching (used by auto-expiry housekeeping)
// ---------------------------------------------------------------------------
function ip_in_cidr(string $ip, string $cidr): bool
{
    if (strpos($ip, ':') !== false) {
        return false; // IPv6 CIDR not supported
    }
    $parts = explode('/', $cidr, 2);
    if (count($parts) !== 2) {
        return false;
    }
    $ipLong  = ip2long($ip);
    $netLong = ip2long($parts[0]);
    $bits    = (int)$parts[1];
    if ($ipLong === false || $netLong === false || $bits < 0 || $bits > 32) {
        return false;
    }
    if ($bits === 0) {
        return true;
    }
    $mask = -1 << (32 - $bits);
    return ($ipLong & $mask) === ($netLong & $mask);
}

function host_matches_pattern(string $host, string $pattern): bool
{
    $pattern = trim($pattern);
    if ($pattern === '' || $pattern === '*') {
        return true;
    }
    if (strpos($pattern, '/') !== false) {
        return ip_in_cidr($host, $pattern);
    }
    if (strpos($pattern, '*') !== false) {
        $regex = '/^' . str_replace('\*', '.*', preg_quote($pattern, '/')) . '$/i';
        return (bool)preg_match($regex, $host);
    }
    return strcasecmp($host, $pattern) === 0;
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------
$logLevel  = 'INFO';
$logFh     = null;
$logForeground = false;

function daemon_log(string $level, string $msg): void
{
    global $logLevel, $logFh, $logForeground;
    $levels = ['DEBUG' => 0, 'INFO' => 1, 'WARNING' => 2, 'ERROR' => 3, 'CRITICAL' => 4];
    if (($levels[$level] ?? 1) < ($levels[$logLevel] ?? 1)) {
        return;
    }
    $line = date('Y-m-d H:i:s') . " {$level} {$msg}" . PHP_EOL;
    if ($logForeground) {
        echo $line;
    } elseif ($logFh) {
        fwrite($logFh, $line);
        fflush($logFh);
    }
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------
class DaemonDB
{
    private array $cfg;
    private ?\PDO $pdo = null;

    public function __construct(array $cfg)
    {
        $this->cfg = $cfg;
    }

    public function getType(): string
    {
        return strtolower($this->cfg['type'] ?? 'mysql');
    }

    public function connection(): \PDO
    {
        if ($this->pdo !== null) {
            try {
                $this->pdo->query('SELECT 1');
                return $this->pdo;
            } catch (\PDOException $e) {
                $this->pdo = null;
            }
        }
        return $this->pdo = $this->connect();
    }

    private function connect(): \PDO
    {
        $type   = $this->getType();
        $host   = $this->cfg['host']     ?? 'localhost';
        $port   = (int)($this->cfg['port']   ?? 3306);
        $dbname = $this->cfg['dbname']   ?? 'icingaweb2';
        $user   = $this->cfg['username'] ?? '';
        $pass   = $this->cfg['password'] ?? '';
        $socket = $this->cfg['socket']   ?? '';

        if (in_array($type, ['mysql', 'mariadb'], true)) {
            if ($socket !== '') {
                $dsn = "mysql:unix_socket={$socket};dbname={$dbname};charset=utf8mb4";
            } else {
                $dsn = "mysql:host={$host};port={$port};dbname={$dbname};charset=utf8mb4";
            }
        } else {
            $dsn = "pgsql:host={$host};port={$port};dbname={$dbname}";
        }

        return new \PDO($dsn, $user, $pass, [
            \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
        ]);
    }

    public function fetchAll(string $sql, array $params = []): array
    {
        $stmt = $this->connection()->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetchAll();
    }

    public function execute(string $sql, array $params = []): \PDOStatement
    {
        $stmt = $this->connection()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    public function lastInsertId(): int
    {
        $type = $this->getType();
        $pdo  = $this->connection();
        if (in_array($type, ['mysql', 'mariadb'], true)) {
            return (int) $pdo->lastInsertId();
        }
        return (int) $pdo->query('SELECT lastval()')->fetchColumn();
    }
}

// ---------------------------------------------------------------------------
// Filter engine
// ---------------------------------------------------------------------------
class DaemonFilterEngine
{
    private array $rules      = [];
    private float $lastReload = 0.0;
    private DaemonDB $db;

    public function __construct(DaemonDB $db)
    {
        $this->db = $db;
    }

    public function reload(): void
    {
        try {
            try {
                $rows = $this->db->fetchAll(
                    'SELECT name, action, action_param, conditions, match_mode '
                    . 'FROM snmptrap_filter WHERE enabled = 1 ORDER BY priority ASC, id ASC'
                );
            } catch (\Throwable $_) {
                // match_mode column not yet migrated - fall back
                $rows = $this->db->fetchAll(
                    'SELECT name, action, action_param, conditions '
                    . 'FROM snmptrap_filter WHERE enabled = 1 ORDER BY priority ASC, id ASC'
                );
            }
            $rules = [];
            foreach ($rows as $row) {
                $conds = $row['conditions'];
                if (is_string($conds)) {
                    $conds = json_decode($conds, true) ?? [];
                }
                $rules[] = [
                    'name'         => $row['name'],
                    'action'       => $row['action'],
                    'action_param' => $row['action_param'],
                    'match_mode'   => $row['match_mode'] ?? 'all',
                    'conditions'   => $conds,
                ];
            }
            $this->rules      = $rules;
            $this->lastReload = microtime(true);
            daemon_log('DEBUG', 'Filter rules reloaded: ' . count($rules) . ' rules');
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Filter reload failed: ' . $e->getMessage());
        }
    }

    public function reloadIfStale(int $interval = 10): void
    {
        if (microtime(true) - $this->lastReload > $interval) {
            $this->reload();
        }
    }

    public function apply(array $trap): ?array
    {
        $severitySet = false; // first set_severity match wins; subsequent set_severity rules are skipped
        foreach ($this->rules as $rule) {
            $conditions = $rule['conditions'] ?? [];
            if (empty($conditions)) {
                continue;
            }
            $isOr = ($rule['match_mode'] ?? 'all') === 'any';
            $matched = false;
            foreach ($conditions as $cond) {
                $condMatch = $this->matchCondition($cond, $trap);
                if ($isOr  &&  $condMatch) { $matched = true;  break; }
                if (!$isOr && !$condMatch) { $matched = false; break; }
                if (!$isOr) $matched = true;
            }
            if (!$matched) {
                continue;
            }
            $action = $rule['action'];
            $param  = $rule['action_param'] ?? null;
            daemon_log('DEBUG', 'Rule "' . $rule['name'] . '" matched trap from '
                . ($trap['host_address'] ?? '?') . ' (action=' . $action . ')');
            if ($action === 'drop') {
                return null;
            }
            if ($action === 'accept') {
                return $trap;
            }
            if ($action === 'merge') {
                // Store merge strategy in trap; default is 'resolved' (prefer named OID)
                $trap['__filter_merge'] = ($param !== null && $param !== '') ? $param : 'resolved';
            }
            if ($action === 'set_severity' && $param && !$severitySet) {
                $trap['severity'] = $param;
                $severitySet = true;
            }
            if ($action === 'add_tag' && $param) {
                $trap['tags'][] = $param;
            }
        }
        return $trap;
    }

    private function matchCondition(array $cond, array $trap): bool
    {
        $field    = $cond['field']    ?? '';
        $op       = $cond['operator'] ?? 'eq';
        $expected = (string)($cond['value'] ?? '');

        if ($field === 'varbind_oid') {
            $values = array_column($trap['varbinds'] ?? [], 'oid');
        } elseif ($field === 'varbind_value') {
            $values = array_column($trap['varbinds'] ?? [], 'value');
        } elseif ($field === 'snmpv3_user') {
            $values = [(string)($trap['community'] ?? '')];
        } elseif ($field === 'received_hour') {
            // Hour of day (0-23) extracted from received_at - useful for maintenance windows
            $ts = strtotime((string)($trap['received_at'] ?? 'now'));
            $values = [(string)(int)date('G', $ts !== false ? $ts : time())];
        } elseif ($field === 'received_weekday') {
            // Day of week: 0=Sunday ... 6=Saturday
            $ts = strtotime((string)($trap['received_at'] ?? 'now'));
            $values = [(string)(int)date('w', $ts !== false ? $ts : time())];
        } elseif ($field === 'received_within') {
            // Matches when an existing unacknowledged trap from the same host was received
            // within the last N seconds (value = N). Use operator "eq" value "1" to assert match.
            // Designed for use with action "merge" to replicate auto-merge via filter rules.
            $seconds     = max(1, (int)$expected);
            $windowStart = date('Y-m-d H:i:s', time() - $seconds);
            $found       = false;
            try {
                $pdo = $this->db->connection();
                $st  = $pdo->prepare(
                    'SELECT 1 FROM snmptrap'
                    . ' WHERE host_address = ? AND acknowledged = 0'
                    . ' AND COALESCE(last_seen_at, received_at) >= ?'
                    . ' LIMIT 1'
                );
                $st->execute([$trap['host_address'] ?? '', $windowStart]);
                $found = (bool)$st->fetchColumn();
            } catch (\Throwable $_) {}
            return $found;
        } else {
            $values = [(string)($trap[$field] ?? '')];
        }

        foreach ($values as $actual) {
            if ($this->test($op, (string)$actual, $expected)) {
                return true;
            }
        }
        return false;
    }

    private function test(string $op, string $actual, string $expected): bool
    {
        switch ($op) {
            case 'eq':         return $actual === $expected;
            case 'ne':         return $actual !== $expected;
            case 'contains':   return stripos($actual, $expected) !== false;
            case 'startswith': return strncasecmp($actual, $expected, strlen($expected)) === 0;
            case 'endswith':   return strcasecmp(substr($actual, -strlen($expected)), $expected) === 0;
            case 'regex':
                if ($expected === '') {
                    return true;
                }
                $result = @preg_match('/' . $expected . '/i', $actual);
                return $result === 1;
            case 'lt':  return is_numeric($actual) && is_numeric($expected)
                            && (float)$actual < (float)$expected;
            case 'gt':  return is_numeric($actual) && is_numeric($expected)
                            && (float)$actual > (float)$expected;
            case 'lte': return is_numeric($actual) && is_numeric($expected)
                            && (float)$actual <= (float)$expected;
            case 'gte': return is_numeric($actual) && is_numeric($expected)
                            && (float)$actual >= (float)$expected;
            default:    return false;
        }
    }
}

// ---------------------------------------------------------------------------
// OID resolver
// ---------------------------------------------------------------------------
class DaemonOidResolver
{
    private array $overrides  = [];
    private array $oidMap     = [];
    private float $lastReload = 0.0;
    private DaemonDB $db;

    // Well-known standard SNMP OIDs resolved without MIB uploads.
    // These are merged into $oidMap on reload; DB entries take precedence.
    private const BUILTIN_OIDS = [
        // SNMPv2-MIB / RFC1213 - system group
        '1.3.6.1.2.1.1.1'  => 'sysDescr',
        '1.3.6.1.2.1.1.2'  => 'sysObjectID',
        '1.3.6.1.2.1.1.3'  => 'sysUpTime',
        '1.3.6.1.2.1.1.4'  => 'sysContact',
        '1.3.6.1.2.1.1.5'  => 'sysName',
        '1.3.6.1.2.1.1.6'  => 'sysLocation',
        '1.3.6.1.2.1.1.7'  => 'sysServices',
        // SNMPv2-MIB - trap infrastructure
        '1.3.6.1.6.3.1.1.4.1'  => 'snmpTrapOID',
        '1.3.6.1.6.3.1.1.4.3'  => 'snmpTrapEnterprise',
        '1.3.6.1.6.3.18.1.3'   => 'snmpTrapAddress',
        '1.3.6.1.6.3.18.1.4'   => 'snmpTrapCommunity',
        // SNMPv2-MIB - standard trap types
        '1.3.6.1.6.3.1.1.5.1'  => 'coldStart',
        '1.3.6.1.6.3.1.1.5.2'  => 'warmStart',
        '1.3.6.1.6.3.1.1.5.3'  => 'linkDown',
        '1.3.6.1.6.3.1.1.5.4'  => 'linkUp',
        '1.3.6.1.6.3.1.1.5.5'  => 'authenticationFailure',
        '1.3.6.1.6.3.1.1.5.6'  => 'egpNeighborLoss',
        // IF-MIB - ifTable
        '1.3.6.1.2.1.2.1'      => 'ifNumber',
        '1.3.6.1.2.1.2.2.1.1'  => 'ifIndex',
        '1.3.6.1.2.1.2.2.1.2'  => 'ifDescr',
        '1.3.6.1.2.1.2.2.1.3'  => 'ifType',
        '1.3.6.1.2.1.2.2.1.4'  => 'ifMtu',
        '1.3.6.1.2.1.2.2.1.5'  => 'ifSpeed',
        '1.3.6.1.2.1.2.2.1.6'  => 'ifPhysAddress',
        '1.3.6.1.2.1.2.2.1.7'  => 'ifAdminStatus',
        '1.3.6.1.2.1.2.2.1.8'  => 'ifOperStatus',
        '1.3.6.1.2.1.2.2.1.9'  => 'ifLastChange',
        '1.3.6.1.2.1.2.2.1.10' => 'ifInOctets',
        '1.3.6.1.2.1.2.2.1.16' => 'ifOutOctets',
        // IF-MIB - ifXTable (high-capacity)
        '1.3.6.1.2.1.31.1.1.1.1'  => 'ifName',
        '1.3.6.1.2.1.31.1.1.1.6'  => 'ifHCInOctets',
        '1.3.6.1.2.1.31.1.1.1.10' => 'ifHCOutOctets',
        '1.3.6.1.2.1.31.1.1.1.15' => 'ifHighSpeed',
        '1.3.6.1.2.1.31.1.1.1.18' => 'ifAlias',
        // IP-MIB
        '1.3.6.1.2.1.4.1'       => 'ipForwarding',
        '1.3.6.1.2.1.4.3'       => 'ipInReceives',
        '1.3.6.1.2.1.4.20.1.1'  => 'ipAdEntAddr',
        '1.3.6.1.2.1.4.20.1.3'  => 'ipAdEntNetMask',
        // HOST-RESOURCES-MIB (hrSystem, hrStorage, hrDevice)
        '1.3.6.1.2.1.25.1.1'      => 'hrSystemUptime',
        '1.3.6.1.2.1.25.1.6'      => 'hrSystemNumUsers',
        '1.3.6.1.2.1.25.1.7'      => 'hrSystemProcesses',
        '1.3.6.1.2.1.25.2.3.1.2'  => 'hrStorageDescr',
        '1.3.6.1.2.1.25.2.3.1.4'  => 'hrStorageAllocationUnits',
        '1.3.6.1.2.1.25.2.3.1.5'  => 'hrStorageSize',
        '1.3.6.1.2.1.25.2.3.1.6'  => 'hrStorageUsed',
        '1.3.6.1.2.1.25.3.2.1.2'  => 'hrDeviceDescr',
        '1.3.6.1.2.1.25.3.2.1.5'  => 'hrDeviceStatus',
        '1.3.6.1.2.1.25.3.3.1.2'  => 'hrProcessorLoad',
        // ENTITY-MIB
        '1.3.6.1.2.1.47.1.1.1.1.2'  => 'entPhysicalDescr',
        '1.3.6.1.2.1.47.1.1.1.1.5'  => 'entPhysicalClass',
        '1.3.6.1.2.1.47.1.1.1.1.7'  => 'entPhysicalName',
        '1.3.6.1.2.1.47.1.1.1.1.11' => 'entPhysicalSerialNum',
        '1.3.6.1.2.1.47.1.1.1.1.13' => 'entPhysicalModelName',
        '1.3.6.1.2.1.47.2.0.1'      => 'entConfigChange',
        // LLDP-MIB (IEEE 802.1AB - 1.0.8802.1.1.2)
        '1.0.8802.1.1.2.1.3.1'     => 'lldpLocChassisIdSubtype',
        '1.0.8802.1.1.2.1.3.2'     => 'lldpLocChassisId',
        '1.0.8802.1.1.2.1.3.3'     => 'lldpLocSysName',
        '1.0.8802.1.1.2.1.3.4'     => 'lldpLocSysDesc',
        '1.0.8802.1.1.2.1.4.1.1.4' => 'lldpRemChassisId',
        '1.0.8802.1.1.2.1.4.1.1.7' => 'lldpRemPortId',
        '1.0.8802.1.1.2.1.4.1.1.9' => 'lldpRemSysName',
        '1.0.8802.1.1.2.0.0.1'     => 'lldpRemTablesChange',
        // BGP4-MIB
        '1.3.6.1.2.1.15.3.1.2'  => 'bgpPeerState',
        '1.3.6.1.2.1.15.3.1.14' => 'bgpPeerLastError',
        '1.3.6.1.2.1.15.7'      => 'bgpEstablished',
        '1.3.6.1.2.1.15.8'      => 'bgpBackwardTransition',
        // OSPF-MIB
        '1.3.6.1.2.1.14.1.1'    => 'ospfRouterId',
        '1.3.6.1.2.1.14.16.2.1' => 'ospfIfStateChange',
        '1.3.6.1.2.1.14.16.2.2' => 'ospfVirtIfStateChange',
        '1.3.6.1.2.1.14.16.2.3' => 'ospfNbrStateChange',
        '1.3.6.1.2.1.14.16.2.8' => 'ospfIfAuthFailure',
        // NOTIFICATION-LOG-MIB
        '1.3.6.1.2.1.92.1.3.1.6' => 'nlmLogVariableOID',
        '1.3.6.1.2.1.92.1.3.1.7' => 'nlmLogVariableValueType',
        // UPS-MIB (RFC 1628)
        '1.3.6.1.2.1.33.1.6.3.1' => 'upsAlarmDescr',
        '1.3.6.1.2.1.33.2.1'     => 'upsBasicIdentModel',
        '1.3.6.1.2.1.33.2.2'     => 'upsBasicIdentAgentSoftwareVersion',
        // DISMAN-EVENT-MIB
        '1.3.6.1.2.1.88.2.0.1'  => 'mteTriggerFired',
        '1.3.6.1.2.1.88.2.0.2'  => 'mteTriggerRising',
        '1.3.6.1.2.1.88.2.0.3'  => 'mteTriggerFalling',
    ];

    private int $reloadInterval = 10;

    public function __construct(DaemonDB $db, int $reloadInterval = 10)
    {
        $this->db             = $db;
        $this->reloadInterval = $reloadInterval;
    }

    public function forceReload(): void
    {
        $this->lastReload = 0.0;
    }

    private function reloadIfStale(): void
    {
        if (microtime(true) - $this->lastReload < (float)$this->reloadInterval) {
            return;
        }
        try {
            $overrides = [];
            foreach ($this->db->fetchAll(
                'SELECT oid, display_name, severity, severity_rules, message_template,'
                . ' resolves_oid, resolve_varbind FROM snmptrap_oid_override'
            ) as $row) {
                if ($row['severity_rules'] !== null) {
                    $decoded = @json_decode((string)$row['severity_rules'], true);
                    $row['severity_rules'] = is_array($decoded) ? $decoded : null;
                }
                $overrides[$row['oid']] = $row;
            }
            // Builtins merged first so DB entries always take precedence
            $map = self::BUILTIN_OIDS;
            foreach ($this->db->fetchAll('SELECT oid, name FROM snmptrap_oid_map') as $row) {
                $map[$row['oid']] = $row['name'];
            }
            $this->overrides  = $overrides;
            $this->oidMap     = $map;
            $this->lastReload = microtime(true);
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'OID cache reload failed: ' . $e->getMessage());
        }
    }

    /** Returns [displayName, severityOverride|null, messageTemplate|null, severityRules|null] */
    public function resolve(string $oid): array
    {
        $this->reloadIfStale();
        foreach ([$oid, str_ends_with($oid, '.0') ? substr($oid, 0, -2) : null] as $lookup) {
            if ($lookup === null) continue;
            if (isset($this->overrides[$lookup])) {
                $e = $this->overrides[$lookup];
                return [
                    $e['display_name'],
                    $e['severity'] ?: null,
                    $e['message_template'] ?: null,
                    $e['severity_rules'] ?: null,
                ];
            }
            if (isset($this->oidMap[$lookup])) {
                return [$this->oidMap[$lookup], null, null, null];
            }
        }
        return [$oid, null, null, null];
    }

    /**
     * Returns ['resolves_oid' => string, 'resolve_varbind' => string|null] when this OID is
     * configured to auto-acknowledge a problem trap upon arrival, or null if not configured.
     */
    public function resolvesTrap(string $oid): ?array
    {
        $this->reloadIfStale();
        foreach ([$oid, str_ends_with($oid, '.0') ? substr($oid, 0, -2) : null] as $lookup) {
            if ($lookup === null) continue;
            if (isset($this->overrides[$lookup])) {
                $e = $this->overrides[$lookup];
                if (!empty($e['resolves_oid'])) {
                    return [
                        'resolves_oid'    => (string)$e['resolves_oid'],
                        'resolve_varbind' => $e['resolve_varbind'] ?: null,
                    ];
                }
                return null;
            }
        }
        return null;
    }

    public function getDb(): DaemonDB { return $this->db; }
}

// ---------------------------------------------------------------------------
// Trap writer
// ---------------------------------------------------------------------------
class DaemonTrapWriter
{
    private DaemonDB $db;
    private bool $dedupEnabled;
    private int $autoMergeWindow;

    public function __construct(DaemonDB $db, bool $dedupEnabled = true, int $autoMergeWindow = 0)
    {
        $this->db              = $db;
        $this->dedupEnabled    = $dedupEnabled;
        $this->autoMergeWindow = $autoMergeWindow;
    }

    public function db(): DaemonDB
    {
        return $this->db;
    }

    private static function _maxSeverity(string $a, string $b): string
    {
        static $rank = ['info' => 0, 'notice' => 1, 'warning' => 2, 'critical' => 3, 'alert' => 4, 'emergency' => 5];
        return ($rank[$b] ?? 0) > ($rank[$a] ?? 0) ? $b : $a;
    }

    /**
     * Returns [trap_name, trap_oid] from the incoming $trap if it has a better-resolved name
     * than the existing DB row, or null if no update needed.
     * "Better" means a non-empty symbolic name that is not the same as the raw OID string.
     */
    private function _betterName(array $trap, array $existingRow): ?array
    {
        $newName  = (string)($trap['trap_name'] ?? '');
        $newOid   = (string)($trap['trap_oid']  ?? '');
        $oldName  = (string)($existingRow['trap_name'] ?? '');
        $oldOid   = (string)($existingRow['trap_oid']  ?? '');

        $newIsResolved = ($newName !== '' && $newName !== $newOid);
        $oldIsResolved = ($oldName !== '' && $oldName !== $oldOid);

        if ($newIsResolved && !$oldIsResolved) {
            return [$newName, $newOid];
        }
        return null;
    }

    /**
     * Auto-acknowledge problem traps that are resolved by the given recovery trap.
     * resolveInfo: ['resolves_oid' => string, 'resolve_varbind' => string|null]
     * Returns count of traps acknowledged.
     */
    public function autoResolve(array $trap, array $resolveInfo): int
    {
        $resolvesOid    = $resolveInfo['resolves_oid'];
        $resolveVarbind = $resolveInfo['resolve_varbind'];
        $host           = $trap['host_address'] ?? '';
        $now            = date('Y-m-d H:i:s');

        try {
            $pdo = $this->db->connection();

            // Parse comma-separated varbind keys
            $vbKeys = $resolveVarbind
                ? array_values(array_filter(array_map('trim', explode(',', $resolveVarbind))))
                : [];

            if (!empty($vbKeys)) {
                // Find the value for each required varbind in the recovery trap
                $matchValues = [];
                foreach ($vbKeys as $vbKey) {
                    $found = null;
                    foreach ($trap['varbinds'] ?? [] as $vb) {
                        if ($vb['oid'] === $vbKey
                            || (isset($vb['oid_name']) && $vb['oid_name'] === $vbKey)) {
                            $found = (string)$vb['value'];
                            break;
                        }
                    }
                    if ($found === null) {
                        return 0; // Required varbind absent in recovery trap
                    }
                    $matchValues[$vbKey] = $found;
                }

                // Build query: base conditions + one EXISTS subquery per varbind (AND logic)
                $existsClauses = [];
                $params = [$host, $resolvesOid, $resolvesOid];
                foreach ($matchValues as $vbKey => $matchValue) {
                    $existsClauses[] = 'EXISTS (SELECT 1 FROM snmptrap_varbind v'
                        . ' WHERE v.trap_id = s.id'
                        . '   AND (v.oid = ? OR v.oid_name = ?)'
                        . '   AND v.value = ?)';
                    array_push($params, $vbKey, $vbKey, $matchValue);
                }

                $st = $pdo->prepare(
                    'SELECT s.id FROM snmptrap s'
                    . ' WHERE s.host_address = ?'
                    . '   AND (s.trap_oid = ? OR s.trap_name = ?)'
                    . '   AND s.acknowledged = 0'
                    . '   AND ' . implode(' AND ', $existsClauses)
                );
                $st->execute($params);
            } else {
                $st = $pdo->prepare(
                    'SELECT id FROM snmptrap'
                    . ' WHERE host_address = ?'
                    . '   AND (trap_oid = ? OR trap_name = ?)'
                    . '   AND acknowledged = 0'
                );
                $st->execute([$host, $resolvesOid, $resolvesOid]);
            }

            $ids = $st->fetchAll(\PDO::FETCH_COLUMN);
            if (empty($ids)) {
                return 0;
            }

            $placeholders = implode(',', array_fill(0, count($ids), '?'));
            $pdo->prepare(
                "UPDATE snmptrap SET acknowledged = 1, acknowledged_by = 'auto-resolve',"
                . " acknowledged_at = ? WHERE id IN ({$placeholders})"
            )->execute(array_merge([$now], $ids));

            return count($ids);
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Auto-resolve failed: ' . $e->getMessage());
            return 0;
        }
    }

    public function write(array $trap): ?int
    {
        try {
            $pdo  = $this->db->connection();
            $isPg = ($this->db->getType() === 'pgsql');
            $fp   = sha1(($trap['host_address'] ?? '') . '|' . ($trap['trap_oid'] ?? ''));
            $now  = $trap['received_at'];

            $pdo->beginTransaction();

            // Deduplication: bump existing unacknowledged trap with same host+OID fingerprint
            if ($this->dedupEnabled) {
                $existingRow = false;
                try {
                    $st = $pdo->prepare(
                        'SELECT id, severity FROM snmptrap WHERE fingerprint = ? AND acknowledged = 0 ORDER BY id DESC LIMIT 1'
                    );
                    $st->execute([$fp]);
                    $existingRow = $st->fetch(\PDO::FETCH_ASSOC);
                } catch (\Throwable $_) {}

                if ($existingRow) {
                    try {
                        $mergedSev = self::_maxSeverity(
                            (string)($existingRow['severity'] ?? 'info'),
                            $trap['severity'] ?? 'info'
                        );
                        $tName = (string)($trap['trap_name'] ?? '');
                        $tOid  = (string)($trap['trap_oid']  ?? '');
                        $dedupSql    = 'UPDATE snmptrap SET event_count = event_count + 1, last_seen_at = ?, severity = ?';
                        $dedupParams = [$now, $mergedSev];
                        if ($tName !== '' && $tName !== $tOid && !empty($trap['message'])) {
                            $dedupSql    .= ', message = ?';
                            $dedupParams[] = $trap['message'];
                        }
                        $dedupSql    .= ' WHERE id = ?';
                        $dedupParams[] = (int)$existingRow['id'];
                        $pdo->prepare($dedupSql)->execute($dedupParams);
                        $pdo->commit();
                        return (int)$existingRow['id'];
                    } catch (\Throwable $_) {}
                }
            }

            // Filter-rule merge: a filter rule with action=merge flagged this trap.
            // Strategy is stored in __filter_merge: 'resolved', 'first', or a specific OID string.
            if (!empty($trap['__filter_merge'])) {
                $strategy    = (string)$trap['__filter_merge'];
                $host        = $trap['host_address'] ?? '';
                $existingRow = null;
                try {
                    if ($strategy === 'first') {
                        // Oldest unacknowledged trap from same host
                        $st = $pdo->prepare(
                            'SELECT id, trap_oid, trap_name, severity FROM snmptrap'
                            . ' WHERE host_address = ? AND acknowledged = 0'
                            . ' ORDER BY received_at ASC, id ASC LIMIT 1'
                        );
                        $st->execute([$host]);
                    } elseif ($strategy !== 'resolved') {
                        // Specific OID - find most recent unacknowledged trap with that OID
                        $st = $pdo->prepare(
                            'SELECT id, trap_oid, trap_name, severity FROM snmptrap'
                            . ' WHERE host_address = ? AND trap_oid = ? AND acknowledged = 0'
                            . ' ORDER BY COALESCE(last_seen_at, received_at) DESC, id DESC LIMIT 1'
                        );
                        $st->execute([$host, $strategy]);
                    } else {
                        // 'resolved' (default): prefer trap with a symbolic name, fall back to any
                        $st = $pdo->prepare(
                            'SELECT id, trap_oid, trap_name, severity FROM snmptrap'
                            . ' WHERE host_address = ? AND acknowledged = 0'
                            . " AND trap_name IS NOT NULL AND trap_name != '' AND trap_name != trap_oid"
                            . ' ORDER BY COALESCE(last_seen_at, received_at) DESC, id DESC LIMIT 1'
                        );
                        $st->execute([$host]);
                        $existingRow = $st->fetch(\PDO::FETCH_ASSOC) ?: null;
                        // Fallback: any trap if none with a resolved name exists
                        if ($existingRow === null) {
                            $st = $pdo->prepare(
                                'SELECT id, trap_oid, trap_name, severity FROM snmptrap'
                                . ' WHERE host_address = ? AND acknowledged = 0'
                                . ' ORDER BY COALESCE(last_seen_at, received_at) DESC, id DESC LIMIT 1'
                            );
                            $st->execute([$host]);
                        }
                    }
                    if ($existingRow === null) {
                        $existingRow = $st->fetch(\PDO::FETCH_ASSOC) ?: null;
                    }
                } catch (\Throwable $_) {}

                if ($existingRow !== null) {
                    try {
                        $nameUpdate  = $this->_betterName($trap, $existingRow);
                        $mergedSev   = self::_maxSeverity((string)($existingRow['severity'] ?? 'info'), $trap['severity'] ?? 'info');
                        $tName = (string)($trap['trap_name'] ?? '');
                        $tOid  = (string)($trap['trap_oid']  ?? '');
                        $sql = 'UPDATE snmptrap SET event_count = event_count + 1, last_seen_at = ?, severity = ?';
                        $params = [$now, $mergedSev];
                        if ($nameUpdate !== null) { $sql .= ', trap_name = ?, trap_oid = ?'; $params[] = $nameUpdate[0]; $params[] = $nameUpdate[1]; }
                        if ($tName !== '' && $tName !== $tOid && !empty($trap['message'])) { $sql .= ', message = ?'; $params[] = $trap['message']; }
                        $sql .= ' WHERE id = ?';
                        $params[] = (int)$existingRow['id'];
                        $pdo->prepare($sql)->execute($params);
                        $pdo->commit();
                        return (int)$existingRow['id'];
                    } catch (\Throwable $_) {}
                }
                // No existing trap found - fall through to normal insert
            }

            // Auto-merge: fold trap into a recent one from the same host within the time window.
            // Matches any severity (devices often emit multiple OIDs for one event).
            // Uses COALESCE(last_seen_at, received_at) so recently-deduped traps stay in the window.
            if ($this->autoMergeWindow > 0) {
                $windowStart = date('Y-m-d H:i:s', strtotime($now) - $this->autoMergeWindow);
                $coalesce    = $isPg ? 'COALESCE(last_seen_at, received_at)' : 'COALESCE(last_seen_at, received_at)';
                $existingRow = null;
                try {
                    $st = $pdo->prepare(
                        "SELECT id, trap_oid, trap_name, severity FROM snmptrap"
                        . " WHERE host_address = ? AND acknowledged = 0"
                        . " AND {$coalesce} >= ?"
                        . ' ORDER BY id DESC LIMIT 1'
                    );
                    $st->execute([$trap['host_address'] ?? '', $windowStart]);
                    $existingRow = $st->fetch(\PDO::FETCH_ASSOC) ?: null;
                } catch (\Throwable $_) {}

                if ($existingRow !== null) {
                    try {
                        $nameUpdate = $this->_betterName($trap, $existingRow);
                        $mergedSev  = self::_maxSeverity((string)($existingRow['severity'] ?? 'info'), $trap['severity'] ?? 'info');
                        $tName = (string)($trap['trap_name'] ?? '');
                        $tOid  = (string)($trap['trap_oid']  ?? '');
                        $sql = 'UPDATE snmptrap SET event_count = event_count + 1, last_seen_at = ?, severity = ?';
                        $params = [$now, $mergedSev];
                        if ($nameUpdate !== null) { $sql .= ', trap_name = ?, trap_oid = ?'; $params[] = $nameUpdate[0]; $params[] = $nameUpdate[1]; }
                        if ($tName !== '' && $tName !== $tOid && !empty($trap['message'])) { $sql .= ', message = ?'; $params[] = $trap['message']; }
                        $sql .= ' WHERE id = ?';
                        $params[] = (int)$existingRow['id'];
                        $pdo->prepare($sql)->execute($params);
                        $pdo->commit();
                        return (int)$existingRow['id'];
                    } catch (\Throwable $_) {}
                }
            }

            // New trap - try with dedup columns, fall back to base columns if schema is old
            $trapId = null;
            try {
                $pdo->prepare(
                    'INSERT INTO snmptrap (received_at, host_address, host_name, community, snmp_version,'
                    . ' trap_oid, trap_name, enterprise_oid, generic_trap, specific_trap,'
                    . ' severity, message, fingerprint, event_count, last_seen_at)'
                    . ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)'
                )->execute([
                    $trap['received_at'], $trap['host_address'], $trap['host_name'] ?? null,
                    $trap['community'], (int)($trap['snmp_version'] ?? 2), $trap['trap_oid'],
                    $trap['trap_name'] ?? null, $trap['enterprise_oid'] ?? null,
                    isset($trap['generic_trap'])  ? (int)$trap['generic_trap']  : null,
                    isset($trap['specific_trap']) ? (int)$trap['specific_trap'] : null,
                    $trap['severity'] ?? 'info', $trap['message'] ?? null, $fp, $now,
                ]);
                $trapId = $isPg ? (int)$pdo->query('SELECT lastval()')->fetchColumn()
                                : (int)$pdo->lastInsertId();
            } catch (\Throwable $_) {
                // Schema migration not yet applied - insert without dedup columns
                $pdo->prepare(
                    'INSERT INTO snmptrap (received_at, host_address, host_name, community, snmp_version,'
                    . ' trap_oid, trap_name, enterprise_oid, generic_trap, specific_trap, severity, message)'
                    . ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?)'
                )->execute([
                    $trap['received_at'], $trap['host_address'], $trap['host_name'] ?? null,
                    $trap['community'], (int)($trap['snmp_version'] ?? 2), $trap['trap_oid'],
                    $trap['trap_name'] ?? null, $trap['enterprise_oid'] ?? null,
                    isset($trap['generic_trap'])  ? (int)$trap['generic_trap']  : null,
                    isset($trap['specific_trap']) ? (int)$trap['specific_trap'] : null,
                    $trap['severity'] ?? 'info', $trap['message'] ?? null,
                ]);
                $trapId = $isPg ? (int)$pdo->query('SELECT lastval()')->fetchColumn()
                                : (int)$pdo->lastInsertId();
            }

            foreach ($trap['varbinds'] ?? [] as $pos => $vb) {
                $pdo->prepare(
                    'INSERT INTO snmptrap_varbind (trap_id, position, oid, oid_name, value, value_type)'
                    . ' VALUES (?,?,?,?,?,?)'
                )->execute([
                    $trapId, (int)$pos, $vb['oid'] ?? '', $vb['oid_name'] ?? null,
                    $vb['value'] ?? null, $vb['value_type'] ?? null,
                ]);
            }

            foreach ($trap['tags'] ?? [] as $tag) {
                $tag = trim((string)$tag);
                if ($tag === '') continue;
                try {
                    $pdo->prepare(
                        $isPg
                            ? 'INSERT INTO snmptrap_tag (trap_id, tag) VALUES (?,?) ON CONFLICT DO NOTHING'
                            : 'INSERT IGNORE INTO snmptrap_tag (trap_id, tag) VALUES (?,?)'
                    )->execute([$trapId, $tag]);
                } catch (\Throwable $_) {}
            }

            $pdo->commit();
            return $trapId;
        } catch (\Throwable $e) {
            try { $pdo->rollBack(); } catch (\Throwable $_) {}
            daemon_log('ERROR', 'DB write failed: ' . $e->getMessage());
            return null;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Redis client (RESP protocol) - no extension required
// ---------------------------------------------------------------------------
class MinimalRedisClient
{
    private $sock = null;
    private string $host;
    private int    $port;
    private string $password;
    private int    $dbNum;

    public function __construct(string $host, int $port, string $password, int $db = 0)
    {
        $this->host     = $host;
        $this->port     = $port;
        $this->password = $password;
        $this->dbNum    = $db;
    }

    private function connect(): void
    {
        $this->sock = @fsockopen($this->host, $this->port, $errno, $errstr, 2.0);
        if (!$this->sock) {
            throw new \RuntimeException("Redis connect to {$this->host}:{$this->port} failed: {$errstr}");
        }
        stream_set_timeout($this->sock, 2);
        if ($this->password !== '') {
            $this->command(['AUTH', $this->password]);
        }
        if ($this->dbNum > 0) {
            $this->command(['SELECT', (string)$this->dbNum]);
        }
    }

    private function ensureConnected(): void
    {
        if (!$this->sock || feof($this->sock)) {
            $this->sock = null;
            $this->connect();
        }
    }

    private function command(array $parts): mixed
    {
        $this->ensureConnected();
        $cmd = '*' . count($parts) . "\r\n";
        foreach ($parts as $p) {
            $p    = (string)$p;
            $cmd .= '$' . strlen($p) . "\r\n" . $p . "\r\n";
        }
        if (!fwrite($this->sock, $cmd)) {
            $this->sock = null;
            throw new \RuntimeException('Redis write failed');
        }
        return $this->readReply();
    }

    private function readReply(): mixed
    {
        $line = fgets($this->sock, 4096);
        if ($line === false) {
            $this->sock = null;
            throw new \RuntimeException('Redis connection lost');
        }
        $type = $line[0];
        $data = rtrim(substr($line, 1), "\r\n");
        switch ($type) {
            case '+': return $data;
            case ':': return (int)$data;
            case '-': throw new \RuntimeException("Redis error: {$data}");
            case '$':
                $len = (int)$data;
                if ($len === -1) return null;
                $bulk = '';
                while (strlen($bulk) < $len + 2) {
                    $chunk = fread($this->sock, $len + 2 - strlen($bulk));
                    if ($chunk === false) {
                        $this->sock = null;
                        throw new \RuntimeException('Redis read failed');
                    }
                    $bulk .= $chunk;
                }
                return substr($bulk, 0, $len);
            case '*':
                $count = (int)$data;
                if ($count === -1) return null;
                $arr = [];
                for ($i = 0; $i < $count; $i++) {
                    $arr[] = $this->readReply();
                }
                return $arr;
        }
        throw new \RuntimeException("Unknown Redis reply type: {$type}");
    }

    public function lpush(string $key, string $value): int
    {
        return (int)$this->command(['LPUSH', $key, $value]);
    }

    public function rpop(string $key): ?string
    {
        return $this->command(['RPOP', $key]);
    }

    public function ping(): bool
    {
        try {
            return $this->command(['PING']) === 'PONG';
        } catch (\Throwable $e) {
            return false;
        }
    }
}

// ---------------------------------------------------------------------------
// Spool manager - file or Redis buffer for high-volume trap decoupling
// ---------------------------------------------------------------------------
class SpoolManager
{
    private string $type;
    private string $dir;
    private ?MinimalRedisClient $redis;
    private string $redisKey;
    private bool $fileFallback;   // when type=redis: write to file on Redis failure

    public function __construct(string $type, array $cfg)
    {
        $this->type         = $type;
        $this->dir          = rtrim($cfg['spool']['dir'] ?? '/var/spool/icingatrap', '/');
        $this->redisKey     = $cfg['redis']['list_key'] ?? 'snmptraps:incoming';
        $this->redis        = null;
        $this->fileFallback = ($cfg['spool']['fallback'] ?? 'none') === 'file';

        if ($type === 'file' || ($type === 'redis' && $this->fileFallback)) {
            $incoming = $this->dir . '/incoming';
            if (!is_dir($incoming)) {
                @mkdir($incoming, 0750, true);
            }
        }
        if ($type === 'redis') {
            try {
                $this->redis = new MinimalRedisClient(
                    $cfg['redis']['host']     ?? '127.0.0.1',
                    (int)($cfg['redis']['port']     ?? 6381),
                    $cfg['redis']['password'] ?? '',
                    (int)($cfg['redis']['db']       ?? 0)
                );
                if (!$this->redis->ping()) {
                    throw new \RuntimeException('Redis ping failed');
                }
            } catch (\Throwable $e) {
                if ($this->fileFallback) {
                    daemon_log('WARNING', 'Redis spool unavailable: ' . $e->getMessage() . ' - using file fallback');
                    $this->redis = null;
                    // keep type=redis so we retry Redis on each write (via spoolRedis fallback path)
                } else {
                    daemon_log('ERROR', 'Redis spool unavailable: ' . $e->getMessage() . ' - falling back to direct write');
                    $this->redis = null;
                    $this->type  = 'none';
                }
            }
        }
    }

    public function getType(): string { return $this->type; }

    public function spoolRaw(array $rawTrap): bool
    {
        if ($this->type === 'file') {
            $this->spoolFile($rawTrap);
            return true;
        } elseif ($this->type === 'redis') {
            return $this->spoolRedis($rawTrap);
        }
        return false;
    }

    public function drainBatch(int $max = 50): array
    {
        if ($this->type === 'file') {
            return $this->drainFile($max);
        }
        if ($this->type === 'redis') {
            $traps = [];
            // Drain file fallback first so buffered traps maintain rough order
            if ($this->fileFallback) {
                $traps = $this->drainFile(min($max, 20));
            }
            if ($this->redis !== null) {
                $traps = array_merge($traps, $this->drainRedis($max - count($traps)));
            }
            return $traps;
        }
        return [];
    }

    private function spoolFile(array $rawTrap): void
    {
        $ts   = microtime(true);
        $base = $this->dir . '/incoming/trap-' . sprintf('%.6f', $ts) . '-' . getmypid();
        $tmp  = $base . '.json.tmp';
        $dest = $base . '.json';
        error_clear_last();
        if (@file_put_contents($tmp, json_encode($rawTrap, JSON_UNESCAPED_UNICODE)) !== false) {
            @rename($tmp, $dest);
        } else {
            $err = error_get_last();
            daemon_log('WARNING', 'File spool write failed: ' . $dest
                . ' - ' . ($err['message'] ?? 'unknown error'));
        }
    }

    private function drainFile(int $max): array
    {
        $files = glob($this->dir . '/incoming/trap-*.json') ?: [];
        sort($files);
        $traps = [];
        foreach (array_slice($files, 0, $max) as $file) {
            $data = @file_get_contents($file);
            @unlink($file);
            if ($data === false) continue;
            $trap = @json_decode($data, true);
            if (is_array($trap)) $traps[] = $trap;
        }
        return $traps;
    }

    private function spoolRedis(array $rawTrap): bool
    {
        if ($this->redis !== null) {
            try {
                $this->redis->lpush($this->redisKey, json_encode($rawTrap, JSON_UNESCAPED_UNICODE));
                return true;
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Redis spool write failed: ' . $e->getMessage()
                    . ($this->fileFallback ? ' - writing to file fallback' : ' - falling back to direct write'));
                $this->redis = null;
            }
        }
        if ($this->fileFallback) {
            $this->spoolFile($rawTrap);
            return true;
        }
        return false;
    }

    private function drainRedis(int $max): array
    {
        $traps = [];
        for ($i = 0; $i < $max; $i++) {
            try {
                $data = $this->redis->rpop($this->redisKey);
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Redis spool read failed: ' . $e->getMessage());
                break;
            }
            if ($data === null) break;
            $trap = @json_decode($data, true);
            if (is_array($trap)) $traps[] = $trap;
        }
        return $traps;
    }
}

// ---------------------------------------------------------------------------
// Icinga2 passive check submission
// ---------------------------------------------------------------------------
class Icinga2PassiveApi
{
    private array  $cfg;
    private bool   $enabled;
    private array  $hostCache = [];

    public function __construct(array $cfg)
    {
        $this->cfg     = $cfg;
        $this->enabled = !empty($cfg['url']) && !empty($cfg['username']);
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    /**
     * Query Icinga2 API for the host object name that has $ip as host.address.
     * Returns the display name on success, null if not found or on error.
     * Results are cached in memory for the daemon lifetime.
     */
    public function discoverHostName(string $ip): ?string
    {
        if (array_key_exists($ip, $this->hostCache)) {
            return $this->hostCache[$ip];
        }
        $filter = 'host.address==' . json_encode($ip);
        $result = $this->_request('GET',
            '/v1/objects/hosts?filter=' . rawurlencode($filter) . '&attrs=name', null);
        if ($result !== null) {
            $data = @json_decode($result, true);
            if (isset($data['results'][0]['name'])) {
                $this->hostCache[$ip] = (string)$data['results'][0]['name'];
                return $this->hostCache[$ip];
            }
        }
        $this->hostCache[$ip] = null;
        return null;
    }

    /**
     * Submit a passive check result to Icinga2.
     * Returns true on HTTP 200, false otherwise.
     */
    public function submit(string $hostName, string $service, int $exitCode, string $output): bool
    {
        $filter = 'host.name==' . json_encode($hostName)
            . ' && service.name==' . json_encode($service);
        $body = [
            'type'          => 'Service',
            'filter'        => $filter,
            'exit_status'   => $exitCode,
            'plugin_output' => $output,
            'check_source'  => 'snmptraps-daemon',
        ];
        $result = $this->_request('POST', '/v1/actions/process-check-result', $body);
        if ($result === null) {
            return false;
        }
        $data = @json_decode($result, true);
        return isset($data['results'][0]['code']) && (int)$data['results'][0]['code'] === 200;
    }

    /**
     * Run the monitor-rule check logic and return [exitCode, outputText].
     * Output format is controlled by passive_output_mode:
     *   summary  — count-based one-liner (default)
     *   detailed — individual trap messages sorted by severity (like active check)
     *   last     — most recently received trap only
     */
    public function evalRule(array $rule, \PDO $pdo): array
    {
        static $sevOrder = [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7, 'unknown' => 8,
        ];
        static $sevLabel = [
            'debug' => 'OK', 'info' => 'OK', 'notice' => 'OK',
            'warning' => 'WARNING', 'error' => 'CRITICAL',
            'critical' => 'CRITICAL', 'alert' => 'CRITICAL', 'emergency' => 'CRITICAL',
            'unknown' => 'UNKNOWN',
        ];
        static $sevCode = [
            'debug' => 0, 'info' => 0, 'notice' => 0,
            'warning' => 1, 'error' => 2,
            'critical' => 2, 'alert' => 2, 'emergency' => 2,
            'unknown' => 3,
        ];

        $outputMode    = $rule['passive_output_mode'] ?? 'summary';
        $patterns      = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
        $trapOidFilter = $rule['trap_oid_filter'] ?: null;
        $minSeverity   = $rule['min_severity'] ?? 'info';
        $lookbackHours = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $ruleName      = $rule['name'];
        $maxShow       = max(1, (int)($rule['passive_max_lines'] ?? 10));

        $minSevNum = $sevOrder[$minSeverity] ?? 1;
        $since     = gmdate('Y-m-d H:i:s', time() - $lookbackHours * 3600);

        $orderBy = ($outputMode === 'last') ? ' ORDER BY received_at DESC' : '';
        $sql    = 'SELECT host_address, host_name, trap_oid, trap_name, severity, message, received_at'
                . ' FROM snmptrap WHERE received_at >= ?' . $orderBy;
        $params = [$since];
        if ($onlyUnacked) {
            $sql .= ($orderBy ? '' : '') . ' AND acknowledged = 0';
            // rebuild with correct clause order
            $sql = 'SELECT host_address, host_name, trap_oid, trap_name, severity, message, received_at'
                 . ' FROM snmptrap WHERE received_at >= ? AND acknowledged = 0' . $orderBy;
        }

        try {
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $allTraps = $stmt->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            return [3, "[UNKNOWN] DB error: " . $e->getMessage()];
        }

        $counts       = array_fill_keys(array_keys($sevOrder), 0);
        $matched      = 0;
        $matchedTraps = [];

        foreach ($allTraps as $trap) {
            $trapSevNum = $sevOrder[$trap['severity']] ?? 1;
            if ($trapSevNum < $minSevNum) {
                continue;
            }
            if ($trapOidFilter !== null
                && strncmp($trap['trap_oid'] ?? '', $trapOidFilter, strlen($trapOidFilter)) !== 0) {
                continue;
            }
            $hostAddr = $trap['host_address'] ?? '';
            $hostName = $trap['host_name']    ?? '';
            $match    = false;
            foreach ($patterns as $pat) {
                if (host_matches_pattern($hostAddr, $pat)
                    || ($hostName !== '' && host_matches_pattern($hostName, $pat))) {
                    $match = true;
                    break;
                }
            }
            if (!$match) {
                continue;
            }
            $matched++;
            $sev = $trap['severity'] ?? 'info';
            if (array_key_exists($sev, $counts)) {
                $counts[$sev]++;
            } else {
                $counts['unknown']++;
            }
            $matchedTraps[] = [
                'sev'    => $sev,
                'sevNum' => $trapSevNum,
                'name'   => $trap['trap_name'] ?? '',
                'msg'    => $trap['message']   ?? $trap['trap_name'] ?? '',
                'time'   => substr($trap['received_at'] ?? '', 0, 19),
                'host'   => $hostAddr,
            ];
        }

        $window    = "last {$lookbackHours}h" . ($onlyUnacked ? ', unacked' : '');
        $critCount = $counts['critical'] + $counts['alert'] + $counts['emergency'] + $counts['error'];
        $warnCount = $counts['warning'];
        $unknCount = $counts['unknown'];

        // Determine overall exit code
        if ($critCount > 0)      { $exitCode = 2; }
        elseif ($warnCount > 0)  { $exitCode = 1; }
        elseif ($unknCount > 0)  { $exitCode = 3; }
        else                     { $exitCode = 0; }

        // ---- last-trap-only mode ----
        if ($outputMode === 'last') {
            if (empty($matchedTraps)) {
                return [0, "[OK] No Traps found ({$window})"];
            }
            // already ordered by received_at DESC from the query
            $t   = $matchedTraps[0];
            $lbl = $sevLabel[$t['sev']] ?? 'UNKNOWN';
            return [$sevCode[$t['sev']] ?? 3,
                $this->_formatTrapLine($lbl, $t['msg'] ?: $t['name'], $t['time'])];
        }

        // ---- detailed mode ----
        if ($outputMode === 'detailed') {
            if (empty($matchedTraps)) {
                return [0, "[OK] No Traps found ({$window})"];
            }
            usort($matchedTraps, fn($a, $b) => $b['sevNum'] <=> $a['sevNum']);
            $lines = [];
            foreach (array_slice($matchedTraps, 0, $maxShow) as $t) {
                $lbl     = $sevLabel[$t['sev']] ?? 'UNKNOWN';
                $lines[] = $this->_formatTrapLine($lbl, $t['msg'] ?: $t['name'], $t['time']);
            }
            if (count($matchedTraps) > $maxShow) {
                $lines[] = '... and ' . (count($matchedTraps) - $maxShow) . ' more trap(s)';
            }
            return [$exitCode, implode("\n", $lines)];
        }

        // ---- summary mode (default) — no perfdata for passive ----
        if ($critCount > 0) {
            return [2, "[CRITICAL] \"{$ruleName}\": {$critCount} critical trap(s) ({$window})"];
        }
        if ($warnCount > 0) {
            return [1, "[WARNING] \"{$ruleName}\": {$warnCount} warning trap(s) ({$window})"];
        }
        if ($unknCount > 0) {
            return [3, "[UNKNOWN] \"{$ruleName}\": {$unknCount} unknown trap(s) ({$window})"];
        }
        if ($matched > 0) {
            return [0, "[OK] \"{$ruleName}\": {$matched} info trap(s) ({$window})"];
        }
        return [0, "[OK] No Traps found ({$window})"];
    }

    /**
     * Format one trap for plugin_output: [STATUS] first_msg_line (Received: ts)\ndetail_lines
     * Collapses double blank lines; puts (Received: ...) at end of first line.
     */
    private function _formatTrapLine(string $label, string $msg, string $ts): string
    {
        $msg   = rtrim(preg_replace('/[ \t]*\n[ \t]*\n[ \t]*/u', "\n", $msg ?: '(no message)'));
        $lines = explode("\n", $msg);
        $first = rtrim(array_shift($lines));
        $time  = $ts !== '' ? " (Received: {$ts})" : '';
        $out   = "[{$label}] {$first}{$time}";
        foreach ($lines as $l) {
            $l = rtrim($l);
            if ($l !== '') {
                $out .= "\n{$l}";
            }
        }
        return $out;
    }

    private function _request(string $method, string $path, ?array $body): ?string
    {
        $url      = rtrim($this->cfg['url'], '/') . $path;
        $user     = $this->cfg['username'] ?? '';
        $pass     = $this->cfg['password'] ?? '';
        $ssl      = (bool)(int)($this->cfg['verify_ssl'] ?? 0);
        $jsonBody = $body !== null ? json_encode($body) : null;

        $headers = [
            'Authorization: Basic ' . base64_encode("{$user}:{$pass}"),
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
                'timeout'       => 5,
            ],
            'ssl' => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        $result = @file_get_contents($url, false, $ctx);
        return $result !== false ? $result : null;
    }
}

// ---------------------------------------------------------------------------
// Icinga Notifications incident submission
// ---------------------------------------------------------------------------
class IcingaNotificationsApi
{
    private array  $cfg;
    private bool   $enabled;
    private bool   $isUnixSocket;
    private string $socketPath = '';

    public function __construct(array $cfg)
    {
        $this->cfg = $cfg;
        $url = $cfg['url'] ?? '';

        if (str_starts_with($url, 'unix://')) {
            // unix:///run/icinga-notifications/api.sock — OS-user auth, no password
            $this->isUnixSocket = true;
            $this->socketPath   = substr($url, 7); // strip "unix://"
            $this->enabled      = $this->socketPath !== '';
        } else {
            // http(s)://host:port — Basic Auth
            $this->isUnixSocket = false;
            $this->enabled      = $url !== '' && isset($cfg['username']) && $cfg['username'] !== '';
        }
    }

    public function isEnabled(): bool { return $this->enabled; }

    /**
     * Evaluate a notif-enabled rule and push the current state as an incident
     * to the Icinga Notifications daemon.
     *
     * @param array  $rule     Full snmptrap_monitor row
     * @param \PDO   $pdo
     * @return bool  true on HTTP 204
     */
    public function pushRule(array $rule, \PDO $pdo): bool
    {
        if (!$this->enabled) return false;

        $severityOrder = [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7,
            'unknown' => 8,
        ];

        $ruleName      = $rule['name'];
        $ruleId        = (int)$rule['id'];
        $lookback      = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $minSeverity   = $rule['min_severity'] ?? 'info';
        $minSevNum     = $severityOrder[$minSeverity] ?? 1;
        $trapOidFilter = $rule['trap_oid_filter'] ?: null;
        $patterns      = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $window        = "last {$lookback}h" . ($onlyUnacked ? ', unacked' : '');

        $since = date('Y-m-d H:i:s', time() - $lookback * 3600);
        $sql   = 'SELECT severity, trap_name, trap_oid, message, host_address, host_name, received_at'
               . ' FROM snmptrap WHERE received_at >= ?';
        $params = [$since];
        if ($onlyUnacked) $sql .= ' AND acknowledged = 0';
        $sql .= ' ORDER BY received_at DESC';

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $allTraps = $stmt->fetchAll(\PDO::FETCH_ASSOC);

        $counts  = array_fill_keys(['emergency','alert','critical','error','warning','unknown','notice','info','debug'], 0);
        $matched = [];

        foreach ($allTraps as $t) {
            $sev    = $t['severity'] ?? 'info';
            $sevNum = $severityOrder[$sev] ?? 1;
            if ($sevNum < $minSevNum) continue;
            if ($trapOidFilter !== null
                && strncmp($t['trap_oid'] ?? '', $trapOidFilter, strlen($trapOidFilter)) !== 0) continue;

            $ip   = $t['host_address'] ?? '';
            $name = $t['host_name']    ?? '';
            $hit  = false;
            foreach ($patterns as $p) {
                if (host_matches_pattern($ip, $p) || ($name && host_matches_pattern($name, $p))) {
                    $hit = true; break;
                }
            }
            if (!$hit) continue;

            $counts[$sev] = ($counts[$sev] ?? 0) + 1;
            $matched[]    = $t;
        }

        $critCount = $counts['critical'] + $counts['alert'] + $counts['emergency'] + $counts['error'];
        $warnCount = $counts['warning'];
        $unknCount = $counts['unknown'];
        $total     = count($matched);

        if ($critCount > 0) {
            $severity = 'critical';
            $summary  = "[CRITICAL] \"{$ruleName}\": {$critCount} critical trap(s) ({$window})";
        } elseif ($warnCount > 0) {
            $severity = 'warning';
            $summary  = "[WARNING] \"{$ruleName}\": {$warnCount} warning trap(s) ({$window})";
        } elseif ($unknCount > 0) {
            $severity = 'error';
            $summary  = "[UNKNOWN] \"{$ruleName}\": {$unknCount} unknown trap(s) ({$window})";
        } elseif ($total > 0) {
            $severity = 'ok';
            $summary  = "[OK] \"{$ruleName}\": {$total} info trap(s) ({$window})";
        } else {
            $severity = 'ok';
            $summary  = "[OK] \"{$ruleName}\": no traps ({$window})";
        }

        // Build detailed message lines (most recent first, up to 10)
        $lines = [];
        foreach (array_slice($matched, 0, 10) as $t) {
            $sev  = strtoupper($t['severity'] ?? 'INFO');
            $msg  = rtrim($t['message'] ?? $t['trap_name'] ?? '(no message)');
            $msg  = rtrim(preg_replace('/[ \t]*\n[ \t]*\n[ \t]*/u', "\n", $msg));
            $ts   = substr($t['received_at'] ?? '', 0, 19);
            $firstLine = strtok($msg, "\n");
            $rest      = substr($msg, strlen($firstLine));
            $line      = "[{$sev}] {$firstLine}" . ($ts !== '' ? " (Received: {$ts})" : '');
            if ($rest !== '') $line .= "\n" . ltrim($rest, "\n");
            $lines[] = $line;
        }
        $message = implode("\n", $lines);

        $isOk  = ($severity === 'ok');
        $tags  = ['snmptrap_rule_id' => (string)$ruleId];
        $event = [
            'name'      => "SNMP Traps — {$ruleName}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => $severity,
            'summary'   => $summary,
            'incident'  => true,
        ];
        if ($message !== '') {
            $event['message'] = $message;
        }
        if ($isOk) {
            $event['close'] = true;
        }

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket
            ? $this->postViaSocket($json)
            : $this->postViaTcp($json);

        if ($code === 204) {
            daemon_log('DEBUG', "notifications: pushed rule \"{$ruleName}\" severity={$severity}");
            return true;
        }
        daemon_log('WARNING', "notifications: push failed for rule \"{$ruleName}\" HTTP {$code}");
        return false;
    }

    /**
     * Push a single trap as an individual event (not an incident).
     * This enables per-host / per-trapname / per-severity filtering in icinga-notifications event rules.
     */
    public function pushTrapEvent(array $trap, int $ruleId, string $ruleName): bool
    {
        if (!$this->enabled) return false;

        $sev = $trap['severity'] ?? 'info';
        $icingSev = match (true) {
            in_array($sev, ['debug','info','notice'], true)                       => 'ok',
            $sev === 'warning'                                                     => 'warning',
            in_array($sev, ['error','critical','alert','emergency'], true)        => 'critical',
            default                                                                => 'warning',
        };

        $host    = $trap['host_address'] ?? '';
        $hname   = $trap['host_name']    ?? $host;
        $tname   = $trap['trap_name']    ?? $trap['trap_oid'] ?? '';
        $program = $tname !== '' ? $tname : ($trap['trap_oid'] ?? '');

        $hostDisplay = ($hname !== '' && $hname !== $host)
            ? "{$hname} ({$host})" : ($hname ?: $host);

        $tags = [
            'event_type'       => 'trap',
            'snmptrap_rule_id' => (string)$ruleId,
            'host_address'     => $host,
            'host_name'        => $hname,
            'trap_name'        => $trap['trap_name'] ?? '',
            'trap_oid'         => $trap['trap_oid']  ?? '',
        ];
        $event = [
            'name'      => "SNMP Trap: {$ruleName} {$hostDisplay}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => $icingSev,
            'summary'   => strtoupper($sev) . ' ' . ($program !== '' ? "[{$program}]" : $hostDisplay),
            'incident'  => true,
        ];
        if (!empty($trap['message'])) {
            $event['message'] = rtrim($trap['message']);
        }

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket
            ? $this->postViaSocket($json)
            : $this->postViaTcp($json);

        if ($code === 204) {
            daemon_log('DEBUG', "notifications: trap event pushed rule=\"{$ruleName}\" host={$host} trap={$tname} sev={$sev}");
            return true;
        }
        daemon_log('WARNING', "notifications: trap event push failed rule=\"{$ruleName}\" HTTP {$code}");
        return false;
    }

    public function pushTrapClose(array $trap, int $ruleId, string $ruleName): bool
    {
        if (!$this->enabled) return false;

        $host    = $trap['host_address'] ?? '';
        $hname   = $trap['host_name']    ?? $host;
        $ackedBy = $trap['acknowledged_by'] ?? 'user';

        $hostDisplay = ($hname !== '' && $hname !== $host)
            ? "{$hname} ({$host})" : ($hname ?: $host);

        $tags = [
            'event_type'       => 'trap',
            'snmptrap_rule_id' => (string)$ruleId,
            'host_address'     => $host,
            'host_name'        => $hname,
            'trap_name'        => $trap['trap_name'] ?? '',
            'trap_oid'         => $trap['trap_oid']  ?? '',
        ];
        $event = [
            'name'      => "SNMP Trap: {$ruleName} {$hostDisplay}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => 'ok',
            'summary'   => 'OK acknowledged by ' . $ackedBy,
            'incident'  => true,
            'close'     => true,
        ];

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket
            ? $this->postViaSocket($json)
            : $this->postViaTcp($json);
        return $code === 204;
    }

    private function postViaTcp(string $json): int
    {
        $url  = rtrim($this->cfg['url'], '/') . '/v1/process-event';
        $user = $this->cfg['username'];
        $pass = $this->cfg['password'] ?? '';
        $ssl  = (bool)(int)($this->cfg['verify_ssl'] ?? '0');

        $ctx = stream_context_create([
            'http' => [
                'method'        => 'POST',
                'header'        => implode("\r\n", [
                    'Authorization: Basic ' . base64_encode($user . ':' . $pass),
                    'Content-Type: application/json',
                    'Content-Length: ' . strlen($json),
                ]),
                'content'       => $json,
                'ignore_errors' => true,
                'timeout'       => 5,
            ],
            'ssl'  => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        @file_get_contents($url, false, $ctx);
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) return (int)$m[1];
        }
        return 0;
    }

    private function postViaSocket(string $json): int
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL            => 'http://localhost/v1/process-event',
            CURLOPT_UNIX_SOCKET_PATH => $this->socketPath,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $json,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 5,
        ]);
        curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return $code;
    }
}

// ---------------------------------------------------------------------------
// Trap processor - resolve → filter → render → write
// ---------------------------------------------------------------------------
function render_message(array $trap, ?string $template): string
{
    if (!$template) {
        $varbinds = $trap['varbinds'] ?? [];
        if (!empty($varbinds)) {
            $parts = [];
            foreach (array_slice($varbinds, 0, 5) as $vb) {
                $parts[] = ($vb['oid_name'] ?: $vb['oid']) . ': ' . $vb['value'];
            }
            return implode('; ', $parts) . (count($varbinds) > 5 ? '...' : '');
        }
        return $trap['trap_name'] ?: ($trap['trap_oid'] ?? '');
    }

    $msg  = $template;
    $msg  = str_replace('{host_address}', $trap['host_address'] ?? '', $msg);
    $msg  = str_replace('{host_name}',    $trap['host_name']    ?? $trap['host_address'] ?? '', $msg);
    $msg  = str_replace('{trap_name}',    $trap['trap_name']    ?? $trap['trap_oid'] ?? '', $msg);
    $msg  = str_replace('{trap_oid}',     $trap['trap_oid']     ?? '', $msg);
    $msg  = str_replace('{severity}',     $trap['severity']     ?? '', $msg);
    $msg  = str_replace('{community}',    $trap['community']    ?? '', $msg);
    $msg  = str_replace('{snmp_version}', (string)($trap['snmp_version'] ?? ''), $msg);
    $varbinds = $trap['varbinds'] ?? [];
    // snmptt-style positional substitutions: $* = all values, $N = Nth varbind value (1-based)
    $allValues = array_map(fn($vb) => $vb['value'] ?? '', $varbinds);
    $msg = str_replace('$*', implode(' ', $allValues), $msg);
    foreach ($varbinds as $i => $vb) {
        $msg = str_replace('$' . ($i + 1),               $vb['value'] ?? '',              $msg);
        $msg = str_replace("{varbind[{$i}].value}",       $vb['value'] ?? '',              $msg);
        $msg = str_replace("{varbind[{$i}].name}",        $vb['oid_name'] ?: $vb['oid'],  $msg);
        $msg = str_replace("{varbind[{$vb['oid']}]}",     $vb['value'] ?? '',              $msg);
        if (!empty($vb['oid_name'])) {
            $msg = str_replace("{varbind[{$vb['oid_name']}]}", $vb['value'] ?? '', $msg);
        }
    }
    return $msg;
}

function test_vb_value(string $op, string $actual, string $expected): bool
{
    return match ($op) {
        'eq'         => $actual === $expected,
        'ne'         => $actual !== $expected,
        'gt'         => is_numeric($actual) && is_numeric($expected) && (float)$actual >  (float)$expected,
        'lt'         => is_numeric($actual) && is_numeric($expected) && (float)$actual <  (float)$expected,
        'gte'        => is_numeric($actual) && is_numeric($expected) && (float)$actual >= (float)$expected,
        'lte'        => is_numeric($actual) && is_numeric($expected) && (float)$actual <= (float)$expected,
        'contains'   => str_contains($actual, $expected),
        'startswith' => str_starts_with($actual, $expected),
        'endswith'   => str_ends_with($actual, $expected),
        'regex'      => @preg_match('/' . str_replace('/', '\\/', $expected) . '/', $actual) === 1,
        default      => false,
    };
}

/**
 * Infer a default severity from the trap name using keyword heuristics.
 * Returns null when no keyword matches (caller falls back to 'info').
 * OID overrides always take precedence over this — this only fills the gap
 * when no explicit override is configured.
 *
 * SNMPv1 generic trap types are handled by their well-known semantics.
 * For trap names, keyword matching is case-insensitive and checks substrings.
 */
function name_based_severity(string $trapName, ?int $genericTrap = null): ?string
{
    // SNMPv1 generic trap type → deterministic mapping
    if ($genericTrap !== null) {
        return match ($genericTrap) {
            0 => 'warning',  // coldStart
            1 => 'warning',  // warmStart
            2 => 'warning',  // linkDown
            3 => 'info',     // linkUp
            4 => 'warning',  // authenticationFailure
            5 => 'warning',  // egpNeighborLoss
            default => null,
        };
    }

    if ($trapName === '' || str_starts_with($trapName, '1.3.6')) {
        // Raw numeric OID - no semantic information available
        return null;
    }

    $lower = strtolower($trapName);

    // "Up" / recovery patterns - check before generic warn words to avoid
    // false positives on e.g. "linkup" matching "up" and also "link" etc.
    static $okWords   = ['linkup', 'tunup', 'vpnup', 'portup', 'ifup', 'recover', 'restored', 'established', 'connected', 'resume', 'clear'];
    static $critWords = ['halt', 'emergency', 'crash', 'fatal', 'unreachable', 'offline'];
    static $warnWords = ['down', 'fail', 'error', 'alarm', 'loss', 'timeout', 'cold', 'warm', 'auth', 'exceed', 'thresh', 'flap', 'degrad', 'mismatch', 'expire', 'drop', 'denied', 'reject', 'warn', 'miss', 'overheat', 'overtemp', 'overflow', 'removed', 'lost'];

    foreach ($okWords   as $w) { if (str_contains($lower, $w)) return 'info';     }
    foreach ($critWords as $w) { if (str_contains($lower, $w)) return 'critical';  }
    foreach ($warnWords as $w) { if (str_contains($lower, $w)) return 'warning';   }

    return null;
}

function evaluate_severity_rules(array $rules, array $varbinds): ?string
{
    // Build lookup with and without leading dot, by name, and positional
    $vbByOid = [];
    foreach ($varbinds as $i => $vb) {
        $oid = ltrim((string)($vb['oid'] ?? ''), '.');
        $vbByOid[$oid]           = (string)($vb['value'] ?? '');
        $vbByOid['.' . $oid]     = (string)($vb['value'] ?? '');
        $vbByOid['$' . ($i + 1)] = (string)($vb['value'] ?? '');
        if (!empty($vb['oid_name'])) {
            $vbByOid[$vb['oid_name']] = (string)($vb['value'] ?? '');
        }
    }

    foreach ($rules as $rule) {
        // --- New format: {severity, logic, conditions:[{field,op,value}]} ---
        if (array_key_exists('conditions', $rule)) {
            $conditions = (array)($rule['conditions'] ?? []);
            if (empty($conditions)) {
                return $rule['severity'] ?: null;
            }
            $logic   = strtoupper($rule['logic'] ?? 'AND');
            $results = [];
            foreach ($conditions as $cond) {
                $field  = ltrim(trim($cond['field'] ?? ''), '.');
                $actual = $vbByOid[$field] ?? $vbByOid['.' . $field] ?? null;
                if ($actual === null) {
                    $results[] = false;
                } else {
                    $results[] = test_vb_value(
                        $cond['op']    ?? 'eq',
                        $actual,
                        (string)($cond['value'] ?? '')
                    );
                }
            }
            $matched = ($logic === 'OR')
                ? in_array(true, $results, true)
                : !in_array(false, $results, true);
            if ($matched) {
                return $rule['severity'] ?: null;
            }
        }
        // --- Old format (backward compat): {varbind_oid, op, value, severity} ---
        else {
            $vbOid = ltrim(trim($rule['varbind_oid'] ?? ''), '.');
            if ($vbOid === '') {
                return $rule['severity'] ?: null;
            }
            $actual = $vbByOid[$vbOid] ?? $vbByOid['.' . $vbOid] ?? null;
            if ($actual === null) {
                continue;
            }
            if (test_vb_value($rule['op'] ?? 'eq', $actual, (string)($rule['value'] ?? ''))) {
                return $rule['severity'] ?: null;
            }
        }
    }
    return null;
}

/**
 * Find passive-enabled rules matching $ip and push current state via Icinga2 API.
 * Called immediately after a new trap is stored so Icinga2 is notified without waiting
 * for the next periodic housekeeping run.
 */
function passive_trigger_for_ip(
    string            $ip,
    string            $hostName,
    DaemonDB          $db,
    Icinga2PassiveApi $api
): void {
    if (!$api->isEnabled()) {
        return;
    }
    try {
        $rules = $db->fetchAll(
            'SELECT * FROM snmptrap_monitor'
            . ' WHERE enabled = 1 AND passive_enabled = 1 AND passive_service != \'\''
        );
    } catch (\Throwable $e) {
        return;
    }
    if (empty($rules)) {
        return;
    }

    $pdo = $db->connection();
    foreach ($rules as $rule) {
        $patterns = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
        $matched  = false;
        foreach ($patterns as $pat) {
            if (host_matches_pattern($ip, $pat)
                || ($hostName !== '' && host_matches_pattern($hostName, $pat))) {
                $matched = true;
                break;
            }
        }
        if (!$matched) {
            continue;
        }

        $icingaHost = $api->discoverHostName($ip);
        if ($icingaHost === null) {
            daemon_log('DEBUG', 'passive: no Icinga2 host found for ' . $ip
                . ' (rule #' . $rule['id'] . ' "' . $rule['name'] . '")');
            continue;
        }

        [$code, $output] = $api->evalRule($rule, $pdo);
        $ok = $api->submit($icingaHost, $rule['passive_service'], $code, $output);
        daemon_log('INFO', 'passive: submitted ' . $output
            . ' for host=' . $icingaHost . ' service="' . $rule['passive_service'] . '"'
            . ($ok ? '' : ' (API error)'));
    }
}

/**
 * Find notif-enabled rules matching $trap['host_address'] and push:
 *   1. Per-trap event (immediate, filterable by host/trap_name/severity in event rules)
 *   2. Aggregate rule incident (current state of the full lookback window)
 */
function notif_trigger_for_trap(
    array                   $trap,
    DaemonDB                $db,
    IcingaNotificationsApi  $api
): void {
    try {
        $rules = $db->fetchAll(
            'SELECT * FROM snmptrap_monitor WHERE enabled = 1 AND notif_enabled = 1'
        );
    } catch (\Throwable $e) {
        return;
    }
    if (empty($rules)) return;

    $ip       = $trap['host_address'] ?? '';
    $hostName = (string)($trap['host_name'] ?? '');
    $pdo      = $db->connection();

    foreach ($rules as $rule) {
        $patterns = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
        $matched  = false;
        foreach ($patterns as $pat) {
            if (host_matches_pattern($ip, $pat)
                || ($hostName !== '' && host_matches_pattern($hostName, $pat))) {
                $matched = true; break;
            }
        }
        if (!$matched) continue;

        // Per-trap event: enables host/trap_name/severity filtering in icinga-notifications event rules
        $api->pushTrapEvent($trap, (int)$rule['id'], $rule['name']);

        // Aggregate incident: current state of the full lookback window for this rule
        $api->pushRule($rule, $pdo);
    }
}

function process_trap(
    array $rawTrap,
    DaemonFilterEngine $filters,
    DaemonOidResolver  $resolver,
    DaemonTrapWriter   $writer,
    bool               $resolveHostnames,
    ?Icinga2PassiveApi       $passiveApi = null,
    ?IcingaNotificationsApi  $notifApi   = null
): void {
    $oid = $rawTrap['trap_oid'] ?? '';
    [$trapName, $sevOverride, $msgTemplate, $sevRules] = $resolver->resolve($oid);

    $hostIp   = $rawTrap['host_address'] ?? '';
    $hostName = null;
    if ($resolveHostnames && $hostIp) {
        $hostName = @gethostbyaddr($hostIp) ?: null;
        if ($hostName === $hostIp) {
            $hostName = null;
        }
    }

    // Resolve varbind OID names
    $varbinds = [];
    foreach ($rawTrap['varbinds'] ?? [] as $vb) {
        [$vbName] = $resolver->resolve($vb['oid'] ?? '');
        $varbinds[] = array_merge($vb, ['oid_name' => ($vbName !== $vb['oid']) ? $vbName : null]);
    }

    $smartSev = name_based_severity(
        $trapName ?? $oid,
        isset($rawTrap['generic_trap']) ? (int)$rawTrap['generic_trap'] : null
    );
    $severity = $sevOverride ?? $smartSev ?? 'info';
    if (!empty($sevRules)) {
        $ruleSev = evaluate_severity_rules($sevRules, $varbinds);
        if ($ruleSev !== null) {
            $severity = $ruleSev;
        }
    }

    $trap = [
        'received_at'    => $rawTrap['received_at'],
        'host_address'   => $hostIp,
        'host_name'      => $hostName,
        'community'      => $rawTrap['community'],
        'snmp_version'   => $rawTrap['snmp_version'],
        'trap_oid'       => $oid,
        'trap_name'      => $trapName,
        'enterprise_oid' => $rawTrap['enterprise_oid'] ?? null,
        'generic_trap'   => $rawTrap['generic_trap']   ?? null,
        'specific_trap'  => $rawTrap['specific_trap']  ?? null,
        'severity'       => $severity,
        'varbinds'       => $varbinds,
    ];

    // Apply filter rules
    $trap = $filters->apply($trap);
    if ($trap === null) {
        daemon_log('DEBUG', 'Trap from ' . $hostIp . ' (OID ' . $oid . ') dropped by filter');
        return;
    }

    $trap['message'] = render_message($trap, $msgTemplate);

    $trapId = $writer->write($trap);
    if ($trapId !== null) {
        daemon_log('INFO', 'Trap #' . $trapId . ' stored: '
            . ($trap['trap_name'] ?: $oid)
            . ' from ' . $hostIp
            . ' (severity=' . $trap['severity'] . ')');
    }

    // Push passive check result immediately for matching passive-enabled rules
    if ($passiveApi !== null) {
        passive_trigger_for_ip($hostIp, (string)($trap['host_name'] ?? ''), $writer->db(), $passiveApi);
    }

    // Push notifications for matching notif-enabled rules (per-trap event + aggregate incident)
    if ($notifApi !== null && $notifApi->isEnabled()) {
        notif_trigger_for_trap($trap, $writer->db(), $notifApi);
    }

    // Coherent event correlation: auto-acknowledge the matching problem trap
    $resolveInfo = $resolver->resolvesTrap($oid);
    if ($resolveInfo) {
        $n = $writer->autoResolve($trap, $resolveInfo);
        if ($n > 0) {
            daemon_log('INFO', 'Auto-resolved ' . $n . ' trap(s) from ' . $hostIp
                . ' via ' . ($trap['trap_name'] ?: $oid));
        }
    }
}

// ---------------------------------------------------------------------------
// Auto-expiry housekeeping - per monitor-rule auto-acknowledge
// ---------------------------------------------------------------------------
function housekeeping_auto_expiry(DaemonDB $db, bool $isPg): void
{
    try {
        $rules = $db->fetchAll(
            'SELECT id, host_patterns, trap_oid_filter, auto_ok_after_hours'
            . ' FROM snmptrap_monitor WHERE enabled = 1 AND auto_ok_after_hours > 0'
        );
    } catch (\Throwable $e) {
        return; // Column does not exist on old schema yet
    }

    if (empty($rules)) {
        return;
    }

    $nowStr = gmdate('Y-m-d H:i:s');

    foreach ($rules as $rule) {
        $hours    = (int)$rule['auto_ok_after_hours'];
        $patterns = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
        if (empty($patterns) || $hours <= 0) {
            continue;
        }

        $cutoff  = $isPg
            ? "NOW() - INTERVAL '{$hours} hours'"
            : "DATE_SUB(UTC_TIMESTAMP(), INTERVAL {$hours} HOUR)";
        $oidWhere = '';
        $oidParam = [];
        if (!empty($rule['trap_oid_filter'])) {
            $oidWhere = ' AND trap_oid LIKE ?';
            $oidParam = [rtrim($rule['trap_oid_filter'], '.') . '%'];
        }

        try {
            $rows = $db->fetchAll(
                "SELECT id, host_address, host_name FROM snmptrap"
                . " WHERE acknowledged = 0"
                . " AND COALESCE(last_seen_at, received_at) < {$cutoff}"
                . $oidWhere,
                $oidParam
            );
        } catch (\Throwable $e) {
            continue;
        }

        $ids = [];
        foreach ($rows as $row) {
            foreach ($patterns as $pat) {
                if (host_matches_pattern((string)$row['host_address'], (string)$pat)
                    || (!empty($row['host_name'])
                        && host_matches_pattern((string)$row['host_name'], (string)$pat))) {
                    $ids[] = (int)$row['id'];
                    break;
                }
            }
        }

        if (empty($ids)) {
            continue;
        }

        $pdo = $db->connection();
        foreach (array_chunk($ids, 100) as $chunk) {
            $ph = implode(',', array_fill(0, count($chunk), '?'));
            try {
                $pdo->prepare(
                    "UPDATE snmptrap SET acknowledged = 1, acknowledged_by = 'daemon-expiry',"
                    . " acknowledged_at = ? WHERE id IN ({$ph})"
                )->execute(array_merge([$nowStr], $chunk));
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Auto-expiry update failed: ' . $e->getMessage());
            }
        }

        daemon_log('INFO', 'Housekeeping: auto-expired ' . count($ids)
            . ' trap(s) for monitor rule #' . $rule['id']);
    }
}

// ---------------------------------------------------------------------------
// Passive check housekeeping — push current state for all passive-enabled rules
// ---------------------------------------------------------------------------
function housekeeping_passive_checks(DaemonDB $db, Icinga2PassiveApi $api): void
{
    if (!$api->isEnabled()) {
        return;
    }
    try {
        $rules = $db->fetchAll(
            'SELECT * FROM snmptrap_monitor'
            . ' WHERE enabled = 1 AND passive_enabled = 1 AND passive_service != \'\''
        );
    } catch (\Throwable $e) {
        return;
    }
    if (empty($rules)) {
        return;
    }

    $pdo = $db->connection();

    foreach ($rules as $rule) {
        $patterns = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
        if (empty($patterns)) {
            continue;
        }

        // Find distinct IPs that have traps in the lookback window for this rule
        $lookbackHours = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $since         = gmdate('Y-m-d H:i:s', time() - $lookbackHours * 3600);
        $oidFilter     = $rule['trap_oid_filter'] ?: null;

        $sql    = 'SELECT DISTINCT host_address, host_name FROM snmptrap WHERE received_at >= ?';
        $params = [$since];
        if ($onlyUnacked) {
            $sql .= ' AND acknowledged = 0';
        }
        if ($oidFilter !== null) {
            $sql   .= ' AND trap_oid LIKE ?';
            $params[] = rtrim($oidFilter, '.') . '%';
        }

        try {
            $hosts = $pdo->prepare($sql);
            $hosts->execute($params);
            $trapHosts = $hosts->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            continue;
        }

        // Collect IPs that actually match this rule's patterns
        $matchedIps = [];
        foreach ($trapHosts as $row) {
            $ip       = $row['host_address'] ?? '';
            $hostName = $row['host_name']    ?? '';
            foreach ($patterns as $pat) {
                if (host_matches_pattern($ip, $pat)
                    || ($hostName !== '' && host_matches_pattern($hostName, $pat))) {
                    $matchedIps[$ip] = $hostName;
                    break;
                }
            }
        }

        // Also try to discover and submit for hosts explicitly listed in patterns that
        // currently have NO traps (they should receive OK).
        // We only do this for literal IPs/hostnames (no wildcards/CIDRs).
        foreach ($patterns as $pat) {
            if (strpbrk($pat, '*?/') === false) {
                // Literal IP or hostname — may have no current traps, but we must push OK
                if (!isset($matchedIps[$pat])) {
                    $matchedIps[$pat] = '';
                }
            }
        }

        if (empty($matchedIps)) {
            // No matching hosts known at all — still try patterns for OK submission
            [$code, $output] = $api->evalRule($rule, $pdo);
            // Only submit OK when we have a known host to target — skip for wildcard-only rules
            continue;
        }

        // For each matched host, discover Icinga2 host name and submit
        foreach ($matchedIps as $ip => $hostName) {
            $icingaHost = $api->discoverHostName($ip);
            if ($icingaHost === null && $hostName !== '') {
                $icingaHost = $api->discoverHostName($hostName);
            }
            if ($icingaHost === null) {
                // Try the pattern itself as a hostname (for literal-hostname patterns)
                $icingaHost = $api->discoverHostName($ip);
            }
            if ($icingaHost === null) {
                daemon_log('DEBUG', 'passive housekeeping: no Icinga2 host for ' . $ip
                    . ' (rule #' . $rule['id'] . ')');
                continue;
            }
            [$code, $output] = $api->evalRule($rule, $pdo);
            $ok = $api->submit($icingaHost, $rule['passive_service'], $code, $output);
            daemon_log('DEBUG', 'passive housekeeping: ' . $output
                . ' host=' . $icingaHost . ' service="' . $rule['passive_service'] . '"'
                . ($ok ? '' : ' (API error)'));
        }
    }
}

// ---------------------------------------------------------------------------
// Close icinga-notifications incidents for newly-acknowledged or deleted traps
// ---------------------------------------------------------------------------
function close_acked_trap_events(DaemonDB $db, IcingaNotificationsApi $api, string &$lastAckTs): void
{
    if (!$api->isEnabled()) return;

    try {
        $pdo = $db->connection();

        $rules = $pdo->query(
            'SELECT * FROM snmptrap_monitor WHERE enabled = 1 AND notif_enabled = 1'
        )->fetchAll(\PDO::FETCH_ASSOC);

        $stmt = $pdo->prepare(
            'SELECT host_address, host_name, trap_name, trap_oid, severity, acknowledged_by
               FROM snmptrap
              WHERE acknowledged = 1 AND acknowledged_at > ?
              LIMIT 200'
        );
        $stmt->execute([$lastAckTs]);
        $traps = $stmt->fetchAll(\PDO::FETCH_ASSOC);
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'notifications: trap ack-close query failed: ' . $e->getMessage());
        return;
    }

    // Always run hard-delete regardless of whether there are traps to close
    try {
        $pdo->exec(
            "DELETE FROM snmptrap WHERE delete_pending = 1"
            . " AND acknowledged_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 20 SECOND)"
        );
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'notifications: trap hard-delete failed: ' . $e->getMessage());
    }

    if (empty($traps) || empty($rules)) return;

    $lastAckTs = date('Y-m-d H:i:s');
    $closed    = 0;

    foreach ($traps as $trap) {
        $ip       = $trap['host_address'] ?? '';
        $hostName = (string)($trap['host_name'] ?? '');

        foreach ($rules as $rule) {
            $patterns = json_decode($rule['host_patterns'] ?? '[]', true) ?? [];
            $matched  = empty($patterns);
            foreach ($patterns as $pat) {
                if (host_matches_pattern($ip, $pat)
                    || ($hostName !== '' && host_matches_pattern($hostName, $pat))) {
                    $matched = true;
                    break;
                }
            }
            if (!$matched) continue;

            $api->pushTrapClose($trap, (int)$rule['id'], $rule['name']);
            $closed++;
        }
    }

    if ($closed > 0) {
        daemon_log('DEBUG', 'notifications: closed trap incidents for ' . $closed . ' trap×rule combination(s)');
    }
}

// ---------------------------------------------------------------------------
// Notifications housekeeping — push current state for all notif-enabled rules
// ---------------------------------------------------------------------------
function housekeeping_notifications(DaemonDB $db, IcingaNotificationsApi $api): void
{
    if (!$api->isEnabled()) return;
    try {
        $rules = $db->fetchAll(
            'SELECT * FROM snmptrap_monitor WHERE enabled = 1 AND notif_enabled = 1'
        );
    } catch (\Throwable $e) {
        return;
    }
    if (empty($rules)) return;

    $pdo = $db->connection();
    foreach ($rules as $rule) {
        $api->pushRule($rule, $pdo);
    }
}

// ---------------------------------------------------------------------------
// PID file helpers
// ---------------------------------------------------------------------------
function write_pid(string $path): void
{
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    @file_put_contents($path, (string) getmypid());
}

function remove_pid(string $path): void
{
    @unlink($path);
}

// ---------------------------------------------------------------------------
// Privilege drop
// ---------------------------------------------------------------------------
function drop_privileges(string $user, string $group): void
{
    if (!function_exists('posix_setuid') || posix_getuid() !== 0) {
        return;
    }
    $gInfo = posix_getgrnam($group);
    $uInfo = posix_getpwnam($user);
    if (!$gInfo || !$uInfo) {
        daemon_log('ERROR', "Cannot drop privileges: user '{$user}' or group '{$group}' not found");
        exit(1);
    }
    if (function_exists('posix_initgroups')) {
        posix_initgroups($uInfo['name'], $gInfo['gid']);
    }
    posix_setgid($gInfo['gid']);
    posix_setuid($uInfo['uid']);
    daemon_log('INFO', "Dropped privileges to {$user}:{$group} ({$uInfo['uid']}:{$gInfo['gid']})");
}

// ---------------------------------------------------------------------------
// CLI argument parsing
// ---------------------------------------------------------------------------
$args       = [];
$argv_copy  = array_slice($argv ?? [], 1);
while ($argv_copy) {
    $a = array_shift($argv_copy);
    if ($a === '--config' || $a === '-c') {
        $args['config'] = array_shift($argv_copy) ?? '';
    } elseif (strpos($a, '--config=') === 0) {
        $args['config'] = substr($a, 9);
    } elseif ($a === '--foreground' || $a === '-f') {
        $args['foreground'] = true;
    } elseif ($a === '--version') {
        echo "snmptraps-daemon.php 1.0.0\n";
        exit(0);
    } elseif ($a === '--help' || $a === '-h') {
        echo "Usage: php snmptraps-daemon.php [--config /path/to/daemon.conf] [--foreground]\n";
        exit(0);
    }
}

$configPath    = $args['config']     ?? '/etc/icingaweb2/modules/snmptraps/daemon.conf';
$foreground    = $args['foreground'] ?? false;

// ---------------------------------------------------------------------------
// Load config and set up logging
// ---------------------------------------------------------------------------
$cfg = load_config($configPath);

$logLevel      = strtoupper($cfg['daemon']['log_level'] ?? 'INFO');
$logForeground = $foreground;

if (!$foreground) {
    $logFile = $cfg['daemon']['log_file'] ?? '/var/log/icingaweb2/snmptraps-daemon.log';
    $logDir  = dirname($logFile);
    if (!is_dir($logDir)) {
        @mkdir($logDir, 0755, true);
    }
    $logFh = @fopen($logFile, 'a');
    if ($logFh === false) {
        $logFh         = null;
        $logForeground = true;
    }
}

daemon_log('INFO', 'Starting snmptraps-daemon.php (config: ' . $configPath . ')');

// ---------------------------------------------------------------------------
// Connect database and initialise components
// ---------------------------------------------------------------------------
$db = new DaemonDB($cfg['database']);
try {
    $db->connection();
    daemon_log('INFO', 'Database connected');
} catch (\Throwable $e) {
    daemon_log('CRITICAL', 'Cannot connect to database: ' . $e->getMessage());
    exit(1);
}

$filters      = new DaemonFilterEngine($db);
$filterInterval = (int)($cfg['daemon']['filter_reload_interval'] ?? 10);
$oidInterval  = (int)($cfg['daemon']['oid_reload_interval'] ?? $filterInterval);
$resolver = new DaemonOidResolver($db, $oidInterval);
$dedupEnabled    = ($cfg['daemon']['dedup_enabled']     ?? '1') !== '0';
$autoMergeWindow = (int)($cfg['daemon']['auto_merge_window'] ?? 0);
$writer          = new DaemonTrapWriter($db, $dedupEnabled, $autoMergeWindow);
$passiveApi      = new Icinga2PassiveApi($cfg['icinga2api'] ?? []);
if ($passiveApi->isEnabled()) {
    daemon_log('INFO', 'Icinga2 passive API configured (' . ($cfg['icinga2api']['url'] ?? '') . ')');
}
$notifApi = new IcingaNotificationsApi($cfg['notifications'] ?? []);
if ($notifApi->isEnabled()) {
    daemon_log('INFO', 'Icinga Notifications configured (' . ($cfg['notifications']['url'] ?? '') . ')');
}
$filters->reload();

$spoolType = strtolower(trim($cfg['spool']['type'] ?? 'none'));
if (!in_array($spoolType, ['file', 'redis'], true)) {
    $spoolType = 'none';
}
$spoolMgr = new SpoolManager($spoolType, $cfg);
$spoolType = $spoolMgr->getType(); // may have fallen back to 'none' on Redis error
if ($spoolType !== 'none') {
    daemon_log('INFO', "Trap spool enabled: type={$spoolType}");
}

$v3users = parse_v3users($cfg);
$v3named = array_filter(array_keys($v3users), fn($k) => $k !== "\0accept_any");
if (!empty($v3named)) {
    daemon_log('INFO', 'SNMPv3 users: ' . implode(', ', $v3named));
}
if (isset($v3users["\0accept_any"])) {
    daemon_log('INFO', 'SNMPv3 accept_any mode enabled (unauthenticated traps accepted)');
}

// config.ini path for live reload - mtime is set AFTER privilege drop below
$moduleConfigPath = $configPath !== '' ? dirname($configPath) . '/config.ini' : '';
$configIniMtime   = 0; // initialised after drop_privileges() with daemon-user permissions

$resolveHostnames = (bool)(int)($cfg['daemon']['resolve_hostnames'] ?? 0);
$autoAckHours     = (int)($cfg['housekeeping']['auto_ack_hours']              ?? 0);
$retDays          = (int)($cfg['housekeeping']['retention_days']              ?? 0);
$ackRetDays       = (int)($cfg['housekeeping']['retention_acknowledged_days'] ?? 0);
$lastHousekeeping     = 0;
$housekeepingInterval = 900; // run every 15 minutes
$lastPassiveCheck     = 0;
$passiveCheckInterval = (int)($cfg['daemon']['passive_check_interval'] ?? 60);
$listenAddr       = $cfg['daemon']['listen_address'] ?? '0.0.0.0';
$listenPort       = (int)($cfg['daemon']['listen_port'] ?? 162);
$pidFile          = $cfg['daemon']['pid_file'] ?? '/var/run/snmptraps-daemon.pid';
$daemonUser       = $cfg['daemon']['user']  ?? 'icinga';
$daemonGroup      = $cfg['daemon']['group'] ?? 'icinga';

// ---------------------------------------------------------------------------
// Create UDP socket and bind (must be done as root for port 162)
// ---------------------------------------------------------------------------
$sock = socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
if ($sock === false) {
    daemon_log('CRITICAL', 'socket_create failed: ' . socket_strerror(socket_last_error()));
    exit(1);
}
socket_set_option($sock, SOL_SOCKET, SO_REUSEADDR, 1);

if (!socket_bind($sock, $listenAddr, $listenPort)) {
    daemon_log('CRITICAL', 'socket_bind failed on '
        . $listenAddr . ':' . $listenPort . ': '
        . socket_strerror(socket_last_error($sock)));
    exit(1);
}
daemon_log('INFO', 'Listening for SNMP traps on ' . $listenAddr . ':' . $listenPort . '/udp');

// ---------------------------------------------------------------------------
// Drop privileges after port is bound
// ---------------------------------------------------------------------------
drop_privileges($daemonUser, $daemonGroup);

// Record config.ini mtime now, with daemon-user permissions.
// If the file is not readable by the daemon user, live reload is disabled (restart required).
$configIniMtime = ($moduleConfigPath !== '' && is_readable($moduleConfigPath))
    ? (int)filemtime($moduleConfigPath) : -1; // -1 = unreadable, never trigger reload

// ---------------------------------------------------------------------------
// PID file and signal handling
// ---------------------------------------------------------------------------
write_pid($pidFile);

$running      = true;
$reloadRules  = false;

if (function_exists('pcntl_async_signals')) {
    pcntl_async_signals(true);
}
if (function_exists('pcntl_signal')) {
    pcntl_signal(SIGTERM, function () use (&$running, $pidFile) {
        daemon_log('INFO', 'SIGTERM received, shutting down');
        $running = false;
    });
    pcntl_signal(SIGINT, function () use (&$running, $pidFile) {
        daemon_log('INFO', 'SIGINT received, shutting down');
        $running = false;
    });
    pcntl_signal(SIGHUP, function () use (&$reloadRules) {
        daemon_log('INFO', 'SIGHUP received - reloading rules and OID overrides');
        $reloadRules = true;
    });
}

daemon_log('INFO', 'Daemon started (PID ' . getmypid() . ')');

// ---------------------------------------------------------------------------
// Main receive loop
// ---------------------------------------------------------------------------
$buf    = '';
$sender = '';
$port   = 0;

$ackCheckInterval = 5;
$ackCheckNextAt   = time() + $ackCheckInterval;
$lastAckTs        = date('Y-m-d H:i:s');

while ($running) {
    $reads   = [$sock];
    $writes  = null;
    $excepts = null;
    $tvSec   = 5;
    $tvUsec  = 0;

    $n = socket_select($reads, $writes, $excepts, $tvSec, $tvUsec);

    if ($n === false) {
        $errno = socket_last_error();
        if ($errno === 4 /* EINTR - interrupted by signal */) {
            if (function_exists('pcntl_signal_dispatch')) {
                pcntl_signal_dispatch();
            }
            continue;
        }
        daemon_log('ERROR', 'socket_select: ' . socket_strerror($errno));
        break;
    }

    if ($n > 0) {
        $bytes = socket_recvfrom($sock, $buf, 65535, 0, $sender, $port);
        if ($bytes > 0) {
            $trap = parse_snmp_trap($buf, $sender, $v3users);
            if ($trap !== null) {
                if ($spoolType !== 'none' && $spoolMgr->spoolRaw($trap)) {
                    // spooled; will be drained below
                } else {
                    process_trap($trap, $filters, $resolver, $writer, $resolveHostnames, $passiveApi, $notifApi);
                }
            }
        }
    }

    // Drain spool queue - process buffered traps in idle time
    if ($spoolType !== 'none') {
        foreach ($spoolMgr->drainBatch(50) as $spooledTrap) {
            process_trap($spooledTrap, $filters, $resolver, $writer, $resolveHostnames, $passiveApi, $notifApi);
        }
    }

    // Periodic: reload filter rules when stale
    $filters->reloadIfStale($filterInterval);

    // Live-reload v3users when config.ini is modified (no daemon restart needed).
    // $configIniMtime == -1 means file is not readable by daemon user → skip reload.
    if ($moduleConfigPath !== '' && $configIniMtime !== -1) {
        $newMtime = is_readable($moduleConfigPath) ? (int)filemtime($moduleConfigPath) : $configIniMtime;
        if ($newMtime !== $configIniMtime) {
            $configIniMtime = $newMtime;
            $reloadedCfg    = load_config($configPath);
            $newV3users     = parse_v3users($reloadedCfg);
            if ($newV3users !== $v3users) {
                $v3users = $newV3users;
                $v3named = array_filter(array_keys($v3users), fn($k) => $k !== "\0accept_any");
                daemon_log('INFO', 'SNMPv3 config reloaded - users: '
                    . (!empty($v3named) ? implode(', ', $v3named) : 'none')
                    . (isset($v3users["\0accept_any"]) ? ' (accept_any)' : ''));
            }
        }
    }

    // Reload triggered by web UI save (flag file)
    $reloadFlagFile = '/tmp/snmptraps_daemon_reload';
    if (file_exists($reloadFlagFile)) {
        @unlink($reloadFlagFile);
        $filters->reload();
        $resolver->forceReload();
        daemon_log('INFO', 'Reloaded rules and OID overrides (flag file trigger)');
        // Trigger passive checks immediately so acknowledge/rule-changes are reflected quickly
        housekeeping_passive_checks($db, $passiveApi);
        housekeeping_notifications($db, $notifApi);
        $lastPassiveCheck = time();
    }

    // Reload on SIGHUP
    if ($reloadRules) {
        $filters->reload();
        $resolver->forceReload();
        if ($moduleConfigPath !== '' && $configIniMtime !== -1) {
            $reloadedCfg    = load_config($configPath);
            $newV3users     = parse_v3users($reloadedCfg);
            if ($newV3users !== $v3users) {
                $v3users        = $newV3users;
                $configIniMtime = is_readable($moduleConfigPath) ? (int)filemtime($moduleConfigPath) : $configIniMtime;
                daemon_log('INFO', 'SNMPv3 config reloaded via SIGHUP');
            }
        }
        $reloadRules = false;
    }

    // Close icinga-notifications incidents for newly-acknowledged or deleted traps (every 5 s)
    if ($notifApi->isEnabled() && time() >= $ackCheckNextAt) {
        close_acked_trap_events($db, $notifApi, $lastAckTs);
        $ackCheckNextAt = time() + $ackCheckInterval;
    }

    // Periodic passive check: push current state for all passive-enabled rules
    if ($passiveApi->isEnabled() && (time() - $lastPassiveCheck >= $passiveCheckInterval)) {
        $lastPassiveCheck = time();
        housekeeping_passive_checks($db, $passiveApi);
        housekeeping_notifications($db, $notifApi);
    } elseif ($notifApi->isEnabled() && (time() - $lastPassiveCheck >= $passiveCheckInterval)) {
        $lastPassiveCheck = time();
        housekeeping_notifications($db, $notifApi);
    }

    // Periodic housekeeping: auto-acknowledge, retention, and per-rule auto-expiry
    if (time() - $lastHousekeeping >= $housekeepingInterval) {
        $lastHousekeeping = time();
        housekeeping_passive_checks($db, $passiveApi); // also run after auto-expiry
        housekeeping_notifications($db, $notifApi);
        housekeeping_auto_expiry($db, $db->getType() === 'pgsql');
        if ($autoAckHours > 0 || $retDays > 0 || $ackRetDays > 0) {
            try {
                $pdo    = $db->connection();
                $dbType = $db->getType();
                $total  = 0;

                $isPg = ($dbType === 'pgsql');

                if ($autoAckHours > 0) {
                    $h    = (int)$autoAckHours;
                    // Use COALESCE so deduped traps that keep bumping last_seen_at are not prematurely acked
                    $sql  = $isPg
                        ? "UPDATE snmptrap SET acknowledged=1, acknowledged_by='daemon', acknowledged_at=NOW()"
                          . " WHERE acknowledged=0 AND COALESCE(last_seen_at, received_at) < NOW() - INTERVAL '{$h} hours'"
                        : "UPDATE snmptrap SET acknowledged=1, acknowledged_by='daemon', acknowledged_at=UTC_TIMESTAMP()"
                          . " WHERE acknowledged=0 AND COALESCE(last_seen_at, received_at) < DATE_SUB(UTC_TIMESTAMP(), INTERVAL {$h} HOUR)";
                    $n = $pdo->exec($sql);
                    if ($n > 0) {
                        daemon_log('INFO', "Housekeeping: auto-acknowledged {$n} trap(s) older than {$h}h");
                    }
                }

                if ($retDays > 0) {
                    $d   = (int)$retDays;
                    $sql = $isPg
                        ? "DELETE FROM snmptrap WHERE received_at < NOW() - INTERVAL '{$d} days'"
                        : "DELETE FROM snmptrap WHERE received_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL {$d} DAY)";
                    $n = $pdo->exec($sql);
                    if ($n > 0) {
                        daemon_log('INFO', "Housekeeping: deleted {$n} trap(s) beyond {$d}d retention");
                    }
                }

                if ($ackRetDays > 0) {
                    $d   = (int)$ackRetDays;
                    $sql = $isPg
                        ? "DELETE FROM snmptrap WHERE acknowledged=1 AND acknowledged_at < NOW() - INTERVAL '{$d} days'"
                        : "DELETE FROM snmptrap WHERE acknowledged=1"
                          . " AND acknowledged_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL {$d} DAY)";
                    $n = $pdo->exec($sql);
                    if ($n > 0) {
                        daemon_log('INFO', "Housekeeping: deleted {$n} acknowledged trap(s) beyond {$d}d ack-retention");
                    }
                }
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Housekeeping failed: ' . $e->getMessage());
            }
        }
    }

    if (function_exists('pcntl_signal_dispatch')) {
        pcntl_signal_dispatch();
    }
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------
socket_close($sock);
remove_pid($pidFile);
daemon_log('INFO', 'Daemon stopped');

if ($logFh) {
    fclose($logFh);
}
exit(0);

#!/usr/bin/env python3
"""
snmptraps-receiver.py
=====================
Standalone SNMP trap receiver — accepts SNMPv1, v2c, and v3 without
any authentication or engineID checks.

Listens on UDP 162 and forwards traps to the central IcingaWeb2
snmptraps HTTP ingest API.

If CONFIG_FILE exists (written by snmptrapd-beacon.py), filter rules
from the central server are applied before forwarding. Traps matching
a 'drop' rule are discarded locally; traps matching an 'accept' rule
bypass subsequent rules. Version-based accept flags are also honoured.

This replaces snmptrapd + snmptrapd-http-handler.py on the satellite.
Run as root (port 162 is privileged) or grant CAP_NET_BIND_SERVICE.

Requires: Python 3.6+, no external dependencies.
"""

# ---------------------------------------------------------------------------
# Configuration — adjust before deploying
# ---------------------------------------------------------------------------

INGEST_URL   = "https://central.example.com/icingaweb2/snmptraps/api/ingest"
ICINGA_USER  = "snmptraps-satellite"
ICINGA_PASS  = "CHANGE_ME"
SATELLITE_ID = "sat-01"

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 162

VERIFY_SSL = True
TIMEOUT    = 10
LOG_FILE   = "/var/log/snmptraps-receiver.log"
DEBUG      = False

# Config file written by snmptrapd-beacon.py. Set to empty string to disable
# local pre-filtering (all traps forwarded unconditionally).
CONFIG_FILE = "/var/lib/snmptraps/satellite-config.json"

# ---------------------------------------------------------------------------

import sys, os, socket, json, re, base64, ssl, datetime
import urllib.request, urllib.error


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{ts} {msg}\n")
    except OSError:
        pass


# ============================================================
# Local config + pre-filtering (synced by snmptrapd-beacon.py)
# ============================================================

def load_config() -> dict:
    if not CONFIG_FILE:
        return {}
    try:
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def _test_op(op: str, actual: str, expected: str) -> bool:
    al, el = actual.lower(), expected.lower()
    if op in ('eq', 'equals'):  return al == el
    if op == 'ne':              return al != el
    if op == 'contains':        return el in al
    if op == 'startswith':      return al.startswith(el)
    if op == 'endswith':        return al.endswith(el)
    if op == 'regex':
        try:
            return bool(re.search(expected, actual, re.IGNORECASE))
        except re.error:
            return False
    if op in ('lt', 'lte', 'gt', 'gte'):
        try:
            a, e = float(actual), float(expected)
            if op == 'lt':  return a < e
            if op == 'lte': return a <= e
            if op == 'gt':  return a > e
            if op == 'gte': return a >= e
        except (ValueError, TypeError):
            return False
    return False


def _matches_condition(trap: dict, cond: dict) -> bool:
    field    = cond.get('field', '')
    op       = cond.get('operator', 'eq')
    expected = str(cond.get('value', ''))

    if field == 'varbind_oid':
        values = [str(vb.get('oid', '')) for vb in trap.get('varbinds', [])]
    elif field == 'varbind_value':
        values = [str(vb.get('value', '')) for vb in trap.get('varbinds', [])]
    elif field == 'snmpv3_user':
        values = [str(trap.get('community', ''))]
    else:
        values = [str(trap.get(field, ''))]

    return any(_test_op(op, v, expected) for v in values)


def _matches_rule(trap: dict, rule: dict) -> bool:
    conditions = rule.get('conditions', [])
    if not conditions:
        return False
    match_mode = rule.get('match_mode', 'all')
    if match_mode == 'any':
        return any(_matches_condition(trap, c) for c in conditions)
    return all(_matches_condition(trap, c) for c in conditions)


def should_forward(trap: dict, cfg: dict) -> bool:
    """Return False if the trap should be dropped locally."""
    if not cfg:
        return True

    version = trap.get('snmp_version', 2)
    accept_key = {1: 'accept_v1', 2: 'accept_v2c', 3: 'accept_v3'}.get(version, 'accept_v2c')
    if not cfg.get(accept_key, True):
        return False

    rules = sorted(cfg.get('filter_rules', []), key=lambda r: int(r.get('priority', 100)))
    for rule in rules:
        if not _matches_rule(trap, rule):
            continue
        action = rule.get('action', '')
        if action == 'drop':
            return False
        if action == 'accept':
            return True  # short-circuit: skip remaining rules

    return True  # default: forward


# ============================================================
# Minimal BER/ASN.1 decoder
# ============================================================

TAG_INTEGER     = 0x02
TAG_OCTETSTRING = 0x04
TAG_NULL        = 0x05
TAG_OID         = 0x06
TAG_SEQUENCE    = 0x30
TAG_IPADDRESS   = 0x40
TAG_COUNTER32   = 0x41
TAG_GAUGE32     = 0x42
TAG_TIMETICKS   = 0x43
TAG_COUNTER64   = 0x46
TAG_V1TRAP      = 0xa4   # SNMPv1 Trap-PDU
TAG_V2TRAP      = 0xa7   # SNMPv2-Trap-PDU (v2c and v3)
TAG_INFORM      = 0xa6   # InformRequest-PDU


def _decode_len(data: bytes, pos: int):
    b = data[pos]; pos += 1
    if b & 0x80 == 0:
        return b, pos
    n = b & 0x7f
    return int.from_bytes(data[pos:pos + n], 'big'), pos + n


def _tlv(data: bytes, pos: int):
    """Return (tag, value_bytes, next_pos)."""
    tag = data[pos]
    length, pos = _decode_len(data, pos + 1)
    return tag, data[pos:pos + length], pos + length


def _int(data: bytes) -> int:
    return int.from_bytes(data, 'big', signed=True)


def _uint(data: bytes) -> int:
    return int.from_bytes(data, 'big', signed=False)


def _oid(data: bytes) -> str:
    if not data:
        return ''
    parts = [data[0] // 40, data[0] % 40]
    v = 0
    for b in data[1:]:
        v = (v << 7) | (b & 0x7f)
        if not (b & 0x80):
            parts.append(v); v = 0
    return '.'.join(map(str, parts))


def _vb_value(tag: int, raw: bytes) -> str:
    if tag == TAG_INTEGER:
        return str(_int(raw))
    if tag == TAG_OCTETSTRING:
        try:
            s = raw.decode('utf-8')
            if any(c < 0x20 and c not in (9, 10, 13) for c in raw):
                return raw.hex()
            return s
        except UnicodeDecodeError:
            return raw.hex()
    if tag == TAG_OID:
        return _oid(raw)
    if tag == TAG_IPADDRESS and len(raw) == 4:
        return '.'.join(map(str, raw))
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return str(_uint(raw))
    if tag == TAG_NULL:
        return ''
    return raw.hex()


def _parse_varbindlist(data: bytes):
    """Return (varbinds, trap_oid). trap_oid from snmpTrapOID.0."""
    trap_oid = None
    varbinds  = []
    pos = 0
    while pos < len(data):
        tag, vb, pos = _tlv(data, pos)
        if tag != TAG_SEQUENCE:
            continue
        p = 0
        oid_tag, oid_raw, p = _tlv(vb, p)
        if oid_tag != TAG_OID or p >= len(vb):
            continue
        oid = _oid(oid_raw)
        val_tag, val_raw, _ = _tlv(vb, p)
        value = _vb_value(val_tag, val_raw)
        if oid == '1.3.6.1.6.3.1.1.4.1.0':   # snmpTrapOID.0
            trap_oid = value
        elif oid != '1.3.6.1.2.1.1.3.0':      # skip sysUpTime
            varbinds.append({'oid': oid, 'value': value})
    return varbinds, trap_oid or '0.0'


# ============================================================
# Version-specific parsers
# ============================================================

def _v1(msg: bytes, pos: int, src_ip: str):
    tag, comm_raw, pos = _tlv(msg, pos)
    community = comm_raw.decode('latin-1', errors='replace')

    tag, pdu, _ = _tlv(msg, pos)
    if tag != TAG_V1TRAP:
        return None
    p = 0
    tag, ent_raw, p = _tlv(pdu, p)
    enterprise = _oid(ent_raw) if tag == TAG_OID else '0.0'

    tag, addr_raw, p = _tlv(pdu, p)
    host = ('.'.join(map(str, addr_raw))
            if tag == TAG_IPADDRESS and len(addr_raw) == 4 else src_ip)

    tag, gen_raw, p = _tlv(pdu, p)
    generic = _int(gen_raw)
    tag, spec_raw, p = _tlv(pdu, p)
    specific = _int(spec_raw)
    _tlv(pdu, p); p += 0  # skip time-stamp (already consumed via tlv)
    # re-read properly
    tag, _, p = _tlv(pdu, p)  # timeticks

    tag, vbl_raw, _ = _tlv(pdu, p)
    varbinds, trap_oid = _parse_varbindlist(vbl_raw)

    if not trap_oid or trap_oid == '0.0':
        trap_oid = (f'{enterprise}.0.{specific}' if generic == 6
                    else f'1.3.6.1.6.3.1.1.5.{generic + 1}')

    return {'satellite_id': SATELLITE_ID, 'host_address': host,
            'trap_oid': trap_oid, 'community': community, 'varbinds': varbinds,
            'snmp_version': 1}


def _v2c(msg: bytes, pos: int, src_ip: str):
    tag, comm_raw, pos = _tlv(msg, pos)
    community = comm_raw.decode('latin-1', errors='replace')

    tag, pdu, _ = _tlv(msg, pos)
    if tag not in (TAG_V2TRAP, TAG_INFORM):
        return None
    p = 0
    for _ in range(3):             # skip request-id, error-status, error-index
        _, _, p = _tlv(pdu, p)
    tag, vbl_raw, _ = _tlv(pdu, p)
    varbinds, trap_oid = _parse_varbindlist(vbl_raw)

    return {'satellite_id': SATELLITE_ID, 'host_address': src_ip,
            'trap_oid': trap_oid, 'community': community, 'varbinds': varbinds,
            'snmp_version': 2}


def _v3(msg: bytes, pos: int, src_ip: str):
    # msgHeaderData
    tag, hdr, pos = _tlv(msg, pos)
    h = 0
    _, _, h = _tlv(hdr, h)   # msgID
    _, _, h = _tlv(hdr, h)   # msgMaxSize
    _, flags_raw, h = _tlv(hdr, h)  # msgFlags
    msg_flags = flags_raw[0] if flags_raw else 0
    priv_flag = bool(msg_flags & 0x02)

    # msgSecurityParameters — extract username (readable even for auth/priv)
    tag, sec_raw, pos = _tlv(msg, pos)
    sec_name = ''
    try:
        tag2, usm, _ = _tlv(sec_raw, 0)
        if tag2 == TAG_SEQUENCE:
            u = 0
            for i in range(4):   # engineID, boots, time, userName
                tag3, v, u = _tlv(usm, u)
                if i == 3:
                    sec_name = v.decode('utf-8', errors='replace')
    except Exception:
        pass

    # scopedPDU (may be encrypted OctetString if priv)
    tag, scoped, _ = _tlv(msg, pos)
    if priv_flag or tag == TAG_OCTETSTRING:
        # Encrypted — can't read varbinds without the key
        return {'satellite_id': SATELLITE_ID, 'host_address': src_ip,
                'trap_oid': '0.0', 'community': sec_name, 'varbinds': [],
                'snmp_version': 3}

    # noAuthNoPriv / authNoPriv — scopedPDU is a Sequence
    sp = 0
    _, _, sp = _tlv(scoped, sp)   # contextEngineID
    _, _, sp = _tlv(scoped, sp)   # contextName
    tag, pdu, _ = _tlv(scoped, sp)
    if tag not in (TAG_V2TRAP, TAG_INFORM):
        return None

    p = 0
    for _ in range(3):
        _, _, p = _tlv(pdu, p)
    tag, vbl_raw, _ = _tlv(pdu, p)
    varbinds, trap_oid = _parse_varbindlist(vbl_raw)

    return {'satellite_id': SATELLITE_ID, 'host_address': src_ip,
            'trap_oid': trap_oid, 'community': sec_name, 'varbinds': varbinds,
            'snmp_version': 3}


def parse_trap(data: bytes, src_ip: str):
    try:
        tag, msg, _ = _tlv(data, 0)
        if tag != TAG_SEQUENCE:
            return None
        tag, ver_raw, pos = _tlv(msg, 0)
        version = _int(ver_raw)
        if version == 0:  return _v1(msg, pos, src_ip)
        if version == 1:  return _v2c(msg, pos, src_ip)
        if version == 3:  return _v3(msg, pos, src_ip)
    except Exception as e:
        if DEBUG:
            log(f'DEBUG parse error from {src_ip}: {e}')
    return None


# ============================================================
# HTTP forwarding
# ============================================================

def _opener():
    if not VERIFY_SSL:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener()


def forward(trap: dict) -> None:
    payload = json.dumps(trap).encode('utf-8')
    creds   = base64.b64encode(f'{ICINGA_USER}:{ICINGA_PASS}'.encode()).decode()
    req = urllib.request.Request(
        INGEST_URL, data=payload,
        headers={'Content-Type':  'application/json',
                 'Accept':        'application/json',
                 'Authorization': f'Basic {creds}'},
        method='POST',
    )
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            if DEBUG:
                log(f'DEBUG response: {resp.read().decode()[:120]}')
    except urllib.error.URLError as e:
        log(f'ERROR POST failed: {e}')


# ============================================================
# Main
# ============================================================

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((LISTEN_HOST, LISTEN_PORT))
    except PermissionError:
        log(f'ERROR bind to {LISTEN_PORT} failed — run as root or set CAP_NET_BIND_SERVICE')
        sys.exit(1)
    except OSError as e:
        log(f'ERROR bind failed: {e}')
        sys.exit(1)

    log(f'INFO listening on UDP {LISTEN_HOST}:{LISTEN_PORT}')

    cfg = load_config()
    cfg_mtime = 0
    if CONFIG_FILE and os.path.exists(CONFIG_FILE):
        try:
            cfg_mtime = os.path.getmtime(CONFIG_FILE)
        except OSError:
            pass

    while True:
        try:
            data, (src_ip, _) = sock.recvfrom(65535)
        except OSError as e:
            log(f'ERROR recvfrom: {e}'); continue

        # Reload config if beacon wrote a new version
        if CONFIG_FILE:
            try:
                mt = os.path.getmtime(CONFIG_FILE)
                if mt != cfg_mtime:
                    cfg = load_config()
                    cfg_mtime = mt
                    log(f'INFO config reloaded ({len(cfg.get("filter_rules", []))} rules)')
            except OSError:
                pass

        if DEBUG:
            log(f'DEBUG {len(data)}B from {src_ip}: {data[:40].hex()}')

        trap = parse_trap(data, src_ip)
        if trap is None:
            log(f'WARN unparseable packet from {src_ip} ({len(data)}B)')
            continue

        if DEBUG:
            log(f'DEBUG parsed: host={trap["host_address"]} '
                f'oid={trap["trap_oid"]} community={repr(trap["community"])} '
                f'varbinds={len(trap["varbinds"])}')

        if not should_forward(trap, cfg):
            if DEBUG:
                log(f'DEBUG dropped locally: host={trap["host_address"]} oid={trap["trap_oid"]}')
            continue

        forward(trap)


if __name__ == '__main__':
    main()

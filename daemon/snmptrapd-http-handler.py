#!/usr/bin/env python3
"""
snmptrapd-http-handler.py
=========================
Called by snmptrapd via the 'traphandle' directive.
Reads trap data from stdin and forwards it to the central
IcingaWeb2 snmptraps module's HTTP ingest API.

Preserves the original sender IP for all SNMP versions.
Requires Python 3.4+ and no non-standard libraries.

Configuration: edit the section below.
"""

# ---------------------------------------------------------------------------
# Configuration — adjust before deploying
# ---------------------------------------------------------------------------

# Central IcingaWeb2 ingest endpoint
INGEST_URL = "https://central.example.com/icingaweb2/snmptraps/api/ingest"

# IcingaWeb2 machine user credentials (needs snmptraps/ingest permission)
ICINGA_USER = "snmptraps-satellite"
ICINGA_PASS = "CHANGE_ME"

# Unique identifier for this satellite (shown in the Satellites tab on the central server)
SATELLITE_ID = "sat-01"

# Set to False only if using self-signed certs and you accept the risk
VERIFY_SSL = True

# Request timeout in seconds
TIMEOUT = 10

# Log file for this handler (errors go here, not to syslog)
LOG_FILE = "/var/log/snmptrapd-http-handler.log"

# Set to True to log every raw trap received — useful for diagnosing parse issues
DEBUG = False

# ---------------------------------------------------------------------------

import sys
import os
import json
import re
import ssl
import base64
import datetime
import urllib.request
import urllib.error


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{ts} {msg}\n")
    except OSError:
        pass  # don't crash the handler if the log file is unwritable


def parse_trap(lines: list) -> dict | None:
    """
    Parse snmptrapd traphandle stdin format.

    snmptrapd writes the following to stdin for each trap:
      Line 1: hostname of sender (or IP if no reverse DNS)
      Line 2: transport address [community/security-name]
              Modern format: "UDP: [IP]:port->[IP]:port [community]"
              Legacy format: "IP [community]"
      Line 3+: OID TypeTag: value  (one per varbind)

    snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0) contains the trap OID.
    For SNMPv1 traps snmptrapd sets this from the enterprise OID + specific type.
    """
    if len(lines) < 2:
        return None

    hostname = lines[0].strip()

    # --- Line 2: transport address ---
    addr_line = lines[1].strip()

    # Modern format: "UDP: [192.168.1.100]:51234->[10.0.0.1]:162 [community]"
    # Also handles TCP, DTLS, etc.
    udp_m = re.match(r'[A-Za-z]+:\s*\[([^\]]+)\]', addr_line)
    if udp_m:
        host_address = udp_m.group(1)  # first bracketed item = source IP
    else:
        # Legacy: "192.168.1.100 [community]"
        host_address = addr_line.split()[0].strip('[]') if addr_line else hostname

    # Community / SNMPv3 security name extraction.
    # Different net-snmp versions use different formats:
    #   "UDP: [SRC]:port->[DST]:port [community]"  (bracketed)
    #   "UDP: [SRC]:port->[DST]:port community"    (unbracketed, some versions)
    #   "UDP: [SRC]:port->[DST]:port"              (absent, e.g. with disableAuthorization)
    community = ''

    # 1. Try bracketed value at the end that is not an IP/port
    for bracket_val in reversed(re.findall(r'\[([^\]]+)\]', addr_line)):
        if not re.match(r'^[\d.a-fA-F:]+(?::\d+)?$', bracket_val):
            community = bracket_val
            break

    # 2. Try unbracketed trailing word after last ]:port  (many net-snmp versions)
    if not community:
        m = re.search(r'\]:\d+\s+(\S+)', addr_line)
        if m:
            val = m.group(1)
            # Skip if it looks like an IP, [IP], or :port
            if not re.match(r'^\[?[\d.a-fA-F:]+(?::\d+)?\]?$', val):
                community = val

    # --- Lines 3+: varbinds ---
    # snmptrapd format: ".OID TypeTag: value"  (no "=" for traphandle; "=" used in snmpwalk)
    vb_pattern = re.compile(
        r"^\.?([\d.]+)\s+"           # OID (group 1)
        r"(?:=\s*)?"                  # optional "= " (some versions include it)
        r"([A-Za-z][\w\-]*):\s*"     # type tag, e.g. "Timeticks" (group 2) — captured
        r"(.*)$"                      # raw value (group 3)
    )

    trap_oid  = None
    enterprise_oid = None
    varbinds  = []

    for line in lines[2:]:
        line = line.strip()
        if not line:
            continue
        m = vb_pattern.match(line)
        if not m:
            continue

        oid   = m.group(1)
        typ   = m.group(2)
        value = m.group(3).strip()

        # Type-specific cleanup
        if typ == 'OID':
            # "OID: .1.3.6.1..." -> "1.3.6.1..."
            value = value.lstrip('.')
        elif typ == 'Timeticks':
            # "(12345) 0:02:03.45" -> "0:02:03.45"
            value = re.sub(r'^\(\d+\)\s*', '', value)
        elif typ == 'STRING':
            # Remove surrounding quotes: '"hello world"' -> 'hello world'
            if value.startswith('"') and value.endswith('"') and len(value) >= 2:
                value = value[1:-1]
        elif typ in ('INTEGER', 'Counter32', 'Counter64', 'Gauge32', 'Gauge64',
                     'Unsigned32', 'IpAddress', 'Network'):
            pass  # keep numeric/address value as-is
        elif typ == 'Hex-STRING':
            pass  # keep hex representation

        # snmpTrapOID.0 — the definitive trap OID for all SNMP versions
        if oid in ('1.3.6.1.6.3.1.1.4.1.0', 'snmpTrapOID.0'):
            trap_oid = value
        # snmpTrapEnterprise.0 — SNMPv1 fallback (snmptrapd sets snmpTrapOID.0 from this)
        elif oid == '1.3.6.1.6.3.1.1.4.3.0':
            enterprise_oid = value
        # snmpTrapCommunity.0 — added by snmptrapd for SNMPv1→v2 translation; use as fallback
        elif oid == '1.3.6.1.6.3.18.1.4.0' and not community:
            community = value
        else:
            varbinds.append({"oid": oid, "value": value})

    # SNMPv1 fallback: snmptrapd should have set snmpTrapOID.0, but handle edge cases
    if not trap_oid:
        trap_oid = enterprise_oid or "0.0"

    # Infer SNMP version: snmptrapd injects snmpTrapEnterprise.0 only for v1 traps
    snmp_version = 1 if enterprise_oid is not None else 2

    return {
        "satellite_id": SATELLITE_ID,
        "host_address": host_address,
        "trap_oid":     trap_oid,
        "community":    community,
        "varbinds":     varbinds,
        "snmp_version": snmp_version,
    }


def build_opener() -> urllib.request.OpenerDirector:
    if not VERIFY_SSL:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener()


def main() -> None:
    raw = sys.stdin.read()
    lines = raw.splitlines()

    if DEBUG:
        log(f"DEBUG raw input ({len(lines)} lines): {repr(raw[:500])}")

    trap = parse_trap(lines)
    if not trap:
        log(f"WARN could not parse trap data: {repr(raw[:200])}")
        sys.exit(0)

    if DEBUG:
        log(f"DEBUG parsed: host={trap['host_address']} oid={trap['trap_oid']} "
            f"community={repr(trap['community'])} varbinds={len(trap['varbinds'])}")

    payload = json.dumps(trap).encode("utf-8")
    creds   = base64.b64encode(f"{ICINGA_USER}:{ICINGA_PASS}".encode()).decode()

    req = urllib.request.Request(
        INGEST_URL,
        data=payload,
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"Basic {creds}",
            "Accept":        "application/json",
        },
        method="POST",
    )

    opener = build_opener()
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            body = resp.read(512).decode("utf-8", errors="replace")
            if '"ok":true' not in body and '"ok": true' not in body:
                log(f"WARN unexpected response {resp.status}: {body}")
    except urllib.error.HTTPError as e:
        body = e.read(512).decode("utf-8", errors="replace")
        log(f"ERROR HTTP {e.code} from {INGEST_URL}: {body}")
        sys.exit(1)
    except urllib.error.URLError as e:
        log(f"ERROR connecting to {INGEST_URL}: {e.reason}")
        sys.exit(1)


if __name__ == "__main__":
    main()

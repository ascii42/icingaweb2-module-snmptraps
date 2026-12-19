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
    Parse snmptrapd handler stdin format.

    snmptrapd writes the following to stdin for each trap:
      Line 1: hostname of sender (or IP if no reverse DNS)
      Line 2: IP address [community string]
      Line 3+: OID TypeStr: value  (one per line)

    The snmpTrapOID.0 varbind (1.3.6.1.6.3.1.1.4.1.0) contains the trap OID.
    For SNMPv1 traps, we fall back to the enterprise OID reconstructed from
    the SNMPv2 compatibility varbinds added by snmptrapd.
    """
    if len(lines) < 2:
        return None

    hostname = lines[0].strip()

    # Line 2 format: "IP-ADDRESS [COMMUNITY]" or just "IP-ADDRESS"
    addr_line = lines[1].strip()
    host_address = addr_line.split()[0] if addr_line else hostname
    # Strip IPv6 brackets: [::1] -> ::1
    host_address = host_address.strip("[]")

    # Extract community string from brackets on line 2
    community = ""
    m = re.search(r"\[([^\]]+)\]", addr_line)
    if m:
        community = m.group(1)

    trap_oid = None
    varbinds = []

    # Pattern: ".1.2.3  INTEGER: 42" or "1.2.3 = STRING: hello"
    vb_pattern = re.compile(
        r"^\.?([\d.]+)\s+"           # OID
        r"(?:=\s*)?"                  # optional "= "
        r"(?:[A-Za-z0-9\-]+:\s*)?"   # optional type tag
        r"(.*)$"                      # value
    )

    for line in lines[2:]:
        line = line.strip()
        if not line:
            continue
        m = vb_pattern.match(line)
        if not m:
            continue
        oid   = m.group(1)
        value = m.group(2).strip()

        # Strip OID-type prefix from value: "OID: .1.3.6..." -> "1.3.6..."
        value = re.sub(r"^OID:\s*\.?", "", value)
        # Strip Timeticks: "(12345) ..." -> keep human part
        value = re.sub(r"^Timeticks:\s*\(\d+\)\s*", "", value)
        # Strip quoted strings: STRING: "hello" -> hello
        value = re.sub(r'^"(.*)"$', r"\1", value)

        # snmpTrapOID.0
        if oid in ("1.3.6.1.6.3.1.1.4.1.0", "snmpTrapOID.0"):
            trap_oid = value.lstrip(".")
        else:
            varbinds.append({"oid": oid, "value": value})

    if not trap_oid:
        # SNMPv1 compat: snmpTrapEnterprise.0 (1.3.6.1.6.3.1.1.4.3.0) or first OID
        for vb in varbinds:
            if vb["oid"] in ("1.3.6.1.6.3.1.1.4.3.0",):
                trap_oid = vb["value"].lstrip(".")
                break
        if not trap_oid:
            trap_oid = "0.0"  # unknown

    return {
        "satellite_id": SATELLITE_ID,
        "host_address": host_address,
        "trap_oid":     trap_oid,
        "community":    community,
        "varbinds":     varbinds,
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

    trap = parse_trap(lines)
    if not trap:
        log(f"WARN could not parse trap data: {repr(raw[:200])}")
        sys.exit(0)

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

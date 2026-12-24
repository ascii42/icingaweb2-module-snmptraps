#!/usr/bin/env python3
"""
snmptrapd-beacon.py
===================
Sends a heartbeat to the central IcingaWeb2 snmptraps module so the
Satellites dashboard can detect when a satellite stops reporting.

The beacon response includes the current filter rules and accept flags
from the central server. The script saves them to CONFIG_FILE so that
snmptrapd-http-handler.py can apply them locally to pre-filter traps.

Run via systemd timer (snmptrapd-beacon.timer) or cron every 5 minutes:
  */5 * * * * nobody /usr/local/lib/snmptraps/snmptrapd-beacon.py

Configuration: values must match snmptrapd-http-handler.py exactly.
"""

# ---------------------------------------------------------------------------
# Configuration — adjust before deploying (keep in sync with handler script)
# ---------------------------------------------------------------------------

BEACON_URL   = "https://central.example.com/icingaweb2/snmptraps/api/beacon"
ICINGA_USER  = "snmptraps-satellite"
ICINGA_PASS  = "CHANGE_ME"
SATELLITE_ID = "sat-01"
VERSION      = "1.0"
VERIFY_SSL   = True
TIMEOUT      = 10
LOG_FILE     = "/var/log/snmptrapd-http-handler.log"

# Config file written on every hash change. Must match the path in
# snmptrapd-http-handler.py. The directory must be writable by the user
# running this script. Create it once: mkdir -p /var/lib/snmptraps
CONFIG_FILE  = "/var/lib/snmptraps/satellite-config.json"

# ---------------------------------------------------------------------------

import os
import sys
import json
import ssl
import socket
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
        pass


def build_opener() -> urllib.request.OpenerDirector:
    if not VERIFY_SSL:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener()


def save_config(cfg: dict) -> None:
    new_hash = cfg.get("hash", "")
    old_hash = ""
    try:
        with open(CONFIG_FILE) as f:
            old_hash = json.load(f).get("hash", "")
    except Exception:
        pass

    if new_hash == old_hash:
        return  # unchanged

    try:
        os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
        tmp = CONFIG_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f)
        os.replace(tmp, CONFIG_FILE)
        log(f"BEACON INFO config synced ({len(cfg.get('filter_rules', []))} rules, hash={new_hash[:8]})")
    except Exception as e:
        log(f"BEACON WARN could not save config: {e}")


def main() -> None:
    payload = json.dumps({
        "satellite_id": SATELLITE_ID,
        "version":      VERSION,
        "hostname":     socket.getfqdn(),
    }).encode("utf-8")

    creds = base64.b64encode(f"{ICINGA_USER}:{ICINGA_PASS}".encode()).decode()
    req = urllib.request.Request(
        BEACON_URL,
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
            body = resp.read(131072).decode("utf-8", errors="replace")
            try:
                data = json.loads(body)
            except Exception:
                data = {}

            if not data.get("ok"):
                log(f"BEACON WARN unexpected response {resp.status}: {body[:256]}")
                return

            if "config" in data and isinstance(data["config"], dict):
                save_config(data["config"])

    except urllib.error.HTTPError as e:
        body = e.read(256).decode("utf-8", errors="replace")
        log(f"BEACON ERROR HTTP {e.code}: {body}")
        sys.exit(1)
    except urllib.error.URLError as e:
        log(f"BEACON ERROR connecting to {BEACON_URL}: {e.reason}")
        sys.exit(1)


if __name__ == "__main__":
    main()

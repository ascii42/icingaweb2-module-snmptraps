#!/usr/bin/env bash
# snmptraps-satellite-setup.sh
# Interactive installer for SNMP trap satellite (Option B: HTTP forwarding)
# Part of icingaweb2-module-snmptraps — https://github.com/ascii42/icingaweb2-module-snmptraps
#
# Run as root on the satellite host:
#   curl -fsSL -u USER:PASS "https://CENTRAL/icingaweb2/snmptraps/download/daemon-file?file=snmptraps-satellite-setup.sh" | bash

set -euo pipefail

INSTALL_DIR="/usr/local/lib/snmptraps"
SYSTEMD_DIR="/etc/systemd/system"
RECEIVER_SCRIPT="snmptraps-receiver.py"
RECEIVER_SERVICE="snmptraps-receiver.service"
BEACON_SCRIPT="snmptrapd-beacon.py"

# --- helpers ---
die()  { echo; echo "ERROR: $*" >&2; exit 1; }
info() { echo "  [*] $*"; }
ok()   { echo "  [+] $*"; }

prompt() {
    local var="$1" msg="$2" default="${3:-}"
    local input
    if [[ -n "$default" ]]; then
        read -r -p "    ${msg} [${default}]: " input
        printf -v "$var" '%s' "${input:-$default}"
    else
        while true; do
            read -r -p "    ${msg}: " input
            [[ -n "$input" ]] && break
            echo "    (required — please enter a value)"
        done
        printf -v "$var" '%s' "$input"
    fi
}

prompt_pass() {
    local var="$1" msg="$2"
    local input
    while true; do
        read -r -s -p "    ${msg}: " input
        echo
        [[ -n "$input" ]] && break
        echo "    (required — please enter a value)"
    done
    printf -v "$var" '%s' "$input"
}

# --- root check ---
[[ $EUID -eq 0 ]] || die "Run as root (e.g. sudo bash $0)"

echo ""
echo "========================================"
echo "  SNMP Trap Satellite Setup (Option B)"
echo "========================================"
echo ""
echo "  Installs the HTTP trap forwarder and heartbeat beacon on this satellite."
echo "  Requires an IcingaWeb2 user with 'snmptraps/ingest' permission on the"
echo "  central server."
echo ""
echo "  SNMP version support: v1, v2c, and v3 (all, without credential checks)."
echo "  Uses a pure-Python receiver — snmptrapd is NOT required."
echo ""

# --- gather config ---
echo "--- Configuration ---"
echo ""

prompt INGEST_BASE_URL "Central server base URL" "https://icinga.example.com/icingaweb2"
prompt ICINGA_USER     "IcingaWeb2 ingest username" "snmptraps-satellite"
prompt_pass ICINGA_PASS "IcingaWeb2 ingest password"
prompt SATELLITE_ID    "Satellite ID" "$(hostname -s)"

# Strip trailing slash
INGEST_BASE_URL="${INGEST_BASE_URL%/}"
DOWNLOAD_BASE="${INGEST_BASE_URL}/snmptraps/download/daemon-file?file="
INGEST_URL="${INGEST_BASE_URL}/snmptraps/api/ingest"
BEACON_URL="${INGEST_BASE_URL}/snmptraps/api/beacon"

echo ""
echo "--- Summary ---"
echo ""
echo "  Central URL:   ${INGEST_BASE_URL}"
echo "  Ingest URL:    ${INGEST_URL}"
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Install dir:   ${INSTALL_DIR}"
echo ""
read -r -p "  Proceed with installation? [y/N] " confirm
[[ "${confirm,,}" == "y" ]] || { echo "Aborted."; exit 0; }
echo ""

# --- dependency checks ---
info "Checking dependencies..."
command -v python3 >/dev/null 2>&1 || die "python3 is not installed"
command -v systemctl >/dev/null 2>&1 || die "systemd/systemctl not found"
command -v curl >/dev/null 2>&1 || die "curl is not installed"
ok "Dependencies OK"

# --- create install directory ---
info "Creating ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
ok "Directory ready"

# --- download scripts ---
info "Downloading scripts from central server..."
for script in "${RECEIVER_SCRIPT}" "${BEACON_SCRIPT}"; do
    info "  ${script}..."
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${script}" -o "${INSTALL_DIR}/${script}"; then
        die "Failed to download ${script} — check URL and credentials"
    fi
    chmod +x "${INSTALL_DIR}/${script}"
done
ok "Scripts installed"

# --- configure receiver ---
info "Configuring ${RECEIVER_SCRIPT}..."
sed -i \
    -e "s|^INGEST_URL[ ]*=.*|INGEST_URL = \"${INGEST_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    "${INSTALL_DIR}/${RECEIVER_SCRIPT}"
ok "${RECEIVER_SCRIPT} configured"

# --- configure beacon ---
info "Configuring ${BEACON_SCRIPT}..."
sed -i \
    -e "s|^BEACON_URL[ ]*=.*|BEACON_URL = \"${BEACON_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    "${INSTALL_DIR}/${BEACON_SCRIPT}"
ok "${BEACON_SCRIPT} configured"

# --- stop snmptrapd if running (receiver takes over port 162) ---
if systemctl is-active snmptrapd >/dev/null 2>&1; then
    info "Stopping snmptrapd (receiver will take over port 162)..."
    systemctl stop snmptrapd 2>/dev/null || true
    systemctl disable snmptrapd 2>/dev/null || true
    ok "snmptrapd stopped and disabled"
fi

# --- install systemd units ---
info "Downloading systemd units..."

# receiver service
if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
     -H "Accept: application/json" \
     "${DOWNLOAD_BASE}${RECEIVER_SERVICE}" -o "${SYSTEMD_DIR}/${RECEIVER_SERVICE}"; then
    die "Failed to download ${RECEIVER_SERVICE}"
fi

# Update ExecStart path
sed -i \
    "s|/usr/local/lib/snmptraps/snmptraps-receiver.py|${INSTALL_DIR}/${RECEIVER_SCRIPT}|g" \
    "${SYSTEMD_DIR}/${RECEIVER_SERVICE}"

# beacon units
for unit in snmptrapd-beacon.service snmptrapd-beacon.timer; do
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${unit}" -o "${SYSTEMD_DIR}/${unit}"; then
        die "Failed to download ${unit}"
    fi
done

sed -i \
    "s|/usr/local/lib/snmptraps/snmptrapd-beacon.py|${INSTALL_DIR}/${BEACON_SCRIPT}|g" \
    "${SYSTEMD_DIR}/snmptrapd-beacon.service"

ok "Systemd units installed to ${SYSTEMD_DIR}"

# --- enable and start ---
info "Reloading systemd daemon..."
systemctl daemon-reload

info "Starting trap receiver..."
systemctl enable --now "${RECEIVER_SERVICE}"
systemctl is-active "${RECEIVER_SERVICE}" >/dev/null \
    && ok "Trap receiver is running" \
    || info "WARNING: receiver may not be running — check: systemctl status ${RECEIVER_SERVICE}"

info "Enabling beacon timer..."
systemctl enable --now snmptrapd-beacon.timer

echo ""
echo "========================================"
echo "  Installation Complete"
echo "========================================"
echo ""
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Forwarding to: ${INGEST_URL}"
echo "  Beacon every:  5 minutes"
echo ""
echo "  SNMP versions accepted: v1, v2c, v3 (noAuthNoPriv and auth/priv)"
echo "  For SNMPv3 auth/priv: varbinds are forwarded without decryption."
echo ""
echo "  Test with SNMPv2c:"
echo "    snmptrap -v 2c -c public $(hostname -I | awk '{print $1}') '' .1.3.6.1.4.1.9.9.187.0.0.1"
echo ""
echo "  Test with SNMPv3 noAuthNoPriv:"
echo "    snmptrap -v 3 -u anyuser -l noAuthNoPriv $(hostname -I | awk '{print $1}') '' .1.3.6.1.4.1.9.9.187.0.0.1"
echo ""
echo "  Monitor:"
echo "    tail -f /var/log/snmptraps-receiver.log"
echo "    icingacli snmptraps check satellite --satellite ${SATELLITE_ID}"
echo ""
echo "  View on central server:"
echo "    ${INGEST_BASE_URL}/snmptraps/config/satellite"
echo ""
